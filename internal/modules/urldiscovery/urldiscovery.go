// Package urldiscovery implémente M7 (url_endpoint_discovery), voir
// RECON.md. Quatre sources indépendantes (waybackurls, waymore, gau,
// katana) tournent en parallèle sur alive_subs.txt, fusionnées dans
// all_urls.txt, puis catégorisées par regex (JS, API, admin, sensible...)
// pour alimenter M8/M9/MB sans qu'ils aient à refaire ce tri.
package urldiscovery

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"reconmcp/internal/config"
	"reconmcp/internal/modules"
	"reconmcp/internal/ratelimit"
	"reconmcp/internal/runner"
)

const Name = "urldiscovery"

type Module struct {
	cfg *config.Config
	run *runner.Runner
}

func New(cfg *config.Config, r *runner.Runner) *Module {
	return &Module{cfg: cfg, run: r}
}

func (m *Module) Name() string { return Name }

// DependsOn : consomme alive_subs.txt, la sortie de M5.
func (m *Module) DependsOn() []string { return []string{"alive"} }

func (m *Module) Run(ctx context.Context, in modules.Input) (modules.Output, error) {
	aliveSubsPath := filepath.Join(in.OutputDir, "alive_subs.txt")
	hosts := readLines(aliveSubsPath)
	if len(hosts) == 0 {
		return modules.Output{}, modules.NoInput(fmt.Sprintf("urldiscovery: %s is empty or missing (run alive first)", aliveSubsPath))
	}
	stdin := strings.Join(hosts, "\n")

	type source struct {
		name    string
		outFile string
		fn      func() []string
	}
	// waymore agrège déjà wayback + gau + otx + commoncrawl : c'est la source
	// par défaut, suffisante dans la plupart des cas. Les trois autres
	// (waybackurls/gau/katana) se recoupent largement avec elle et ajoutent du
	// bruit + des 429 pour peu de gain → derrière modules.extra_url_sources.
	sources := []source{
		{"waymore", "urls_waymore.txt", func() []string { return m.runWaymore(ctx, in.Domain, in.OutputDir) }},
	}
	if m.cfg.Modules.ExtraURLSources {
		sources = append(sources,
			source{"waybackurls", "urls_wayback.txt", func() []string { return m.runToolLines(ctx, "waybackurls", nil, stdin) }},
			source{"gau", "urls_gau.txt", func() []string {
				return m.runToolLines(ctx, "gau", []string{"--threads", fmt.Sprintf("%d", m.cfg.ThreadsFor(Name))}, stdin)
			}},
			source{"katana", "urls_katana.txt", func() []string {
				// katana crawle activement (depth 5, headless) les N hôtes vivants :
				// sur un gros périmètre il tapait le timeout global de 30 min. Timeout
				// dédié pour ne pas monopoliser M7 ; le partiel streamé est conservé.
				kctx, cancel := context.WithTimeout(ctx, defaultKatanaTimeout)
				defer cancel()
				katanaArgs := []string{
					"-u", aliveSubsPath, "-jc", "-kf", "all", "-d", "5", "-headless", "-fx", "-aff", "-fs", "rdn", "-f", "url", "-silent",
				}
				katanaArgs = append(katanaArgs, ratelimit.ToolRateArgs("katana", m.cfg.RPSFor(Name))...)
				return m.runToolLines(kctx, "katana", katanaArgs, "")
			}},
		)
	}

	results := make([][]string, len(sources))
	var g errgroup.Group
	for i, src := range sources {
		i, src := i, src
		g.Go(func() error {
			results[i] = src.fn()
			return nil
		})
	}
	g.Wait()

	// Sorties individuelles conservées, utile pour comparer source par source
	// si une remonte du bruit.
	found := make(map[string]struct{})
	counts := make(map[string]int, len(sources))
	for i, lines := range results {
		// waymore écrit lui-même son fichier (-oU) ; ne pas le réécrire.
		if sources[i].name != "waymore" {
			if err := writeLines(filepath.Join(in.OutputDir, sources[i].outFile), lines); err != nil {
				warn("writing %s (continuing): %v", sources[i].outFile, err)
			}
		}
		counts[sources[i].name] = len(lines)
		for _, l := range lines {
			found[l] = struct{}{}
		}
	}

	allURLs := make([]string, 0, len(found))
	for u := range found {
		if u != "" {
			allURLs = append(allURLs, u)
		}
	}
	sort.Strings(allURLs)

	allURLsPath := filepath.Join(in.OutputDir, "all_urls.txt")
	if err := writeLines(allURLsPath, allURLs); err != nil {
		return modules.Output{}, fmt.Errorf("urldiscovery: writing all_urls.txt: %w", err)
	}

	files := map[string]string{"all_urls": allURLsPath}
	catCounts := categorize(allURLs)
	for cat, urls := range catCounts {
		path := filepath.Join(in.OutputDir, cat+".txt")
		if err := writeLines(path, urls); err != nil {
			warn("writing %s.txt (continuing): %v", cat, err)
			continue
		}
		files[cat] = path
	}

	// Détail par source, dans l'ordre d'exécution (waymore d'abord).
	var parts []string
	for _, src := range sources {
		parts = append(parts, fmt.Sprintf("%s=%d", src.name, counts[src.name]))
	}
	return modules.Output{
		Files:   files,
		Summary: fmt.Sprintf("%d unique URLs (%s)", len(allURLs), strings.Join(parts, " ")),
		Count:   len(allURLs),
	}, nil
}

func (m *Module) runToolLines(ctx context.Context, bin string, args []string, stdin string) []string {
	var result *runner.Result
	var err error
	if stdin != "" {
		result, err = m.run.RunWithInput(ctx, bin, args, stdin, nil)
	} else {
		result, err = m.run.Run(ctx, bin, args, nil)
	}
	if err != nil {
		switch {
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			warn("%s a atteint son timeout dédié (continuing), résultats partiels gardés", bin)
		case errors.Is(ctx.Err(), context.Canceled):
			// arrêt volontaire : on garde le partiel déjà streamé, sans bruit
		default:
			warn("%s failed (continuing): %v", bin, err)
		}
		if result != nil { // le runner renvoie le stdout partiel même au timeout
			return splitNonEmpty(result.Stdout)
		}
		return nil
	}
	return splitNonEmpty(result.Stdout)
}

// defaultWaymoreTimeout borne waymore indépendamment du budget global (30 min) :
// commoncrawl/otx peuvent traîner et bloquer tout M7.
const defaultWaymoreTimeout = 8 * time.Minute

// defaultKatanaTimeout borne le crawl actif katana (depth 5, headless) : sur un
// gros périmètre d'hôtes vivants il tapait le timeout global de 30 min et
// monopolisait M7. Le stdout partiel déjà streamé est conservé au timeout.
const defaultKatanaTimeout = 8 * time.Minute

// runWaymore interroge les archives (wayback/commoncrawl/otx/urlscan) pour le
// domaine APEX et écrit via -oU (RECON.md), pas sur stdout. waymore inclut les
// sous-domaines par défaut (sans -n), donc une seule passe sur l'apex couvre
// *.domain. On NE lui passe PLUS la liste des N hôtes vivants : il requêtait
// alors chaque hôte contre chaque archive lente (×N), d'où des runs >15 min
// observés. Timeout dédié pour ne pas manger le budget global.
func (m *Module) runWaymore(ctx context.Context, domain, outputDir string) []string {
	if strings.TrimSpace(domain) == "" {
		return nil
	}
	outPath := filepath.Join(outputDir, "urls_waymore.txt")
	wctx, cancel := context.WithTimeout(ctx, defaultWaymoreTimeout)
	defer cancel()
	args := []string{"-i", domain, "-mode", "U", "-l", "1000", "-from", "2021", "-oU", outPath}
	if _, err := m.run.Run(wctx, "waymore", args, nil); err != nil {
		switch {
		case errors.Is(wctx.Err(), context.DeadlineExceeded):
			warn("waymore a atteint son timeout dédié de %s (continuing) — archives lentes", defaultWaymoreTimeout)
		case errors.Is(wctx.Err(), context.Canceled):
			// arrêt volontaire : pas de bruit
		default:
			warn("waymore failed (continuing): %v", err)
		}
	}
	return readLines(outPath)
}

// categoryRules : une URL peut matcher plusieurs catégories (ex. un
// endpoint /api/upload est à la fois "api" et "upload"), volontairement non
// exclusif. Heuristiques regex simples, à affiner si trop de bruit sur une
// vraie target (voir STATE.md pour le processus de validation par run réel
// déjà suivi sur M1..M3).
var categoryRules = map[string]*regexp.Regexp{
	"js_urls":          regexp.MustCompile(`(?i)\.js(\?|$)`),
	"api_urls":         regexp.MustCompile(`(?i)/(api|graphql|v[0-9]+)(/|$|\?)`),
	"admin_urls":       regexp.MustCompile(`(?i)/(admin|wp-admin|manage|dashboard|console)(/|$|\?)`),
	"auth_urls":        regexp.MustCompile(`(?i)/(login|logout|auth|oauth|signin|signup|sso|register)(/|$|\?)`),
	"upload_urls":      regexp.MustCompile(`(?i)/(upload|import|attachment)(/|$|\?)`),
	"sensitive_urls":   regexp.MustCompile(`(?i)\.(env|sql|bak|zip|tar|gz|pem|key|log|conf|config|ya?ml|git|DS_Store)(\?|$)`),
	"idor_candidates":  regexp.MustCompile(`(?i)/(user|account|order|invoice|profile|document|file)s?/[0-9]+(/|$|\?)`),
	"redirect_urls":    regexp.MustCompile(`(?i)[?&](redirect|url|next|return|callback|continue)=`),
	"cloud_creds_urls": regexp.MustCompile(`(?i)(akia[0-9a-z]{16}|s3\.amazonaws\.com|\.s3\.[a-z0-9-]+\.amazonaws\.com|blob\.core\.windows\.net|storage\.googleapis\.com)`),
}

func categorize(urls []string) map[string][]string {
	out := make(map[string][]string, len(categoryRules))
	for _, u := range urls {
		for cat, re := range categoryRules {
			if re.MatchString(u) {
				out[cat] = append(out[cat], u)
			}
		}
	}
	return out
}

func splitNonEmpty(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}

func readLines(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return splitNonEmpty(string(data))
}

func writeLines(path string, lines []string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	for _, l := range lines {
		if _, err := f.WriteString(l + "\n"); err != nil {
			return err
		}
	}
	return nil
}

func warn(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "urldiscovery: "+format+"\n", args...)
}
