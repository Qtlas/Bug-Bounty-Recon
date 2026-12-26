// Package originip implémente M4 (origin_ip_discovery), voir RECON.md.
// Trois sources indépendantes tournent en parallèle : favUp (hash de
// favicon via Shodan, un appel par host), originiphunter (sur le domaine),
// analyticsrelationships (sur une liste de hosts). favUp est un script
// Python (pas de paquet pip avec binaire stable), voir config.ToolPath("favup").
//
// Ciblage CDN : démasquer une origine n'a de sens que pour un host planqué
// derrière un CDN/WAF (sinon son IP publique EST déjà l'origine). M4 lit donc
// tech_stack.json (sortie M5, champ `cdn`) et restreint favUp/
// analyticsrelationships aux hosts `cdn:true`. Si tech_stack.json est absent
// (M5 pas passé, vieux run), fallback sur tous les hosts vivants.
package originip

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"golang.org/x/sync/errgroup"

	"reconmcp/internal/config"
	"reconmcp/internal/modules"
	"reconmcp/internal/runner"
)

const Name = "originip"

var ipRe = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)

type Module struct {
	cfg *config.Config
	run *runner.Runner
}

func New(cfg *config.Config, r *runner.Runner) *Module {
	return &Module{cfg: cfg, run: r}
}

func (m *Module) Name() string { return Name }

// DependsOn : opère sur alive_subs.txt, la sortie de M5.
func (m *Module) DependsOn() []string { return []string{"alive"} }

func (m *Module) Run(ctx context.Context, in modules.Input) (modules.Output, error) {
	aliveSubsPath := filepath.Join(in.OutputDir, "alive_subs.txt")
	hosts := readLines(aliveSubsPath)
	if len(hosts) == 0 {
		return modules.Output{}, modules.NoInput(fmt.Sprintf("originip: %s is empty or missing (run alive first)", aliveSubsPath))
	}

	// Cible les hosts derrière un CDN/WAF (tech_stack.json de M5) : un host
	// sans CDN n'a pas d'origine cachée à chercher. Fallback sur tous les
	// hosts vivants si tech_stack.json est indisponible.
	targetHosts := hosts
	if cdnSet, ok := cdnFrontedHosts(in.OutputDir); ok {
		filtered := make([]string, 0, len(hosts))
		for _, h := range hosts {
			if cdnSet[strings.ToLower(h)] {
				filtered = append(filtered, h)
			}
		}
		targetHosts = filtered
		warn("tech_stack.json: %d/%d hosts derrière un CDN/WAF, origin hunting ciblé sur ceux-là", len(filtered), len(hosts))
	} else {
		warn("tech_stack.json indisponible, origin hunting sur tous les hosts vivants (fallback)")
	}

	found := make(map[string]struct{})
	var mu sync.Mutex
	collect := func(output string) {
		mu.Lock()
		defer mu.Unlock()
		for _, ip := range ipRe.FindAllString(output, -1) {
			found[ip] = struct{}{}
		}
	}

	var g errgroup.Group
	g.Go(func() error {
		m.runFavUp(ctx, targetHosts, collect)
		return nil
	})
	g.Go(func() error {
		if in.Domain == "" {
			return nil
		}
		result, err := m.run.RunWithInput(ctx, "originiphunter", nil, in.Domain, nil)
		if err != nil {
			warn("originiphunter failed (continuing): %v", err)
			return nil
		}
		collect(result.Stdout)
		return nil
	})
	g.Go(func() error {
		// go install github.com/Josue87/AnalyticsRelationships produit un
		// binaire qui garde la casse du dépôt ; certains forks/renommages le
		// mettent en minuscules. On prend la variante présente sur le PATH.
		if len(targetHosts) == 0 {
			return nil
		}
		bin, ok := runner.FirstInstalled("analyticsrelationships", "AnalyticsRelationships")
		if !ok {
			warn("analyticsrelationships not found on PATH (continuing), skipping")
			return nil
		}
		result, err := m.run.RunWithInput(ctx, bin, nil, strings.Join(targetHosts, "\n"), nil)
		if err != nil {
			warn("analyticsrelationships failed (continuing): %v", err)
			return nil
		}
		collect(result.Stdout)
		return nil
	})
	g.Wait()

	ips := make([]string, 0, len(found))
	for ip := range found {
		ips = append(ips, ip)
	}
	sort.Strings(ips)

	outPath := filepath.Join(in.OutputDir, "origin_ip_candidates.txt")
	if err := writeLines(outPath, ips); err != nil {
		return modules.Output{}, fmt.Errorf("originip: writing origin_ip_candidates.txt: %w", err)
	}

	return modules.Output{
		Files:   map[string]string{"origin_ip_candidates": outPath},
		Summary: fmt.Sprintf("%d origin IP candidates from %d CDN-fronted host(s) (%d alive)", len(ips), len(targetHosts), len(hosts)),
		Count:   len(ips),
	}, nil
}

// runFavUp lance `python3 favUp.py --web https://{host} -sc` par host vivant,
// borné par ThreadsFor(Name). Sans `tool_paths.favup` configuré ou sans
// `api_keys.shodan_api_key`, favUp est inopérant (dépendance externe
// documentée dans RECON.md) : on warn une fois et on saute, plutôt que
// d'échouer host par host.
func (m *Module) runFavUp(ctx context.Context, hosts []string, collect func(string)) {
	scriptPath, ok := m.cfg.ToolPath("favup")
	if !ok {
		warn("tool_paths.favup not configured, skipping favUp (see RECON.md M4)")
		return
	}
	if m.cfg.APIKeys.ShodanAPIKey == "" {
		warn("api_keys.shodan_api_key not set, skipping favUp (no degraded fallback, see RECON.md M4)")
		return
	}
	env := []string{"SHODAN_API_KEY=" + m.cfg.APIKeys.ShodanAPIKey}

	threads := m.cfg.ThreadsFor(Name)
	if threads <= 0 {
		threads = 10
	}
	sem := make(chan struct{}, threads)

	var g errgroup.Group
	for _, host := range hosts {
		host := host
		g.Go(func() error {
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return nil
			}
			defer func() { <-sem }()

			bin, args, _ := runner.PythonScript(scriptPath, []string{"--web", "https://" + host, "-sc"})
			result, err := m.run.RunWithEnv(ctx, bin, args, env, nil)
			if err != nil {
				warn("favUp on %s failed (continuing): %v", host, err)
				return nil
			}
			collect(result.Stdout)
			return nil
		})
	}
	g.Wait()
}

// cdnFrontedHosts lit tech_stack.json (sortie M5, tableau de techInfo) et
// renvoie l'ensemble des hosts marqués cdn:true (en minuscules), plus un bool
// disant si le fichier a pu être lu et parsé. ok=false => fallback appelant.
func cdnFrontedHosts(outputDir string) (map[string]bool, bool) {
	data, err := os.ReadFile(filepath.Join(outputDir, "tech_stack.json"))
	if err != nil {
		return nil, false
	}
	var recs []struct {
		Host string `json:"host"`
		CDN  bool   `json:"cdn"`
	}
	if err := json.Unmarshal(data, &recs); err != nil {
		return nil, false
	}
	set := make(map[string]bool)
	for _, r := range recs {
		if r.CDN && r.Host != "" {
			set[strings.ToLower(r.Host)] = true
		}
	}
	return set, true
}

func readLines(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range strings.Split(string(data), "\n") {
		l = strings.TrimSpace(l)
		if l != "" {
			out = append(out, l)
		}
	}
	return out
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
	fmt.Fprintf(os.Stderr, "originip: "+format+"\n", args...)
}
