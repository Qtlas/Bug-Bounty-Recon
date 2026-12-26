// Package alive implémente M5 (alive_detection_and_fingerprint + tech
// detection combinée), voir RECON.md. Hub central du graphe de dépendances :
// httpx détermine d'abord quels hosts de all_subs.txt sont vivants
// (alive_subs.txt), puis whatweb/webanalyze/gowitness tournent en parallèle
// sur ce même alive_subs.txt (3e niveau de parallélisme intra-module),
// fusionnés en tech_stack.json.
package alive

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"reconmcp/internal/config"
	"reconmcp/internal/modules"
	"reconmcp/internal/ratelimit"
	"reconmcp/internal/runner"
)

const Name = "alive"

// gowitnessTimeout borne la capture d'écran (headless Chromium par host). Sur
// une grande liste de hosts vivants, gowitness peut traîner longtemps et, comme
// il tourne dans le même errgroup que whatweb/webanalyze, retenir tout le
// module. Les screenshots sont écrits au fil de l'eau sur disque : un timeout
// garde donc ce qui a déjà été capturé.
const gowitnessTimeout = 10 * time.Minute

type Module struct {
	cfg *config.Config
	run *runner.Runner
}

func New(cfg *config.Config, r *runner.Runner) *Module {
	return &Module{cfg: cfg, run: r}
}

func (m *Module) Name() string { return Name }

// DependsOn : consomme all_subs.txt, la sortie de merge_and_resolve.
func (m *Module) DependsOn() []string { return []string{"merge_resolve"} }

// techInfo est l'objet JSON par host documenté dans RECON.md, fusion de
// httpx (-td), whatweb (-a 3) et webanalyze.
type techInfo struct {
	Host       string   `json:"host"`
	StatusCode int      `json:"status_code,omitempty"`
	Title      string   `json:"title,omitempty"`
	Server     string   `json:"server,omitempty"`
	Tech       []string `json:"tech,omitempty"`
	// CDN/WAF détecté par httpx : directement utile à M4 (origin IP) pour
	// cibler les hosts à « démasquer » (derrière Cloudflare & co).
	CDN     bool   `json:"cdn,omitempty"`
	CDNName string `json:"cdn_name,omitempty"`
	CDNType string `json:"cdn_type,omitempty"`
	// IPs résolues (A + AAAA) rapportées par httpx, utiles à M6/M11.
	IPs        []string `json:"ips,omitempty"`
	WhatwebRaw string   `json:"whatweb_raw,omitempty"`
}

func (m *Module) Run(ctx context.Context, in modules.Input) (modules.Output, error) {
	allSubsPath := filepath.Join(in.OutputDir, "all_subs.txt")
	hosts := readLines(allSubsPath)
	if len(hosts) == 0 {
		return modules.Output{}, modules.NoInput(fmt.Sprintf("alive: %s is empty or missing (run merge_resolve first)", allSubsPath))
	}

	aliveHosts, enrichedLines, tech := m.probeHTTPX(ctx, hosts)
	sort.Strings(aliveHosts)

	aliveSubsPath := filepath.Join(in.OutputDir, "alive_subs.txt")
	enrichedPath := filepath.Join(in.OutputDir, "alive_enriched.txt")
	techPath := filepath.Join(in.OutputDir, "tech_stack.json")
	screenshotsDir := filepath.Join(in.OutputDir, "screenshots")

	if err := writeLines(aliveSubsPath, aliveHosts); err != nil {
		return modules.Output{}, fmt.Errorf("alive: writing alive_subs.txt: %w", err)
	}
	if err := writeLines(enrichedPath, enrichedLines); err != nil {
		return modules.Output{}, fmt.Errorf("alive: writing alive_enriched.txt: %w", err)
	}

	// whatweb, webanalyze et gowitness consomment tous alive_subs.txt et sont
	// indépendants les uns des autres : lancés en parallèle.
	if len(aliveHosts) > 0 {
		var g errgroup.Group
		g.Go(func() error {
			m.runWhatweb(ctx, aliveSubsPath, in.OutputDir, tech)
			return nil
		})
		g.Go(func() error {
			m.runWebanalyze(ctx, aliveSubsPath, in.OutputDir, tech)
			return nil
		})
		g.Go(func() error {
			m.runGowitness(ctx, aliveSubsPath, screenshotsDir)
			return nil
		})
		g.Wait()
	}

	techList := make([]*techInfo, 0, len(tech))
	for _, t := range tech {
		techList = append(techList, t)
	}
	sort.Slice(techList, func(i, j int) bool { return techList[i].Host < techList[j].Host })
	if err := writeJSON(techPath, techList); err != nil {
		return modules.Output{}, fmt.Errorf("alive: writing tech_stack.json: %w", err)
	}

	return modules.Output{
		Files: map[string]string{
			"alive_subs":     aliveSubsPath,
			"alive_enriched": enrichedPath,
			"tech_stack":     techPath,
			"screenshots":    screenshotsDir,
		},
		Summary: fmt.Sprintf("%d/%d hosts alive, tech fingerprinted for %d", len(aliveHosts), len(hosts), len(techList)),
		Count:   len(aliveHosts),
	}, nil
}

// httpxRecord modélise les champs qui nous intéressent dans une ligne JSON
// de `httpx -json`. Champs non garantis d'une version à l'autre d'httpx,
// tolérés absents (voir STATE.md, comme le format asnmap de M3).
type httpxRecord struct {
	Input      string   `json:"input"`
	URL        string   `json:"url"`
	StatusCode int      `json:"status_code"`
	Title      string   `json:"title"`
	Webserver  string   `json:"webserver"`
	Tech       []string `json:"tech"`
	CDN        bool     `json:"cdn"`
	CDNName    string   `json:"cdn_name"`
	CDNType    string   `json:"cdn_type"`
	A          []string `json:"a"`    // IPv4 résolues
	AAAA       []string `json:"aaaa"` // IPv6 résolues
}

// isPythonHTTPX reconnaît la signature d'erreur du CLI de la bibliothèque
// Python httpx (click), servi à la place du httpx de ProjectDiscovery quand
// les deux sont installés et que le mauvais est devant sur le PATH.
func isPythonHTTPX(stderr string) bool {
	return strings.Contains(stderr, "Usage: httpx [OPTIONS]") || strings.Contains(stderr, "No such option")
}

// probeHTTPX pipe tous les hosts dans un seul appel httpx (au lieu d'un par
// host), capture le JSON ligne par ligne plutôt que de dépendre du format
// texte de httpx pour produire nous-mêmes alive_subs.txt/alive_enriched.txt
// avec un format stable qu'on contrôle.
func (m *Module) probeHTTPX(ctx context.Context, hosts []string) ([]string, []string, map[string]*techInfo) {
	tech := make(map[string]*techInfo)
	args := []string{
		"-status-code", "-content-length", "-web-server", "-title",
		"-follow-redirects", "-td", "-json", "-silent",
	}
	args = append(args, ratelimit.ToolRateArgs("httpx", m.cfg.RPSFor(Name))...)
	result, err := m.run.RunWithInput(ctx, "httpx", args, strings.Join(hosts, "\n"), nil)
	if err != nil {
		if result != nil && isPythonHTTPX(result.Stderr) {
			// Collision classique : le `httpx` du PATH est le CLI de la
			// bibliothèque Python httpx, pas celui de ProjectDiscovery. Nos
			// flags (-status-code, -json...) sont corrects pour PD ; le CLI
			// Python les rejette (« No such option '-s' »). On le dit en
			// clair plutôt que de laisser l'erreur cryptique.
			warn("the `httpx` on PATH looks like the Python httpx library, not ProjectDiscovery's. " +
				"Install it with `go install github.com/projectdiscovery/httpx/cmd/httpx@latest` " +
				"and make sure $(go env GOPATH)/bin comes before ~/.local/bin on your PATH.")
		} else {
			warn("httpx failed (continuing): %v", err)
		}
	}
	if result == nil {
		return nil, nil, tech
	}

	var alive []string
	var enriched []string
	var count403, count429 int
	for _, line := range strings.Split(result.Stdout, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec httpxRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		host := hostOf(rec.Input, rec.URL)
		if host == "" {
			continue
		}
		switch rec.StatusCode {
		case 403:
			count403++
		case 429:
			count429++
		}
		alive = append(alive, host)
		enriched = append(enriched, fmt.Sprintf("%s [%d] server=%q title=%q", host, rec.StatusCode, rec.Webserver, rec.Title))
		ips := append(append([]string{}, rec.A...), rec.AAAA...)
		tech[host] = &techInfo{
			Host: host, StatusCode: rec.StatusCode, Title: rec.Title, Server: rec.Webserver, Tech: rec.Tech,
			CDN: rec.CDN, CDNName: rec.CDNName, CDNType: rec.CDNType, IPs: ips,
		}
	}

	// Détection de blocage sur le premier contact large avec la surface
	// vivante : httpx -json est bufferisé (tous les codes connus en fin de
	// run), on évalue donc le LOT (AggregateAction) plutôt qu'au fil de l'eau.
	// alive est le hub du DAG — l'interrompre serait contre-productif (tout
	// l'aval en dépend) et l'abort global est le rôle du canari ; ici on se
	// contente de réduire le débit partagé pour que M4/M6/M7/M9 démarrés
	// ensuite frappent la target moins fort.
	m.reactToBlocking(count403, count429)

	return alive, enriched, tech
}

// reactToBlocking applique la réaction blocking_detection au bilan des codes
// httpx : réduit le débit partagé (sauf en alert_only) pour protéger les
// modules aval, et log la raison. Ne tue jamais le scan depuis alive (voir
// probeHTTPX) ; un abort global relève du canari.
func (m *Module) reactToBlocking(count403, count429 int) {
	bd := m.cfg.BlockingDetection
	// Les 403 d'httpx viennent d'hôtes DISTINCTS sondés une fois chacun : des
	// endpoints interdits/confidentiels par design (admin, staging, panels), PAS
	// un rate-limit. On les signale pour info sans jamais réduire le débit —
	// sinon faux positif qui bride tout l'aval. Seul le 429 déclenche.
	if count403 > 0 {
		warn("%d host(s) returned HTTP 403 — likely access-controlled/forbidden endpoints, not rate-limiting (no throttle)", count403)
	}
	action, reason := ratelimit.AggregateAction(count429, bd.MaxConsecutive429, bd.OnTrigger)
	switch action {
	case ratelimit.ActionAlertOnly:
		warn("blocking likely: %s (alert only, not reducing rate)", reason)
	case ratelimit.ActionAbort, ratelimit.ActionPauseAndReduce:
		m.cfg.ReduceRPS(bd.ReduceFactor)
		warn("blocking likely: %s — reduced downstream rate (factor now %.2f)", reason, m.cfg.RPSFactor())
	}
}

// runWhatweb écrit son propre fichier via --log-brief (RECON.md), puis on le
// relit pour fusionner dans tech (best-effort : le format "brief" de
// whatweb est en texte libre, on garde la ligne brute par host plutôt que
// de la parser finement).
func (m *Module) runWhatweb(ctx context.Context, aliveSubsPath, outputDir string, tech map[string]*techInfo) {
	logPath := filepath.Join(outputDir, "whatweb_results.txt")
	args := []string{"-i", aliveSubsPath, "-a", "3", "-t", fmt.Sprintf("%d", m.cfg.ThreadsFor(Name)), "--log-brief=" + logPath}
	if _, err := m.run.Run(ctx, "whatweb", args, nil); err != nil {
		warn("whatweb failed (continuing): %v", err)
	}
	for host, raw := range parseWhatweb(readLines(logPath)) {
		t, ok := tech[host]
		if !ok {
			t = &techInfo{Host: host}
			tech[host] = t
		}
		t.WhatwebRaw = raw
	}
}

// parseWhatweb associe à chaque host la ligne `whatweb --log-brief` la plus
// informative. whatweb en émet plusieurs par host (http/https, 301 puis 200,
// avec/sans slash final) : on garde la plus longue, celle qui porte le plus
// de plugins (le 200 final plutôt qu'un 301 de redirection). La ligne est au
// format "`<url> [<status>] Plugin[..], Plugin2[..], ...`", d'où le host pris
// sur le premier champ.
func parseWhatweb(lines []string) map[string]string {
	out := map[string]string{}
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		host := hostOf(strings.SplitN(line, " ", 2)[0])
		if host == "" {
			continue
		}
		if len(line) > len(out[host]) {
			out[host] = line
		}
	}
	return out
}

// webanalyzeResult modélise `webanalyze -output json` (un objet par host).
type webanalyzeResult struct {
	Hostname string `json:"hostname"`
	Matches  []struct {
		AppName string `json:"app_name"`
	} `json:"matches"`
}

func (m *Module) runWebanalyze(ctx context.Context, aliveSubsPath, outputDir string, tech map[string]*techInfo) {
	args := []string{"-hosts", aliveSubsPath, "-output", "json"}
	// Par défaut webanalyze cherche technologies.json dans le CWD, ce qui rend
	// le binaire non portable. Si tool_paths.webanalyze_apps est renseigné
	// (chemin absolu, résolu par config), on le passe via -apps pour ne plus
	// dépendre du répertoire de lancement.
	if apps, ok := m.cfg.ToolPath("webanalyze_apps"); ok {
		args = append(args, "-apps", apps)
	}
	result, err := m.run.Run(ctx, "webanalyze", args, nil)
	if err != nil {
		warn("webanalyze failed (continuing): %v", err)
		return
	}
	resultPath := filepath.Join(outputDir, "webanalyze_results.json")
	if err := os.WriteFile(resultPath, []byte(result.Stdout), 0o644); err != nil {
		warn("writing webanalyze_results.json (continuing): %v", err)
	}

	for _, rec := range parseWebanalyze(result.Stdout) {
		host := hostOf(rec.Hostname)
		if host == "" {
			continue
		}
		t, ok := tech[host]
		if !ok {
			t = &techInfo{Host: host}
			tech[host] = t
		}
		for _, match := range rec.Matches {
			t.Tech = appendUnique(t.Tech, match.AppName)
		}
	}
}

// parseWebanalyze lit la sortie de `webanalyze -output json`, qui est du
// JSONL (un objet par host et par ligne), précédé d'une bannière
// (`:: webanalyze …`) : surtout PAS un tableau JSON global. On parse donc
// ligne par ligne et on ignore toute ligne qui n'est pas un objet JSON
// (bannière, lignes vides), comme pour httpx.
func parseWebanalyze(stdout string) []webanalyzeResult {
	var out []webanalyzeResult
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var rec webanalyzeResult
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		out = append(out, rec)
	}
	return out
}

func (m *Module) runGowitness(ctx context.Context, aliveSubsPath, screenshotsDir string) {
	if err := os.MkdirAll(screenshotsDir, 0o755); err != nil {
		warn("creating screenshots dir (continuing): %v", err)
		return
	}
	// gowitness v3 : sous-commande `scan file`, screenshots via --screenshot-path
	// (l'ancienne CLI v2 `gowitness file -f ... -P ...` n'existe plus et échoue).
	gctx, cancel := context.WithTimeout(ctx, gowitnessTimeout)
	defer cancel()
	args := []string{"scan", "file", "-f", aliveSubsPath, "--screenshot-path", screenshotsDir, "--no-http"}
	if _, err := m.run.Run(gctx, "gowitness", args, nil); err != nil {
		if errors.Is(gctx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			warn("gowitness a atteint son timeout dédié de %s (continuing), screenshots déjà capturés gardés", gowitnessTimeout)
		} else {
			warn("gowitness failed (continuing): %v", err)
		}
	}
}

// hostOf renvoie le premier candidat non vide de raw, sans schéma/port/slash
// final, pour normaliser les clés utilisées à travers httpx/whatweb/webanalyze
// (qui n'ont pas forcément le même format de sortie pour un même host).
func hostOf(candidates ...string) string {
	for _, raw := range candidates {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			return strings.ToLower(u.Hostname())
		}
		return strings.ToLower(strings.TrimSuffix(raw, "/"))
	}
	return ""
}

func appendUnique(list []string, v string) []string {
	if v == "" {
		return list
	}
	for _, existing := range list {
		if existing == v {
			return list
		}
	}
	return append(list, v)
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

func writeJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func warn(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "alive: "+format+"\n", args...)
}
