// Package vhost implémente M6 (vhost_enum), voir RECON.md. Fuzzing du
// header Host sur les IPs découvertes par M3 (+ M4 en best-effort, les deux
// étant des branches sœurs de M6 dans le graphe, pas garanties finies en
// même temps), un ffuf par IP en parallèle (borné par ThreadsFor), plus
// hosthunter (script Python, voir config.ToolPath("hosthunter")).
package vhost

import (
	"context"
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
	"reconmcp/internal/ratelimit"
	"reconmcp/internal/runner"
)

const Name = "vhost"

var ffufLineRe = regexp.MustCompile(`^(\S+)\s+\[Status:\s*(\d+)`)

type Module struct {
	cfg *config.Config
	run *runner.Runner
}

func New(cfg *config.Config, r *runner.Runner) *Module {
	return &Module{cfg: cfg, run: r}
}

func (m *Module) Name() string { return Name }

// DependsOn : ["alive"], comme M4/M7/M13, siblings du fan-out après M5 dans
// le graphe de RECON.md. ips_asn.txt (M3) est garanti prêt (M3 -> merge ->
// M5 dans la chaîne), origin_ip_candidates.txt (M4) est un bonus lu en
// best-effort seulement s'il existe déjà.
func (m *Module) DependsOn() []string { return []string{"alive"} }

func (m *Module) Run(ctx context.Context, in modules.Input) (modules.Output, error) {
	if m.cfg.Wordlists.DNS == "" {
		return modules.Output{}, fmt.Errorf("vhost: wordlists.dns is required")
	}

	ips := dedupSorted(append(
		readLines(filepath.Join(in.OutputDir, "ips_asn.txt")),
		readLines(filepath.Join(in.OutputDir, "origin_ip_candidates.txt"))...,
	))
	if len(ips) == 0 {
		return modules.Output{}, modules.NoInput("vhost: no IPs found in ips_asn.txt (run infra first)")
	}

	found := make(map[string]struct{})
	var mu sync.Mutex
	collect := func(host string) {
		mu.Lock()
		found[host] = struct{}{}
		mu.Unlock()
	}

	var g errgroup.Group
	g.Go(func() error {
		m.fuzzHosts(ctx, ips, in.Domain, collect)
		return nil
	})
	g.Go(func() error {
		m.runHostHunter(ctx, ips, in.OutputDir, collect)
		return nil
	})
	g.Wait()

	vhosts := make([]string, 0, len(found))
	for h := range found {
		vhosts = append(vhosts, h)
	}
	sort.Strings(vhosts)

	outPath := filepath.Join(in.OutputDir, "vhosts_found.txt")
	if err := writeLines(outPath, vhosts); err != nil {
		return modules.Output{}, fmt.Errorf("vhost: writing vhosts_found.txt: %w", err)
	}

	return modules.Output{
		Files:   map[string]string{"vhosts_found": outPath},
		Summary: fmt.Sprintf("%d vhosts found across %d IPs", len(vhosts), len(ips)),
		Count:   len(vhosts),
	}, nil
}

// fuzzHosts lance un ffuf par IP (Host-header fuzzing), borné par
// ThreadsFor(Name) IPs en vol simultanément (chaque ffuf gère lui-même son
// propre -t interne via le thread count passé en argument). Un Detector de
// blocage par IP : pas de compteur partagé entre process concurrents (voir
// internal/ratelimit, non thread-safe par construction).
func (m *Module) fuzzHosts(ctx context.Context, ips []string, domain string, collect func(string)) {
	if domain == "" {
		return
	}
	threads := m.cfg.ThreadsFor(Name)
	if threads <= 0 {
		threads = 10
	}
	sem := make(chan struct{}, threads)

	var g errgroup.Group
	for _, ip := range ips {
		ip := ip
		g.Go(func() error {
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return nil
			}
			defer func() { <-sem }()
			m.fuzzOneIP(ctx, ip, domain, collect)
			return nil
		})
	}
	g.Wait()
}

func (m *Module) fuzzOneIP(ctx context.Context, ip, domain string, collect func(string)) {
	args := []string{
		"-u", "https://" + ip,
		"-w", m.cfg.Wordlists.DNS,
		"-H", "Host: FUZZ." + domain,
		"-fs", "0",
		"-mc", "200,301,302,401,403",
		"-s",
	}
	args = append(args, ratelimit.ToolRateArgs("ffuf", m.cfg.RPSFor(Name))...)
	detector := ratelimit.NewDetector(m.cfg.BlockingDetection.MaxConsecutive403, m.cfg.BlockingDetection.MaxConsecutive429, m.cfg.BlockingDetection.OnTrigger)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	_, err := m.run.Run(runCtx, "ffuf", args, func(line string) {
		match := ffufLineRe.FindStringSubmatch(strings.TrimSpace(line))
		if match == nil {
			return
		}
		var status int
		fmt.Sscanf(match[2], "%d", &status)
		collect(strings.ToLower(match[1]) + "." + domain + " (via " + ip + ")")

		switch detector.Observe(status) {
		case ratelimit.ActionAbort:
			warn("blocking detected on %s (status %d), aborting per blocking_detection.on_trigger=abort", ip, status)
			cancel()
		case ratelimit.ActionPauseAndReduce:
			// Réduit le débit partagé pour les IP/modules démarrés ensuite :
			// l'appel ffuf en vol sur cette IP garde son -rate (pas re-bridable),
			// mais les goroutines qui démarrent après liront le plafond abaissé.
			// Pas de sleep bloquant ici : chaque IP tourne dans sa propre
			// goroutine, un sleep local ne ralentirait que cette branche.
			m.cfg.ReduceRPS(m.cfg.BlockingDetection.ReduceFactor)
			warn("blocking detected on %s, reduced shared rate (factor now %.2f)", ip, m.cfg.RPSFactor())
		case ratelimit.ActionAlertOnly:
			warn("blocking detected on %s (alert only, continuing)", ip)
		}
	})
	if err != nil && ctx.Err() == nil {
		warn("ffuf on %s failed (continuing): %v", ip, err)
	}
}

// runHostHunter écrit la liste d'IPs fusionnée dans un fichier temporaire
// (hosthunter attend un fichier en argument, pas stdin, voir RECON.md) puis
// lance le script (config.ToolPath("hosthunter")).
func (m *Module) runHostHunter(ctx context.Context, ips []string, outputDir string, collect func(string)) {
	scriptPath, ok := m.cfg.ToolPath("hosthunter")
	if !ok {
		warn("tool_paths.hosthunter not configured, skipping (see RECON.md M6)")
		return
	}
	ipsPath := filepath.Join(outputDir, "vhost_ips.txt")
	if err := writeLines(ipsPath, ips); err != nil {
		warn("writing vhost_ips.txt for hosthunter (continuing): %v", err)
		return
	}
	bin, args, _ := runner.PythonScript(scriptPath, []string{ipsPath})
	result, err := m.run.Run(ctx, bin, args, nil)
	if err != nil {
		warn("hosthunter failed (continuing): %v", err)
		return
	}
	for _, line := range strings.Split(result.Stdout, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			collect(line)
		}
	}
}

func dedupSorted(lines []string) []string {
	set := make(map[string]struct{}, len(lines))
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l != "" {
			set[l] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for l := range set {
		out = append(out, l)
	}
	sort.Strings(out)
	return out
}

func readLines(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return strings.Split(string(data), "\n")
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
	fmt.Fprintf(os.Stderr, "vhost: "+format+"\n", args...)
}
