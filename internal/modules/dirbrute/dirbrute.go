// Package dirbrute implémente M9 (dir_bruteforce_sensitive), voir RECON.md.
// Trois branches indépendantes en parallèle : dirsearch (ou feroxbuster si
// modules.fast_dirbrute, alternative vitesse documentée), un grep sur
// waybackurls pour les fichiers sensibles, bfac par host.
package dirbrute

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"reconmcp/internal/config"
	"reconmcp/internal/modules"
	"reconmcp/internal/ratelimit"
	"reconmcp/internal/runner"
)

const Name = "dirbrute"

// dirBruteTimeout borne l'étape de bruteforce de répertoires (dirsearch sur
// toute la liste, ou feroxbuster par host). Un bruteforce de chemins avec une
// grosse wordlist sur plusieurs hosts est le cas type qui sature le budget
// global de 30 min ; on lui donne son propre deadline. dirsearch écrit en
// continu via -o (partiel gardé sur disque) ; pour feroxbuster on conserve le
// stdout partiel déjà collecté.
const dirBruteTimeout = 15 * time.Minute

var sensitiveExtRe = regexp.MustCompile(`(?i)\.(sql|bak|env|pem|key|git|log|DS_Store)(\?|$)`)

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
	if m.cfg.Wordlists.Web == "" {
		return modules.Output{}, fmt.Errorf("dirbrute: wordlists.web is required")
	}
	aliveSubsPath := filepath.Join(in.OutputDir, "alive_subs.txt")
	hosts := readLines(aliveSubsPath)
	if len(hosts) == 0 {
		return modules.Output{}, modules.NoInput(fmt.Sprintf("dirbrute: %s is empty or missing (run alive first)", aliveSubsPath))
	}

	dirsearchPath := filepath.Join(in.OutputDir, "dirsearch_all.txt")
	sensitivePath := filepath.Join(in.OutputDir, "sensitive_wayback.txt")
	bfacPath := filepath.Join(in.OutputDir, "bfac_results.txt")

	var g errgroup.Group
	g.Go(func() error { m.runDirBrute(ctx, aliveSubsPath, hosts, dirsearchPath); return nil })
	g.Go(func() error { m.runSensitiveWayback(ctx, in.Domain, sensitivePath); return nil })
	g.Go(func() error { m.runBfac(ctx, hosts, bfacPath); return nil })
	g.Wait()

	return modules.Output{
		Files: map[string]string{
			"dirsearch_all":     dirsearchPath,
			"sensitive_wayback": sensitivePath,
			"bfac_results":      bfacPath,
		},
		Summary: fmt.Sprintf("dir bruteforce + sensitive files check over %d hosts (fast_dirbrute=%v)", len(hosts), m.cfg.Modules.FastDirbrute),
	}, nil
}

// runDirBrute utilise feroxbuster par host si modules.fast_dirbrute est
// activé (RECON.md : "alternative vitesse"), dirsearch sur toute la liste
// sinon (comportement par défaut).
func (m *Module) runDirBrute(ctx context.Context, aliveSubsPath string, hosts []string, outPath string) {
	ctx, cancel := context.WithTimeout(ctx, dirBruteTimeout)
	defer cancel()

	if !m.cfg.Modules.FastDirbrute {
		args := []string{"-l", aliveSubsPath, "--full-url", "-e", "php,env,json,yaml,bak,zip,sql,conf", "-o", outPath}
		args = append(args, ratelimit.ToolRateArgs("dirsearch", m.cfg.RPSFor(Name))...)
		if _, err := m.run.Run(ctx, "dirsearch", args, nil); err != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				warn("dirsearch a atteint le timeout dédié de %s (continuing), partiel écrit par -o gardé", dirBruteTimeout)
			} else {
				warn("dirsearch failed (continuing): %v", err)
			}
		}
		return
	}

	threads := m.cfg.ThreadsFor(Name)
	if threads <= 0 {
		threads = 10
	}
	sem := make(chan struct{}, threads)
	var mu sync.Mutex
	var lines []string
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
			args := []string{
				"-u", "https://" + host, "-w", m.cfg.Wordlists.Web, "-t", "300", "-k", "-d", "3",
				"-x", "php,html,json,js,log,txt,bak,old,zip,tar,gz", "-q",
			}
			args = append(args, ratelimit.ToolRateArgs("feroxbuster", m.cfg.RPSFor(Name))...)
			result, err := m.run.Run(ctx, "feroxbuster", args, nil)
			// Garde le partiel même sur erreur (timeout dédié / non-zéro) :
			// feroxbuster a pu trouver des chemins avant d'être coupé.
			if result != nil {
				if partial := splitNonEmpty(result.Stdout); len(partial) > 0 {
					mu.Lock()
					lines = append(lines, partial...)
					mu.Unlock()
				}
			}
			if err != nil {
				warn("feroxbuster on %s failed (continuing): %v", host, err)
			}
			return nil
		})
	}
	g.Wait()
	if err := writeLines(outPath, lines); err != nil {
		warn("writing dirsearch_all.txt (continuing): %v", err)
	}
}

func (m *Module) runSensitiveWayback(ctx context.Context, domain, outPath string) {
	if domain == "" {
		return
	}
	result, err := m.run.Run(ctx, "waybackurls", []string{domain}, nil)
	if err != nil {
		warn("waybackurls failed (continuing): %v", err)
		return
	}
	found := make(map[string]struct{})
	for _, line := range splitNonEmpty(result.Stdout) {
		if sensitiveExtRe.MatchString(line) {
			found[line] = struct{}{}
		}
	}
	lines := make([]string, 0, len(found))
	for l := range found {
		lines = append(lines, l)
	}
	sort.Strings(lines)
	if err := writeLines(outPath, lines); err != nil {
		warn("writing sensitive_wayback.txt (continuing): %v", err)
	}
}

func (m *Module) runBfac(ctx context.Context, hosts []string, outPath string) {
	threads := m.cfg.ThreadsFor(Name)
	if threads <= 0 {
		threads = 10
	}
	sem := make(chan struct{}, threads)
	var mu sync.Mutex
	var lines []string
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
			args := []string{"--url", "https://" + host, "--detection-technique", "all", "--exclude-status-codes", "404,500"}
			result, err := m.run.Run(ctx, "bfac", args, nil)
			if err != nil {
				warn("bfac on %s failed (continuing): %v", host, err)
				return nil
			}
			if out := strings.TrimSpace(result.Stdout); out != "" {
				mu.Lock()
				lines = append(lines, "== "+host+" ==")
				lines = append(lines, splitNonEmpty(out)...)
				mu.Unlock()
			}
			return nil
		})
	}
	g.Wait()
	if err := writeLines(outPath, lines); err != nil {
		warn("writing bfac_results.txt (continuing): %v", err)
	}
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
	fmt.Fprintf(os.Stderr, "dirbrute: "+format+"\n", args...)
}
