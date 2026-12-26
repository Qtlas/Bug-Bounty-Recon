// Package takeover implémente M13 (subdomain_takeover_check), voir
// RECON.md. Deux branches indépendantes en parallèle : subzy (détection
// directe de takeover) et dnsx -cname (les CNAME bruts, pour investigation
// manuelle des cas que subzy ne connaît pas encore).
package takeover

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/sync/errgroup"

	"reconmcp/internal/config"
	"reconmcp/internal/modules"
	"reconmcp/internal/ratelimit"
	"reconmcp/internal/runner"
)

// ansiRe retire les séquences d'échappement ANSI (couleurs) que subzy et dnsx
// émettent, pour garder des fichiers de sortie propres et des comparaisons de
// texte fiables.
var ansiRe = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func stripANSI(s string) string { return ansiRe.ReplaceAllString(s, "") }

const Name = "takeover"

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

func (m *Module) Run(ctx context.Context, in modules.Input) (modules.Output, error) {
	allSubsPath := filepath.Join(in.OutputDir, "all_subs.txt")
	if len(readLines(allSubsPath)) == 0 {
		return modules.Output{}, modules.NoInput(fmt.Sprintf("takeover: %s is empty or missing (run merge_resolve first)", allSubsPath))
	}

	takeoverPath := filepath.Join(in.OutputDir, "takeover_candidates.txt")
	dnsRecordsPath := filepath.Join(in.OutputDir, "dns_records.txt")

	var candidateCount, recordCount int
	var g errgroup.Group
	g.Go(func() error {
		candidateCount = m.runSubzy(ctx, allSubsPath, takeoverPath)
		return nil
	})
	g.Go(func() error {
		recordCount = m.runDnsxCname(ctx, allSubsPath, dnsRecordsPath)
		return nil
	})
	g.Wait()

	return modules.Output{
		Files: map[string]string{
			"takeover_candidates": takeoverPath,
			"dns_records":         dnsRecordsPath,
		},
		Summary: fmt.Sprintf("%d takeover candidates, %d CNAME records checked", candidateCount, recordCount),
		Count:   candidateCount,
	}, nil
}

func (m *Module) runSubzy(ctx context.Context, allSubsPath, outPath string) int {
	args := []string{"run", "--targets", allSubsPath, "--hide_fails", "--vuln"}
	result, err := m.run.Run(ctx, "subzy", args, nil)
	if err != nil {
		warn("subzy failed (continuing): %v", err)
		return 0
	}
	// subzy émet des lignes de STATUT sur stdout (ex. "[ * ] Fingerprints found;
	// checking integrity with an upstream") qu'il ne faut PAS compter comme des
	// takeovers : on ne garde que les lignes marquées VULNERABLE (hors "NOT
	// VULNERABLE"), ANSI retiré. Sinon un run sans vrai takeover remonte quand
	// même la ligne de statut comme "1 candidate" (faux positif).
	var candidates []string
	for _, l := range splitNonEmpty(result.Stdout) {
		clean := strings.TrimSpace(stripANSI(l))
		up := strings.ToUpper(clean)
		if strings.Contains(up, "VULNERABLE") && !strings.Contains(up, "NOT VULNERABLE") {
			candidates = append(candidates, clean)
		}
	}
	if err := writeLines(outPath, candidates); err != nil {
		warn("writing takeover_candidates.txt (continuing): %v", err)
	}
	return len(candidates)
}

func (m *Module) runDnsxCname(ctx context.Context, allSubsPath, outPath string) int {
	args := []string{"-retry", "3", "-cname", "-l", allSubsPath, "-resp", "-silent"}
	// Requêtes DNS vers résolveurs (pas la cible) : débit DNS dédié, hors
	// plafond HTTP et hors canari (voir config.DNSRPSFor).
	args = append(args, ratelimit.ToolRateArgs("dnsx", m.cfg.DNSRPSFor(Name))...)
	result, err := m.run.Run(ctx, "dnsx", args, nil)
	if err != nil {
		warn("dnsx -cname failed (continuing): %v", err)
		return 0
	}
	// dnsx colorise sa sortie (CNAME en couleur) : on retire l'ANSI pour un
	// dns_records.txt propre et grep-able.
	var lines []string
	for _, l := range splitNonEmpty(result.Stdout) {
		lines = append(lines, strings.TrimSpace(stripANSI(l)))
	}
	if err := writeLines(outPath, lines); err != nil {
		warn("writing dns_records.txt (continuing): %v", err)
	}
	return len(lines)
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
	fmt.Fprintf(os.Stderr, "takeover: "+format+"\n", args...)
}
