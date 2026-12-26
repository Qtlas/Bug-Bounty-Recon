// Package merge implémente merge_and_resolve (Phase 5 partie 1), voir
// RECON.md. Point de convergence entre la branche subdomain enum (M1+M2) et
// la branche infra (M3) : fusionne tous les subs_*.txt + ptr_domains.txt en
// un seul all_subs.txt dédupliqué, consommé par M5 (hub central) et par M13.
package merge

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"reconmcp/internal/config"
	"reconmcp/internal/modules"
	"reconmcp/internal/runner"
)

const Name = "merge_resolve"

// sourceFiles liste, par ordre de préférence d'affichage, les fichiers que
// les modules précédents peuvent avoir produits. Un fichier absent (module
// pas lancé, ou lancé sans résultat) est ignoré sans erreur : merge doit
// fonctionner même avec un sous-ensemble de M1/M2/M3 déjà exécuté.
var sourceFiles = []string{
	"subs_passive.txt",        // M1
	"subs_bruteforce.txt",     // M2
	"subs_permuted_alive.txt", // M2
	"ptr_domains.txt",         // M3
	"subs_tlsx.txt",           // M12 (SAN/CN des certs TLS)
}

type Module struct {
	cfg *config.Config
	run *runner.Runner
}

func New(cfg *config.Config, r *runner.Runner) *Module {
	return &Module{cfg: cfg, run: r}
}

func (m *Module) Name() string { return Name }

// DependsOn : attend M2 (qui dépend déjà de M1), M3, et M12 tlsx (source de
// subs dérivée des IPs de M3), les branches qui convergent ici avant M5.
func (m *Module) DependsOn() []string { return []string{"activebrute", "infra", "tlsx"} }

func (m *Module) Run(ctx context.Context, in modules.Input) (modules.Output, error) {
	found := make(map[string]struct{})
	var present []string
	for _, name := range sourceFiles {
		path := filepath.Join(in.OutputDir, name)
		lines, err := readLines(path)
		if err != nil {
			continue // fichier absent : module source pas lancé, pas une erreur
		}
		present = append(present, name)
		for _, l := range lines {
			found[strings.ToLower(strings.TrimSpace(l))] = struct{}{}
		}
	}

	subs := make([]string, 0, len(found))
	for s := range found {
		if s != "" {
			subs = append(subs, s)
		}
	}
	sort.Strings(subs)

	outPath := filepath.Join(in.OutputDir, "all_subs.txt")
	if err := writeLines(outPath, subs); err != nil {
		return modules.Output{}, fmt.Errorf("merge_resolve: writing all_subs.txt: %w", err)
	}

	return modules.Output{
		Files:   map[string]string{"all_subs": outPath},
		Summary: fmt.Sprintf("%d unique hosts merged from %s", len(subs), strings.Join(present, ", ")),
		Count:   len(subs),
	}, nil
}

func readLines(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return strings.Split(string(data), "\n"), nil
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
