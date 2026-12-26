// Package paramdiscover implémente M15 (param_discovery), ajouté hors du
// RECON.md d'origine (voir STATE.md 2026-12-26). Il cherche des paramètres HTTP
// cachés avec arjun sur les endpoints à fort potentiel repérés par M7 (api /
// admin / auth / upload), fallback sur les hosts vivants. Les params cachés
// alimentent IDOR / SSRF / LFI / open-redirect, souvent manqués par le reste
// du pipeline.
//
// Module ACTIF (il frappe la target) et OPT-IN : exclu du `scan` par défaut,
// activé par modules.paramdiscover (voir pipeline.DefaultScanModules).
package paramdiscover

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"reconmcp/internal/config"
	"reconmcp/internal/modules"
	"reconmcp/internal/runner"
)

const Name = "paramdiscover"

// maxTargets borne le nombre d'URLs passées à arjun : arjun envoie beaucoup de
// requêtes par cible, une liste non bornée ferait exploser le temps et le
// risque de 429. Les endpoints sont déjà filtrés par catégorie (M7).
const maxTargets = 500

// defaultTimeout borne arjun indépendamment du budget global (30 min) : même
// sur des cibles ciblées, arjun est très gourmand en requêtes et peut traîner ;
// on ne veut pas qu'il bloque toute la fin du pipeline.
const defaultTimeout = 10 * time.Minute

type Module struct {
	cfg *config.Config
	run *runner.Runner
}

func New(cfg *config.Config, r *runner.Runner) *Module {
	return &Module{cfg: cfg, run: r}
}

func (m *Module) Name() string { return Name }

// DependsOn : consomme les catégories d'URLs de M7.
func (m *Module) DependsOn() []string { return []string{"urldiscovery"} }

// sourceFiles : endpoints à plus fort potentiel de paramètres cachés, par
// ordre de priorité. Si aucun n'existe (M7 n'a rien catégorisé), le module skip
// plutôt que de lancer arjun sur TOUS les hôtes vivants : probe trop lourd (une
// rafale de requêtes par racine) pour peu de signal, et M15 vise les endpoints
// à valeur, pas les racines.
var sourceFiles = []string{"api_urls.txt", "admin_urls.txt", "auth_urls.txt", "upload_urls.txt"}

func (m *Module) Run(ctx context.Context, in modules.Input) (modules.Output, error) {
	targets := m.collectTargets(in.OutputDir)
	if len(targets) == 0 {
		return modules.Output{}, modules.NoInput("paramdiscover: no api/admin/auth/upload URLs from urldiscovery (M7) to probe; not falling back to all alive hosts (arjun on every root is too request-heavy for too little signal)")
	}
	if len(targets) > maxTargets {
		warn("%d candidate URLs, capping to %d (arjun is request-heavy)", len(targets), maxTargets)
		targets = targets[:maxTargets]
	}

	inPath := filepath.Join(in.OutputDir, "paramdiscover_targets.txt")
	if err := writeLines(inPath, targets); err != nil {
		return modules.Output{}, fmt.Errorf("paramdiscover: writing targets: %w", err)
	}
	outPath := filepath.Join(in.OutputDir, "params_found.txt")

	// -i : liste d'URLs. -oT : sortie texte. -t : threads. Pas de flag de débit
	// ajouté (non confronté au --help d'arjun) ; module opt-in et borné.
	args := []string{"-i", inPath, "-oT", outPath, "-t", fmt.Sprintf("%d", m.cfg.ThreadsFor(Name))}
	actx, cancel := context.WithTimeout(ctx, defaultTimeout)
	defer cancel()
	if _, err := m.run.Run(actx, "arjun", args, nil); err != nil {
		if actx.Err() == context.DeadlineExceeded {
			warn("arjun exceeded its dedicated %s budget (partial results kept, continuing)", defaultTimeout)
		} else {
			warn("arjun failed (continuing): %v", err)
		}
	}

	found := readLines(outPath)
	return modules.Output{
		Files:   map[string]string{"params_found": outPath, "paramdiscover_targets": inPath},
		Summary: fmt.Sprintf("arjun on %d endpoints, %d lines of params found", len(targets), len(found)),
		Count:   len(found),
	}, nil
}

// collectTargets fusionne les catégories d'URLs à fort potentiel de M7. Pas de
// fallback sur alive_subs : voir sourceFiles (skip si vide, plutôt que bruter
// toutes les racines vivantes).
func (m *Module) collectTargets(outputDir string) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(u string) {
		if u == "" {
			return
		}
		if _, ok := seen[u]; ok {
			return
		}
		seen[u] = struct{}{}
		out = append(out, u)
	}
	for _, name := range sourceFiles {
		for _, u := range readLines(filepath.Join(outputDir, name)) {
			add(u)
		}
	}
	sort.Strings(out)
	return out
}

func readLines(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range strings.Split(string(data), "\n") {
		if l = strings.TrimSpace(l); l != "" {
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
	fmt.Fprintf(os.Stderr, "paramdiscover: "+format+"\n", args...)
}
