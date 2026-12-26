// Package pipeline est l'orchestrateur multi-modules : il construit le
// graphe de dépendances à partir de modules.Module.DependsOn() et lance en
// parallèle toutes les branches indépendantes (le niveau de parallélisme
// "pipeline" documenté dans RECON.md, en plus du niveau intra-module et du
// niveau commande -t threads déjà en place). Registry est le seul endroit à
// toucher pour câbler un nouveau module dans `recon-cli scan`.
package pipeline

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"reconmcp/internal/config"
	"reconmcp/internal/modules"
	"reconmcp/internal/modules/activebrute"
	"reconmcp/internal/modules/alive"
	"reconmcp/internal/modules/cloudenum"
	"reconmcp/internal/modules/dirbrute"
	"reconmcp/internal/modules/githubintel"
	"reconmcp/internal/modules/infra"
	"reconmcp/internal/modules/jsanalysis"
	"reconmcp/internal/modules/merge"
	"reconmcp/internal/modules/originip"
	"reconmcp/internal/modules/osintdork"
	"reconmcp/internal/modules/paramdiscover"
	"reconmcp/internal/modules/passive"
	"reconmcp/internal/modules/portscan"
	"reconmcp/internal/modules/takeover"
	"reconmcp/internal/modules/tlsx"
	"reconmcp/internal/modules/urldiscovery"
	"reconmcp/internal/modules/vhost"
	"reconmcp/internal/runner"
	"reconmcp/internal/state"
)

// Factory construit un module à partir de la config et d'un runner qui lui
// est propre (chaque module peut avoir un timeout par commande différent,
// voir config.TimeoutFor).
type Factory func(cfg *config.Config, r *runner.Runner) modules.Module

// Registry liste tous les modules câblés dans le pipeline. Ajouter un
// module = l'enregistrer ici ; le graphe de dépendances vient de son
// DependsOn(), `recon-cli run`/`scan` n'ont rien d'autre à connaître. Ordre
// d'enregistrement sans importance (celui d'exécution vient du DAG), listé
// ici dans l'ordre du graphe de RECON.md pour la lisibilité.
var Registry = map[string]Factory{
	passive.Name:       func(cfg *config.Config, r *runner.Runner) modules.Module { return passive.New(cfg, r) },
	activebrute.Name:   func(cfg *config.Config, r *runner.Runner) modules.Module { return activebrute.New(cfg, r) },
	infra.Name:         func(cfg *config.Config, r *runner.Runner) modules.Module { return infra.New(cfg, r) },
	tlsx.Name:          func(cfg *config.Config, r *runner.Runner) modules.Module { return tlsx.New(cfg, r) },
	merge.Name:         func(cfg *config.Config, r *runner.Runner) modules.Module { return merge.New(cfg, r) },
	alive.Name:         func(cfg *config.Config, r *runner.Runner) modules.Module { return alive.New(cfg, r) },
	originip.Name:      func(cfg *config.Config, r *runner.Runner) modules.Module { return originip.New(cfg, r) },
	vhost.Name:         func(cfg *config.Config, r *runner.Runner) modules.Module { return vhost.New(cfg, r) },
	urldiscovery.Name:  func(cfg *config.Config, r *runner.Runner) modules.Module { return urldiscovery.New(cfg, r) },
	jsanalysis.Name:    func(cfg *config.Config, r *runner.Runner) modules.Module { return jsanalysis.New(cfg, r) },
	dirbrute.Name:      func(cfg *config.Config, r *runner.Runner) modules.Module { return dirbrute.New(cfg, r) },
	githubintel.Name:   func(cfg *config.Config, r *runner.Runner) modules.Module { return githubintel.New(cfg, r) },
	cloudenum.Name:     func(cfg *config.Config, r *runner.Runner) modules.Module { return cloudenum.New(cfg, r) },
	portscan.Name:      func(cfg *config.Config, r *runner.Runner) modules.Module { return portscan.New(cfg, r) },
	takeover.Name:      func(cfg *config.Config, r *runner.Runner) modules.Module { return takeover.New(cfg, r) },
	osintdork.Name:     func(cfg *config.Config, r *runner.Runner) modules.Module { return osintdork.New(cfg, r) },
	paramdiscover.Name: func(cfg *config.Config, r *runner.Runner) modules.Module { return paramdiscover.New(cfg, r) },
}

// Names renvoie tous les modules enregistrés, triés. Sélection utilisée par
// `--modules` absent sur `run`/MCP et base de DefaultScanModules.
func Names() []string {
	names := make([]string, 0, len(Registry))
	for name := range Registry {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// optInEnabled associe chaque module opt-in au toggle config qui le réactive.
// Ces modules sont exclus du `scan` par défaut car actifs/bruyants/fragiles :
// vhost (ffuf Host-header par IP), dirbrute (bruteforce répertoires, 429),
// osintdork (scraping HTML DuckDuckGo fragile), paramdiscover (arjun, actif).
// Ils restent lançables explicitement via `run <module>`, `--modules`, ou MCP.
func optInEnabled(cfg *config.Config) map[string]bool {
	return map[string]bool{
		"vhost":         cfg.Modules.Vhost,
		"dirbrute":      cfg.Modules.Dirbrute,
		"osintdork":     cfg.Modules.OsintDork,
		"paramdiscover": cfg.Modules.ParamDiscover,
	}
}

// DefaultScanModules renvoie la sélection par défaut de `recon-cli scan` et de
// `recon_scan` (MCP) quand aucun `--modules` n'est donné : tous les modules
// enregistrés, moins les modules opt-in dont le toggle est désactivé.
func DefaultScanModules(cfg *config.Config) []string {
	optin := optInEnabled(cfg)
	var out []string
	for _, name := range Names() {
		if enabled, isOptIn := optin[name]; isOptIn && !enabled {
			continue
		}
		out = append(out, name)
	}
	return out
}

// RunOne exécute un seul module hors DAG (ses dépendances sont supposées
// déjà sur disque) et enregistre son résultat dans st via Record — succès
// comme échec. N'appelle pas st.Save : à l'appelant de persister quand il
// est prêt. Partagé tel quel par `recon-cli run <module>` et le handler MCP
// du même module, pour que CLI et MCP exécutent exactement le même chemin.
func RunOne(ctx context.Context, cfg *config.Config, name string, in modules.Input, st *state.State) (modules.Output, error) {
	factory, ok := Registry[name]
	if !ok {
		return modules.Output{}, fmt.Errorf("unknown module %q", name)
	}
	mod := factory(cfg, runner.New(cfg.TimeoutFor(name)))
	started := time.Now()
	out, runErr := mod.Run(ctx, in)
	finished := time.Now()
	st.Record(name, started, finished, out, runErr)
	return out, runErr
}

// Run exécute les modules `selected` en respectant leurs dépendances :
// chaque module attend que ses dépendances *sélectionnées* se terminent
// avec succès avant de démarrer, mais les branches indépendantes du DAG
// tournent en parallèle. Une dépendance absente de `selected` est
// considérée déjà satisfaite (ex. relancer M2 seul avec un
// subs_passive.txt déjà présent sur disque).
//
// Si ctx est annulé (Ctrl+C ou `recon-cli quit`) : les modules déjà lancés
// laissent leurs commandes externes se faire tuer par exec.CommandContext
// (voir internal/runner), et les modules pas encore démarrés sont marqués
// "interrupted" dans st sans être lancés. Chaque transition d'état est
// sauvegardée immédiatement pour qu'un `recon-cli status` lancé depuis un
// autre terminal voie l'avancement en direct.
// ModuleDoneFunc est invoqué à la fin de chaque module, après enregistrement de
// l'état (done/failed/skipped). Sert aux notifications et à l'affichage. Il est
// appelé depuis les goroutines du pipeline : l'implémentation DOIT être
// safe pour un appel concurrent (plusieurs modules peuvent finir en même temps).
// skipped == true : no-op (ErrNoInput), pas une panne.
type ModuleDoneFunc func(name string, out modules.Output, runErr error, skipped bool)

func Run(ctx context.Context, cfg *config.Config, in modules.Input, selected []string, st *state.State, onDone ModuleDoneFunc) {
	mods := make(map[string]modules.Module, len(selected))
	for _, name := range selected {
		factory, ok := Registry[name]
		if !ok {
			fmt.Fprintf(os.Stderr, "pipeline: unknown module %q, skipping\n", name)
			continue
		}
		mods[name] = factory(cfg, runner.New(cfg.TimeoutFor(name)))
	}

	done := make(map[string]chan struct{}, len(mods))
	for name := range mods {
		done[name] = make(chan struct{})
	}

	var mu sync.Mutex
	ok := make(map[string]bool, len(mods))

	var g errgroup.Group
	for name, mod := range mods {
		name, mod := name, mod
		g.Go(func() error {
			defer close(done[name])

			for _, dep := range mod.DependsOn() {
				ch, inSet := done[dep]
				if !inSet {
					// Dépendance pas relancée dans ce run : on suppose que
					// sa sortie est déjà sur disque (usage standalone).
					continue
				}
				select {
				case <-ch:
				case <-ctx.Done():
					interrupt(st, name, "not started: "+ctx.Err().Error())
					return nil
				}
				mu.Lock()
				depOK := ok[dep]
				mu.Unlock()
				if !depOK {
					interrupt(st, name, fmt.Sprintf("skipped: dependency %q did not complete successfully", dep))
					mu.Lock()
					ok[name] = false
					mu.Unlock()
					return nil
				}
			}
			if ctx.Err() != nil {
				interrupt(st, name, "not started: "+ctx.Err().Error())
				return nil
			}

			started := time.Now()
			st.SetRunning(name, started)
			st.Save()

			out, runErr := mod.Run(ctx, in)
			finished := time.Now()
			st.Record(name, started, finished, out, runErr)
			st.Save()

			// Un module "skipped" (ErrNoInput : rien à traiter) compte comme
			// un no-op réussi vis-à-vis des dépendances : ses dépendants
			// tournent et skippent à leur tour sur leur propre entrée vide,
			// plutôt que d'être marqués "dépendance en échec".
			skipped := errors.Is(runErr, modules.ErrNoInput)
			mu.Lock()
			ok[name] = runErr == nil || skipped
			mu.Unlock()
			if runErr != nil && !skipped {
				fmt.Fprintf(os.Stderr, "pipeline: %s failed: %v\n", name, runErr)
			} else if skipped {
				fmt.Fprintf(os.Stderr, "pipeline: %s skipped: %v\n", name, runErr)
			}
			if onDone != nil {
				onDone(name, out, runErr, skipped)
			}
			return nil
		})
	}
	g.Wait()
}

func interrupt(st *state.State, module, reason string) {
	st.SetInterrupted(module, reason)
	st.Save()
}
