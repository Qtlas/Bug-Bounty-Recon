// recon-cli permet de lancer un module de recon isolément, ou le pipeline
// complet en multithread (`scan`), sans passer par le serveur MCP, utile
// pour débugger sans repasser par une conversation Claude.
// cmd/recon-cli et cmd/recon-mcp partagent 100% de la logique dans internal/.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"reconmcp/internal/config"
	"reconmcp/internal/diff"
	"reconmcp/internal/modules"
	"reconmcp/internal/notify"
	"reconmcp/internal/pipeline"
	"reconmcp/internal/runner"
	"reconmcp/internal/state"
	"reconmcp/internal/target"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "run":
		cmdRun(os.Args[2:])
	case "scan":
		cmdScan(os.Args[2:])
	case "quit":
		cmdQuit(os.Args[2:])
	case "status":
		cmdStatus(os.Args[2:])
	case "report":
		cmdReport(os.Args[2:])
	case "doctor":
		cmdDoctor()
	case "version":
		cmdVersion()
	default:
		usage()
		os.Exit(1)
	}
}

func usage() {
	fmt.Printf(`recon-cli usage:
  recon-cli run <module> --config recon.config.yaml [--domain example.com] [--subs-file subs_passive.txt] [-r 20]
  recon-cli scan --config recon.config.yaml [--domain example.com] [--modules %s] [--resume] [-r 20] [--no-canary]
  recon-cli quit --config recon.config.yaml
  recon-cli status --config recon.config.yaml
  recon-cli report --config recon.config.yaml
  recon-cli doctor
  recon-cli version

Available modules: %s
`, strings.Join(pipeline.Names(), ","), strings.Join(pipeline.Names(), ", "))
}

func cmdRun(args []string) {
	if len(args) < 1 {
		usage()
		os.Exit(1)
	}
	moduleName := args[0]

	fs := flag.NewFlagSet("run", flag.ExitOnError)
	configPath := fs.String("config", "recon.config.yaml", "path to config file")
	domainOverride := fs.String("domain", "", "override scope.domain from config")
	subsFile := fs.String("subs-file", "", "path to a subdomains file (defaults to <output_dir>/subs_passive.txt, the M1 output)")
	rps := addRPSFlag(fs)
	if err := fs.Parse(args[1:]); err != nil {
		os.Exit(1)
	}

	if _, ok := pipeline.Registry[moduleName]; !ok {
		fmt.Printf("unknown module %q\n", moduleName)
		usage()
		os.Exit(1)
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fatal(err)
	}
	if *domainOverride != "" {
		cfg.Scope.Domain = *domainOverride
	}
	applyRPSFlag(cfg, *rps)

	outputDir := filepath.Clean(cfg.OutputDir)
	if *subsFile == "" {
		*subsFile = filepath.Join(outputDir, "subs_passive.txt")
	}

	in := modules.Input{
		Domain:    cfg.Scope.Domain,
		OrgName:   cfg.Scope.OrgName,
		SubsFile:  *subsFile,
		OutputDir: outputDir,
	}

	// Même chemin d'exécution que le handler MCP (pipeline.RunOne enregistre
	// le résultat dans st, succès comme échec). L'état est persisté même en
	// cas d'échec, pour que `recon-cli status` montre un module en échec
	// plutôt que silencieusement absent, avant de quitter sur fatal().
	st, stErr := state.Load(outputDir)
	if stErr != nil {
		// state.json illisible : on exécute quand même le module dans un état
		// jetable (non persisté), plutôt que d'abandonner le run.
		warn("could not load state.json (continuing without recording state): %v", stErr)
		st, _ = state.Load(os.TempDir())
	}

	out, runErr := pipeline.RunOne(context.Background(), cfg, moduleName, in, st)
	if stErr == nil {
		if err := st.Save(); err != nil {
			warn("could not save state.json (continuing): %v", err)
		}
	}

	if errors.Is(runErr, modules.ErrNoInput) {
		// Rien à traiter (entrée vide) : no-op, pas une erreur. Enregistré
		// "skipped" dans state.json, sortie 0.
		fmt.Printf("skipped: %s\n", runErr)
		return
	}
	if runErr != nil {
		fatal(runErr)
	}
	printOutput(out)
}

// cmdScan lance le pipeline complet (ou le sous-ensemble de --modules) en
// respectant les dépendances entre modules, plusieurs branches indépendantes
// du DAG tournant en parallèle (3e niveau de parallélisme, voir
// internal/pipeline). Ctrl+C ou `recon-cli quit` depuis un autre terminal
// l'arrêtent proprement : le contexte s'annule, les commandes externes en
// vol sont tuées, les modules pas encore démarrés sont marqués "interrupted".
func cmdScan(args []string) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	configPath := fs.String("config", "recon.config.yaml", "path to config file")
	domainOverride := fs.String("domain", "", "override scope.domain from config")
	modulesFlag := fs.String("modules", "", "comma-separated list of modules to run (default: all registered modules)")
	resume := fs.Bool("resume", false, "skip modules already completed (done/skipped) in state.json; re-run only what's left")
	rps := addRPSFlag(fs)
	noCanary := fs.Bool("no-canary", false, "disable the apex 429 watchdog (blocking_detection.canary_enabled)")
	if err := fs.Parse(args); err != nil {
		os.Exit(1)
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fatal(err)
	}
	if *domainOverride != "" {
		cfg.Scope.Domain = *domainOverride
	}
	applyRPSFlag(cfg, *rps)
	if *noCanary {
		disabled := false
		cfg.BlockingDetection.CanaryEnabled = &disabled
	}
	outputDir := filepath.Clean(cfg.OutputDir)

	// Sélection par défaut = tous les modules sauf les opt-in désactivés
	// (vhost/dirbrute/osintdork/paramdiscover). `--modules` force une liste
	// explicite, opt-in compris.
	selected := pipeline.DefaultScanModules(cfg)
	if *modulesFlag != "" {
		selected = strings.Split(*modulesFlag, ",")
	}

	// Chargé avant le lock pour pouvoir filtrer la sélection en mode --resume
	// (et verrouiller sur la liste réellement à relancer).
	st, err := state.Load(outputDir)
	if err != nil {
		fatal(err)
	}

	// --resume : saute les modules déjà terminés (done/skipped) dans
	// state.json et ne relance que le reste. Un module `failed`/`interrupted`
	// est relancé. Les dépendances déjà sur disque restent satisfaites : le
	// pipeline considère une dépendance absente de `selected` comme déjà faite
	// (usage standalone), donc filtrer suffit, sans toucher à l'orchestrateur.
	if *resume {
		remaining, alreadyDone := filterResume(selected, st)
		if len(alreadyDone) > 0 {
			fmt.Printf("Resume: %d module(s) déjà terminés, sautés: %s\n", len(alreadyDone), strings.Join(alreadyDone, ", "))
		}
		if len(remaining) == 0 {
			fmt.Println("Resume: rien à relancer, tous les modules sélectionnés sont déjà terminés. Voir `recon-cli status`.")
			return
		}
		selected = remaining
	}

	release, err := pipeline.AcquireLock(outputDir, selected)
	if err != nil {
		fatal(err)
	}
	defer release()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Canari : sonde l'apex pendant tout le scan, réduit le débit puis
	// abandonne (stop, même chemin que quit/Ctrl+C) si les 429 persistent.
	cancelCanary := pipeline.StartCanary(ctx, cfg, stop)
	defer cancelCanary()

	in := modules.Input{
		Domain:    cfg.Scope.Domain,
		OrgName:   cfg.Scope.OrgName,
		SubsFile:  filepath.Join(outputDir, "subs_passive.txt"),
		OutputDir: outputDir,
	}

	fmt.Printf("Starting scan for %s (%s)\nModules: %s\n", cfg.Scope.Domain, outputDir, strings.Join(selected, ", "))
	fmt.Println("Type `status` or `quit` + Enter at any time (Ctrl+C, or `recon-cli quit`/`status` from another shell, also work).")
	fmt.Println()

	// Notifications sortantes (Discord) : best-effort, ne doivent jamais faire
	// échouer le scan. Câblées ici dans cmdScan, donc valables aussi bien pour
	// un `recon-cli scan` au terminal que pour un scan async lancé via le MCP
	// (qui délègue précisément à `recon-cli scan`).
	notifier := notify.New(cfg.Notifications.DiscordWebhookURL(), cfg.Notifications.Discord.Events)
	if notifier.Enabled() {
		if err := notifier.Send(context.Background(), notify.EventScanStarted,
			"🔍 Scan démarré — "+cfg.Scope.Domain,
			fmt.Sprintf("Modules : %s", strings.Join(selected, ", "))); err != nil {
			warn("notification scan_started failed (continuing): %v", err)
		}
	}

	// Notif de fin de chaque module : 1 ligne concise (id + nom + résumé du
	// module). Appelée depuis les goroutines du pipeline → best-effort et sans
	// état partagé muté (notifier.Send est safe en concurrence).
	ids := moduleIDByName()
	onModuleDone := func(name string, out modules.Output, runErr error, skipped bool) {
		if !notifier.Enabled() {
			return
		}
		label := name
		if id := ids[name]; id != "" {
			label = id + " " + name
		}
		emoji, verb, body := "✅", "terminé", out.Summary
		switch {
		case skipped:
			emoji, verb, body = "⏭️", "sans entrée", "rien à traiter (entrée vide)"
		case runErr != nil:
			emoji, verb, body = "⚠️", "en échec", runErr.Error()
		}
		if body == "" {
			body = "(pas de résumé)"
		}
		if err := notifier.Send(context.Background(), notify.EventModuleDone,
			fmt.Sprintf("%s %s %s", emoji, label, verb), truncate(body, 300)); err != nil {
			warn("notification module_done (%s) failed (continuing): %v", name, err)
		}
	}

	done := make(chan struct{})
	go func() {
		pipeline.Run(ctx, cfg, in, selected, st, onModuleDone)
		close(done)
	}()
	go readInteractiveCommands(cfg, outputDir, stop, done)

	<-done
	cancelCanary() // le scan est fini : le canari n'a plus de raison de sonder

	if ctx.Err() != nil {
		fmt.Println("\nScan interrupted. Re-run `recon-cli scan --resume` to run only the remaining modules, or `recon-cli status` to see what's left.")
		notifyScanEnd(notifier, cfg, st, true, "")
		return
	}
	// Sérialise recon.json/functionality_map.json/findings.md depuis l'état
	// final. Best-effort : un échec d'écriture ne doit pas masquer un scan
	// par ailleurs réussi (warn-and-continue), l'utilisateur garde state.json.
	if art, err := target.Write(cfg, st); err != nil {
		warn("could not write recon report (scan results are still in state.json): %v", err)
	} else {
		fmt.Printf("Report written:\n  %s\n  %s\n  %s\n", art.Recon, art.FunctionalityMap, art.Findings)
	}
	fmt.Println("\nScan finished. See `recon-cli status`.")

	// Recon continu (#4) : nouveautés vs scan précédent, puis rafraîchissement
	// de la baseline. Best-effort — ne doit jamais faire échouer le scan.
	newTally := reportDiff(outputDir)

	notifyScanEnd(notifier, cfg, st, false, newTally)
}

// reportDiff compare les actifs du run courant à la baseline du run précédent,
// écrit new_since_last.md s'il y a des nouveautés, les affiche, puis rafraîchit
// la baseline. Renvoie une ligne concise pour la notif ("🆕 12 subs, 40 URLs…"),
// ou "" (premier run, rien de nouveau, ou erreur best-effort).
func reportDiff(outputDir string) string {
	results, firstRun, err := diff.Compute(outputDir)
	if err != nil {
		warn("diff vs scan précédent ignoré (continuing): %v", err)
		return ""
	}
	// Dans tous les cas on (re)pose la baseline pour le prochain run.
	defer func() {
		if err := diff.UpdateBaseline(outputDir); err != nil {
			warn("mise à jour de la baseline de diff échouée (continuing): %v", err)
		}
	}()

	if firstRun {
		fmt.Println("Diff: première exécution, baseline établie (pas de comparaison).")
		return ""
	}
	if len(results) == 0 {
		fmt.Println("Diff: aucune nouveauté depuis le scan précédent.")
		return ""
	}

	// Rapport fichier + affichage + ligne concise pour la notif.
	var report strings.Builder
	report.WriteString("# Nouveautés depuis le dernier scan\n\n")
	var tallyParts []string
	fmt.Println("\nNouveautés depuis le dernier scan :")
	for _, r := range results {
		label := strings.TrimSuffix(r.File, ".txt")
		fmt.Printf("  + %d nouveau(x) dans %s\n", len(r.New), r.File)
		tallyParts = append(tallyParts, fmt.Sprintf("%d %s", len(r.New), label))
		report.WriteString(fmt.Sprintf("## %s (%d)\n\n", r.File, len(r.New)))
		for _, item := range r.New {
			report.WriteString("- " + item + "\n")
		}
		report.WriteString("\n")
	}

	reportPath := filepath.Join(outputDir, "new_since_last.md")
	if err := os.WriteFile(reportPath, []byte(report.String()), 0o644); err != nil {
		warn("écriture de new_since_last.md échouée (continuing): %v", err)
	} else {
		fmt.Printf("  → détail : %s\n", reportPath)
	}
	return "🆕 **Nouveautés :** " + strings.Join(tallyParts, "  ·  ")
}

// notifyScanEnd envoie la notification de fin de scan (terminé ou interrompu),
// best-effort, avec un résumé des actifs trouvés. Le contexte est détaché du
// scan (Background) pour que la notif parte même quand le scan a été annulé.
func notifyScanEnd(n *notify.Notifier, cfg *config.Config, st *state.State, interrupted bool, extra string) {
	if !n.Enabled() {
		return
	}
	event, title := notify.EventScanDone, "✅ Scan terminé — "+cfg.Scope.Domain
	if interrupted {
		event, title = notify.EventScanInterrupted, "⚠️ Scan interrompu — "+cfg.Scope.Domain
	}
	msg := scanSummaryMessage(cfg, st)
	if extra != "" {
		msg += "\n" + extra
	}
	if err := n.Send(context.Background(), event, title, msg); err != nil {
		warn("notification %s failed (continuing): %v", event, err)
	}
}

// filterResume sépare `selected` en (à relancer, déjà terminés) à partir de
// state.json : un module `done` ou `skipped` est considéré terminé et sauté ;
// tout le reste (jamais lancé, `failed`, `interrupted`, `running` orphelin)
// est relancé. L'ordre de `selected` est préservé.
func filterResume(selected []string, st *state.State) (remaining, alreadyDone []string) {
	for _, name := range selected {
		e, ok := st.Entries[name]
		if ok && (e.Status == state.StatusDone || e.Status == state.StatusSkipped) {
			alreadyDone = append(alreadyDone, name)
			continue
		}
		remaining = append(remaining, name)
	}
	return remaining, alreadyDone
}

// moduleIDByName projette la Roadmap en map nom technique -> ID ("passive"->"M1")
// pour étiqueter les notifications par module comme l'utilisateur les désigne.
func moduleIDByName() map[string]string {
	m := make(map[string]string, len(state.Roadmap))
	for _, e := range state.Roadmap {
		m[e.Module] = e.ID
	}
	return m
}

// truncate borne une chaîne à n runes (sans couper un caractère multioctet),
// pour garder les notifications concises.
func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// scanSummaryMessage construit le corps (markdown Discord) du résumé de fin :
// compteurs d'actifs + modules en échec. Pas de secret, juste des compteurs.
func scanSummaryMessage(cfg *config.Config, st *state.State) string {
	rep, _ := target.Build(cfg, st)
	a := rep.Assets
	var failed []string
	for _, m := range rep.Modules {
		if m.Status == string(state.StatusFailed) {
			failed = append(failed, m.ID)
		}
	}
	failedStr := "aucun"
	if len(failed) > 0 {
		failedStr = strings.Join(failed, ", ")
	}
	return fmt.Sprintf(
		"**Sous-domaines :** %d  ·  **Hôtes vivants :** %d  ·  **URLs :** %d\n"+
			"**Vhosts :** %d  ·  **IP d'origine (candidats) :** %d  ·  **Takeover (candidats) :** %d\n"+
			"**Modules en échec :** %s",
		a.Subdomains, a.AliveHosts, a.URLs, a.Vhosts, a.OriginIPCandidates, a.TakeoverCandidates, failedStr,
	)
}

// cmdReport (re)génère recon.json/functionality_map.json/findings.md à partir
// du state.json courant, sans relancer de module. Utile après un `scan`
// interrompu, ou après plusieurs `run <module>` isolés, pour agréger ce qui
// a déjà tourné.
func cmdReport(args []string) {
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	configPath := fs.String("config", "recon.config.yaml", "path to config file")
	if err := fs.Parse(args); err != nil {
		os.Exit(1)
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fatal(err)
	}
	outputDir := filepath.Clean(cfg.OutputDir)

	st, err := state.Load(outputDir)
	if err != nil {
		fatal(err)
	}
	art, err := target.Write(cfg, st)
	if err != nil {
		fatal(err)
	}
	fmt.Printf("Report written:\n  %s\n  %s\n  %s\n", art.Recon, art.FunctionalityMap, art.Findings)
}

// readInteractiveCommands lit stdin ligne par ligne pendant qu'un scan
// tourne, pour taper `status`/`quit` directement dans le même terminal
// plutôt que de devoir ouvrir un second shell. `stop` est le stop() de
// signal.NotifyContext : l'appeler annule le même contexte qu'un Ctrl+C ou
// un `recon-cli quit` reçu depuis un autre terminal, donc le même chemin
// d'arrêt propre. Se termine tout seul quand `done` se ferme (scan fini)
// ou quand stdin atteint EOF (ex. scan lancé sans terminal attaché).
func readInteractiveCommands(cfg *config.Config, outputDir string, stop context.CancelFunc, done <-chan struct{}) {
	// Le prompt n'a de sens que sur un terminal interactif : si stdin est un
	// pipe/fichier (nohup, tmux détaché...), on n'affiche rien pour ne pas
	// polluer les logs.
	interactive := false
	if fi, err := os.Stdin.Stat(); err == nil {
		interactive = fi.Mode()&os.ModeCharDevice != 0
	}
	prompt := func() {
		if interactive {
			fmt.Print("COMMAND > ")
		}
	}

	scanner := bufio.NewScanner(os.Stdin)
	prompt()
	for scanner.Scan() {
		select {
		case <-done:
			return
		default:
		}
		switch strings.TrimSpace(scanner.Text()) {
		case "":
		case "status":
			fmt.Println()
			printStatus(cfg, outputDir)
			fmt.Println()
		case "quit", "q", "exit":
			fmt.Println("stopping scan...")
			stop()
			return
		default:
			fmt.Println("unknown command, type `status` or `quit`")
		}
		prompt()
	}
}

// cmdQuit arrête proprement le `recon-cli scan` en cours pour cette target,
// s'il y en a un (voir internal/pipeline.Quit).
func cmdQuit(args []string) {
	fs := flag.NewFlagSet("quit", flag.ExitOnError)
	configPath := fs.String("config", "recon.config.yaml", "path to config file")
	if err := fs.Parse(args); err != nil {
		os.Exit(1)
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fatal(err)
	}
	outputDir := filepath.Clean(cfg.OutputDir)

	if err := pipeline.Quit(outputDir); err != nil {
		fatal(err)
	}
	fmt.Println("stop signal sent, the scan will finish its current step and exit")
}

// cmdStatus affiche, pour la target de la config donnée, si un scan tourne
// actuellement (via le verrou de internal/pipeline), les modules déjà
// exécutés (avec leur résultat) et ceux qui restent, en comparant
// state.json au roadmap complet de RECON.md (state.Roadmap).
func cmdStatus(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	configPath := fs.String("config", "recon.config.yaml", "path to config file")
	if err := fs.Parse(args); err != nil {
		os.Exit(1)
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fatal(err)
	}
	printStatus(cfg, filepath.Clean(cfg.OutputDir))
}

// printStatus est la logique d'affichage partagée entre `recon-cli status`
// (invoqué depuis un autre terminal) et la commande interactive `status`
// tapée directement dans le terminal d'un `recon-cli scan` en cours (voir
// cmdScan).
func printStatus(cfg *config.Config, outputDir string) {
	// Bandeau : en multi-process, la sortie en direct des modules (stream
	// httpx/dnsx/metabigor sur stderr) s'entrelace avec ce rapport. Les
	// délimiteurs rendent le bloc status repérable d'un coup d'œil dans le
	// défilement du terminal.
	const bar = "──────────────────────────────────────────────────────────"
	fmt.Println(bar)
	fmt.Printf("STATUS  %s   (%s)\n", cfg.Scope.Domain, outputDir)

	if info, running := pipeline.Status(outputDir); running {
		fmt.Printf("Scan: RUNNING (pid %d, elapsed %s, started %s)\n", info.PID, time.Since(info.StartedAt).Round(time.Second), info.StartedAt.Format("15:04:05"))
	} else {
		fmt.Println("Scan: idle")
	}

	st, err := state.Load(outputDir)
	if err != nil {
		warn("could not load state.json: %v", err)
		fmt.Println(bar)
		return
	}

	// Comptes par statut + modules jamais lancés : une ligne de synthèse
	// lisible même quand beaucoup de modules tournent en parallèle.
	var done, failed, skipped, interrupted, running, notStarted int
	for _, r := range state.Roadmap {
		e, ok := st.Entries[r.Module]
		if !ok {
			notStarted++
			continue
		}
		switch e.Status {
		case state.StatusDone:
			done++
		case state.StatusFailed:
			failed++
		case state.StatusSkipped:
			skipped++
		case state.StatusInterrupted:
			interrupted++
		case state.StatusRunning:
			running++
		}
	}
	fmt.Printf("Modules: %d running · %d done · %d skipped · %d failed · %d interrupted · %d not started\n",
		running, done, skipped, failed, interrupted, notStarted)
	fmt.Println(bar)

	fmt.Println("Done / in progress:")
	anyDone := false
	for _, r := range state.Roadmap {
		e, ok := st.Entries[r.Module]
		if !ok {
			continue
		}
		anyDone = true
		mark := statusMark(e.Status)
		// Pour un module en cours : temps écoulé depuis son démarrage (repère
		// un module anormalement long/bloqué). Sinon : heure de fin.
		var when string
		if e.Status == state.StatusRunning {
			when = "running " + time.Since(e.StartedAt).Round(time.Second).String()
		} else {
			when = e.FinishedAt.Format("15:04:05")
			// Durée d'exécution (repère les modules lents / le réglage des
			// timeouts), quand les deux horodatages sont présents.
			if d := e.Duration(); d > 0 {
				when += " (" + d.Round(time.Second).String() + ")"
			}
		}
		fmt.Printf("  [%-4s] %-5s %-14s %-24s %s\n", mark, r.ID, r.Module, when, e.Summary)
		if e.Status == state.StatusFailed || e.Status == state.StatusInterrupted {
			fmt.Printf("           %s\n", e.Error)
		}
	}
	if !anyDone {
		fmt.Println("  (none yet)")
	}

	// "Not started yet" = modules sans entrée dans state.json (jamais lancés),
	// à distinguer des modules encore en cours ([RUN] ci-dessus) : un module
	// qui tourne a déjà une entrée, il n'est donc pas "remaining".
	fmt.Println("\nNot started yet:")
	anyRemaining := false
	for _, r := range state.Roadmap {
		if _, ok := st.Entries[r.Module]; ok {
			continue
		}
		anyRemaining = true
		note := ""
		if !r.Implemented {
			note = " (not implemented yet)"
		}
		fmt.Printf("  [ ]      %-5s %-14s %s%s\n", r.ID, r.Module, r.Phase, note)
	}
	if !anyRemaining {
		if running > 0 {
			fmt.Printf("  (tous les modules sont lancés ; %d encore en cours)\n", running)
		} else {
			fmt.Println("  (nothing left in the current roadmap)")
		}
	}
	fmt.Println(bar)
}

func statusMark(s state.Status) string {
	switch s {
	case state.StatusDone:
		return "OK"
	case state.StatusFailed:
		return "FAIL"
	case state.StatusRunning:
		return "RUN"
	case state.StatusInterrupted:
		return "STOP"
	case state.StatusSkipped:
		return "SKIP"
	default:
		return "?"
	}
}

// cmdDoctor liste les binaires externes requis par les modules déjà câblés
// et indique lesquels manquent sur le PATH, à étendre au fur et à mesure
// qu'on ajoute des modules.
func cmdDoctor() {
	tools := []string{
		"subfinder", "assetfinder", "findomain", "amass", // M1
		"massdns", "puredns", "gotator", "ffuf", // M2
		"asnmap", "mapcidr", "dnsx", "metabigor", // M3
		"tlsx",                                        // M12 (SAN/CN des certs TLS)
		"httpx", "whatweb", "webanalyze", "gowitness", // M5
		"originiphunter", "analyticsrelationships", // M4 (favUp: voir tool_paths.favup)
		// M6 (hosthunter: voir tool_paths.hosthunter, ffuf déjà listé)
		"waybackurls", "waymore", "gau", "katana", // M7
		"subjs", "jsleak", "trufflehog", // M8 (lazyegg: voir tool_paths.lazyegg)
		"dirsearch", "bfac", "feroxbuster", // M9 (feroxbuster optionnel, modules.fast_dirbrute)
		// M10 : gitleaks + GitDorker/metafinder/git-wild-hunt (commandes PATH), trufflehog déjà listé
		"gitleaks", "gitdorker", "metafinder", "git-wild-hunt",
		"s3scanner", "cloud_enum", // M14 (buckets cloud)
		"naabu", "nmap", // M11
		"subzy",   // M13 (dnsx déjà listé)
		"arjun",   // M15 (découverte de paramètres)
		"python3", // requis par les modules qui invoquent un script via tool_paths (favUp/hosthunter/lazyegg)
	}
	// Quelques outils ont un binaire dont la casse/le nom varie selon le fork
	// ou ce que `go install` produit : on accepte n'importe quelle variante
	// connue présente sur le PATH.
	variants := map[string][]string{
		"analyticsrelationships": {"analyticsrelationships", "AnalyticsRelationships"}, // M4
		"gitdorker":              {"gitdorker", "GitDorker"},                           // M10
		"git-wild-hunt":          {"git-wild-hunt", "gitwildhunt"},                     // M10
	}
	for _, t := range tools {
		ok := runner.EnsureInstalled(t) == nil
		if alt, has := variants[t]; has {
			_, ok = runner.FirstInstalled(alt...)
		}
		if ok {
			fmt.Printf("[OK]      %s\n", t)
		} else {
			fmt.Printf("[MISSING] %s\n", t)
		}
	}
}

// cmdVersion imprime la révision git + l'état du build, lus dans les infos de
// build que `go build` embarque par défaut depuis un dépôt git (vcs.revision,
// vcs.modified). Permet de vérifier d'un coup d'œil qu'on ne lance pas un
// binaire périmé. "unknown" si compilé hors dépôt ou avec -buildvcs=false.
func cmdVersion() {
	rev, when, dirty := "unknown", "", ""
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				rev = s.Value
			case "vcs.time":
				when = s.Value
			case "vcs.modified":
				if s.Value == "true" {
					dirty = " (modifié localement, non commité)"
				}
			}
		}
		fmt.Printf("recon-cli commit %s%s\n", rev, dirty)
		if when != "" {
			fmt.Printf("  committé le %s\n", when)
		}
		fmt.Printf("  compilé avec %s\n", info.GoVersion)
		return
	}
	fmt.Printf("recon-cli commit %s\n", rev)
}

// addRPSFlag enregistre le plafond global de requêtes/seconde sous ses deux
// noms (`-r` et `--rps`, même variable), avec -1 comme sentinelle « non
// fourni » pour distinguer de 0 (explicitement illimité). Voir applyRPSFlag.
func addRPSFlag(fs *flag.FlagSet) *int {
	var rps int
	fs.IntVar(&rps, "rps", -1, "global requests/second cap sent to every tool (overrides default_rps; 0 = unlimited)")
	fs.IntVar(&rps, "r", -1, "alias for --rps")
	return &rps
}

// applyRPSFlag écrase default_rps avec la valeur du flag si elle a été fournie
// (>= 0). Une valeur négative = flag absent, la config n'est pas touchée.
func applyRPSFlag(cfg *config.Config, rps int) {
	if rps >= 0 {
		cfg.SetDefaultRPS(rps)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}

func warn(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "recon-cli: "+format+"\n", args...)
}

func printOutput(out modules.Output) {
	fmt.Println(out.Summary)
	for name, path := range out.Files {
		fmt.Printf("  %s -> %s\n", name, path)
	}
}
