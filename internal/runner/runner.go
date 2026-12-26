// Package runner est le point de contact unique avec les binaires externes
// (subfinder, httpx, ffuf...). Centraliser ici évite à chaque module de
// réimplémenter timeout/capture/vérification de présence du binaire.
package runner

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

type Runner struct {
	Timeout time.Duration
}

func New(timeout time.Duration) *Runner {
	if timeout == 0 {
		timeout = 5 * time.Minute
	}
	return &Runner{Timeout: timeout}
}

// LineFunc est appelé pour chaque ligne de stdout au fur et à mesure,
// utile pour un module qui veut inspecter la sortie en direct (ex. le
// détecteur de blocage sur les codes de statut renvoyés par ffuf/httpx).
type LineFunc func(line string)

type Result struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// PythonScript construit l'invocation "python3 {path} {args...}" pour les
// outils distribués en simple script git clone (pas de paquet pip/go install
// avec un binaire stable sur le PATH), voir config.Config.ToolPath. ok=false
// si path est vide : à l'appelant de warn-and-skip plutôt que de deviner un
// chemin.
func PythonScript(path string, args []string) (bin string, fullArgs []string, ok bool) {
	if path == "" {
		return "", nil, false
	}
	return "python3", append([]string{path}, args...), true
}

// EnsureInstalled vérifie qu'un binaire est présent sur le PATH avant qu'un
// module ne l'utilise, pour échouer explicitement plutôt qu'avec une erreur
// exec cryptique en plein milieu du pipeline. Utilisé aussi par `doctor`.
func EnsureInstalled(bin string) error {
	if _, err := exec.LookPath(bin); err != nil {
		return fmt.Errorf("required tool %q not found on PATH: %w", bin, err)
	}
	return nil
}

// FirstInstalled renvoie le premier des noms donnés présent sur le PATH, et
// false si aucun. Sert aux outils dont le nom du binaire varie selon le fork
// ou la casse du dépôt produite par `go install` (ex. AnalyticsRelationships
// vs analyticsrelationships). L'appelant passe les variantes connues ; on
// prend la première trouvée plutôt que de parier sur une orthographe.
func FirstInstalled(names ...string) (string, bool) {
	for _, n := range names {
		if _, err := exec.LookPath(n); err == nil {
			return n, true
		}
	}
	return "", false
}

// Run exécute bin avec args, en streamant chaque ligne de stdout vers
// onLine si fourni (peut être nil).
func (r *Runner) Run(ctx context.Context, bin string, args []string, onLine LineFunc) (*Result, error) {
	return r.run(ctx, bin, args, "", nil, onLine)
}

// RunWithInput exécute bin avec args comme Run, mais lui fournit `stdin` sur
// son entrée standard. Nécessaire pour les binaires que RECON.md documente
// avec un `echo ... |` en entrée plutôt qu'un argument ou un fichier
// (mapcidr, dnsx -ptr, metabigor net --org, voir M3).
func (r *Runner) RunWithInput(ctx context.Context, bin string, args []string, stdin string, onLine LineFunc) (*Result, error) {
	return r.run(ctx, bin, args, stdin, nil, onLine)
}

// RunWithEnv exécute bin avec args comme Run, en ajoutant `env` (des entrées
// "KEY=VALUE") à l'environnement hérité. Nécessaire pour les binaires qui
// s'authentifient ou se configurent via variable d'environnement plutôt que
// via un flag (ex. PDCP_API_KEY pour asnmap, voir M3).
func (r *Runner) RunWithEnv(ctx context.Context, bin string, args []string, env []string, onLine LineFunc) (*Result, error) {
	return r.run(ctx, bin, args, "", env, onLine)
}

// RunWithInputEnv combine RunWithInput et RunWithEnv (ex. metabigor, qui a
// besoin à la fois de stdin et d'une variable d'environnement de contournement,
// voir M3).
func (r *Runner) RunWithInputEnv(ctx context.Context, bin string, args []string, stdin string, env []string, onLine LineFunc) (*Result, error) {
	return r.run(ctx, bin, args, stdin, env, onLine)
}

func (r *Runner) run(ctx context.Context, bin string, args []string, stdin string, extraEnv []string, onLine LineFunc) (*Result, error) {
	if err := EnsureInstalled(bin); err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}

	var stdoutBuf, stderrBuf bytes.Buffer
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("stdout pipe for %s: %w", bin, err)
	}
	cmd.Stderr = &stderrBuf

	start := time.Now()
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("starting %s: %w", bin, err)
	}

	scanner := bufio.NewScanner(stdoutPipe)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		stdoutBuf.WriteString(line)
		stdoutBuf.WriteByte('\n')
		if onLine != nil {
			onLine(line)
		}
	}

	waitErr := cmd.Wait()
	result := &Result{
		Stdout: stdoutBuf.String(),
		Stderr: stderrBuf.String(),
	}
	if exitErr, ok := waitErr.(*exec.ExitError); ok {
		result.ExitCode = exitErr.ExitCode()
	}
	switch ctx.Err() {
	case context.DeadlineExceeded:
		// Message HONNÊTE : on rapporte le temps réellement écoulé, pas r.Timeout.
		// Le ctx effectif est le plus court entre r.Timeout (global) et un
		// éventuel deadline dérivé posé par l'appelant (ex. les timeouts dédiés
		// de M2/M3/M7). Rapporter r.Timeout (30 min) alors qu'un deadline dérivé
		// de 8 min a expiré donnait des « timed out after 30m0s » trompeurs.
		return result, fmt.Errorf("%s timed out after %s", bin, time.Since(start).Round(time.Second))
	case context.Canceled:
		// Arrêt volontaire (Ctrl+C / `recon-cli quit`), pas une vraie panne :
		// on garde quand même stdout/stderr déjà capturés.
		return result, fmt.Errorf("%s interrupted: %w", bin, context.Canceled)
	}
	if waitErr != nil {
		return result, fmt.Errorf("running %s: %w (stderr: %s)", bin, waitErr, stderrBuf.String())
	}
	return result, nil
}
