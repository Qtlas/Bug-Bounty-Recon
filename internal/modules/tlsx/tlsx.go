// Package tlsx implémente M12 (cert_san_enum), une source de sous-domaines
// ajoutée hors du RECON.md d'origine (voir STATE.md 2026-12-26). Il interroge
// les certificats TLS des IPs du scope (ips_asn.txt de M3) et de l'apex : les
// champs SAN/CN d'un certificat révèlent souvent d'autres sous-domaines (et
// des domaines frères) servis par la même infra. Les noms in-scope trouvés
// sont écrits dans subs_tlsx.txt, consommé par merge_resolve au même titre que
// les sorties de M1/M2/M3.
package tlsx

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"reconmcp/internal/config"
	"reconmcp/internal/modules"
	"reconmcp/internal/runner"
)

const Name = "tlsx"

type Module struct {
	cfg *config.Config
	run *runner.Runner
}

func New(cfg *config.Config, r *runner.Runner) *Module {
	return &Module{cfg: cfg, run: r}
}

func (m *Module) Name() string { return Name }

// DependsOn : lit ips_asn.txt (M3). L'apex vient de la config, donc même sans
// IP (pas de clé PDCP) le module a au moins le domaine à sonder.
func (m *Module) DependsOn() []string { return []string{"infra"} }

func (m *Module) Run(ctx context.Context, in modules.Input) (modules.Output, error) {
	// Cibles : les IPs résolues du scope + l'apex lui-même. tlsx se connecte en
	// :443 et lit le certificat ; pas besoin de all_subs (pas encore construit
	// à ce stade du DAG), c'est justement une source *amont* de merge.
	targets := readLines(filepath.Join(in.OutputDir, "ips_asn.txt"))
	if in.Domain != "" {
		targets = append(targets, in.Domain)
	}
	targets = dedup(targets)
	if len(targets) == 0 {
		return modules.Output{}, modules.NoInput("tlsx: no IPs (ips_asn.txt) nor scope.domain to probe")
	}

	// -san -cn : extrait les Subject Alternative Names et le Common Name.
	// -resp-only : n'imprime que les valeurs extraites. -silent : pas de
	// bannière. Pas de flag de débit ajouté ici (nom non confronté au --help du
	// binaire, cf. prudence puredns -o/-w) ; le canari apex couvre le blocage.
	args := []string{"-san", "-cn", "-resp-only", "-silent"}
	result, err := m.run.RunWithInput(ctx, "tlsx", args, strings.Join(targets, "\n"), nil)
	if err != nil {
		warn("tlsx failed (continuing): %v", err)
		if result == nil {
			// Binaire absent / panne dure : pas d'input exploité, mais pas une
			// erreur de module (warn-and-continue), merge tourne sans nous.
			return modules.Output{}, modules.NoInput("tlsx: produced no output (tool missing or failed)")
		}
	}

	// Extraction défensive : plutôt que de parier sur le format exact de tlsx
	// (qui varie selon la version : `host:443 [san…]` ou un nom par ligne), on
	// récupère par regex tous les noms d'hôtes in-scope de la sortie brute.
	hosts := inScopeHosts(result.Stdout, in.Domain)

	outPath := filepath.Join(in.OutputDir, "subs_tlsx.txt")
	if err := writeLines(outPath, hosts); err != nil {
		return modules.Output{}, fmt.Errorf("tlsx: writing subs_tlsx.txt: %w", err)
	}

	return modules.Output{
		Files:   map[string]string{"subs_tlsx": outPath},
		Summary: fmt.Sprintf("%d in-scope hosts from TLS certs (%d targets probed)", len(hosts), len(targets)),
		Count:   len(hosts),
	}, nil
}

// hostToken capture un nom d'hôte plausible (lettres/chiffres/tirets/points),
// éventuellement précédé d'un wildcard `*.` que l'on retire.
var hostToken = regexp.MustCompile(`\*?\.?[a-zA-Z0-9][a-zA-Z0-9.-]*\.[a-zA-Z]{2,}`)

// inScopeHosts extrait de la sortie brute de tlsx tous les noms d'hôtes qui
// appartiennent au domaine de scope (== domain ou *.domain), dédupliqués et
// triés. Un domain vide ne filtre rien (on garde tous les noms trouvés).
func inScopeHosts(raw, domain string) []string {
	domain = strings.ToLower(strings.TrimSpace(domain))
	suffix := "." + domain
	seen := make(map[string]struct{})
	for _, tok := range hostToken.FindAllString(raw, -1) {
		h := strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(tok, "*"), "."))
		h = strings.TrimSuffix(h, ".")
		if h == "" {
			continue
		}
		if domain != "" && h != domain && !strings.HasSuffix(h, suffix) {
			continue
		}
		seen[h] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

func dedup(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	var out []string
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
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
	fmt.Fprintf(os.Stderr, "tlsx: "+format+"\n", args...)
}
