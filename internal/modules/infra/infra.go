// Package infra implémente M3 (infra_mapping), voir RECON.md. Indépendant de
// M1/M2 (n'a besoin que de domain/org_name, pas de subs_passive.txt) :
// asnmap + mapcidr + dnsx -ptr pour cartographier l'ASN complet de la
// target, metabigor en complément si org_name est fourni, plus l'expansion
// TLD (probe HTTP direct, pas de binaire externe requis pour cette partie).
package infra

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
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

const Name = "infra"

// commonTLDs est une liste volontairement restreinte aux TLDs les plus
// pertinents en bug bounty (voir RECON.md, "TLD expansion") : pas la liste
// IANA complète (~1500 entrées, coût réseau élevé pour peu de gain), les
// grosses organisations qui négligent une extension le font sur une TLD
// commerciale ou générique proche de leur nom, pas sur un TLD ccTLD obscur.
var commonTLDs = []string{
	"com", "net", "org", "io", "co", "dev", "app", "xyz", "info", "biz",
	"cloud", "tech", "online", "site", "store", "shop", "top", "club",
	"live", "world", "digital", "network", "systems", "solutions", "group",
	"global", "agency", "studio", "media", "id",
	"uk", "de", "fr", "nl", "eu", "us", "ca", "au", "in", "ru", "cn", "jp",
	"br", "es", "it", "pl", "se", "no", "dk", "fi", "ch", "at", "be", "pt",
	"gr", "ie", "nz", "sg", "hk", "tw", "kr",
}

var (
	asnRe  = regexp.MustCompile(`(?i)\bAS\d+\b`)
	cidrRe = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}\b`)
)

type Module struct {
	cfg *config.Config
	run *runner.Runner
}

func New(cfg *config.Config, r *runner.Runner) *Module {
	return &Module{cfg: cfg, run: r}
}

func (m *Module) Name() string { return Name }

// DependsOn renvoie nil : M3 mappe l'ASN/l'org à partir de domain/org_name
// directement, en parallèle de M1/M2, voir le graphe de dépendances de
// RECON.md.
func (m *Module) DependsOn() []string { return nil }

func (m *Module) Run(ctx context.Context, in modules.Input) (modules.Output, error) {
	if in.Domain == "" {
		return modules.Output{}, fmt.Errorf("infra: domain is required")
	}
	if err := os.MkdirAll(in.OutputDir, 0o755); err != nil {
		return modules.Output{}, fmt.Errorf("infra: creating output dir: %w", err)
	}

	// asn.txt / cidr_ranges.txt et l'expansion TLD sont indépendants l'un de
	// l'autre, lancés en parallèle (2e niveau de parallélisme, intra-module,
	// comme M1/M2).
	var asns, cidrs map[string]struct{}
	var tldLines []string
	var g errgroup.Group
	g.Go(func() error {
		asns, cidrs = m.discoverASN(ctx, in.Domain, in.OrgName)
		return nil
	})
	g.Go(func() error {
		tldLines = m.expandTLDs(ctx, in.Domain)
		return nil
	})
	g.Wait()

	asnPath := filepath.Join(in.OutputDir, "asn.txt")
	cidrPath := filepath.Join(in.OutputDir, "cidr_ranges.txt")
	ipsPath := filepath.Join(in.OutputDir, "ips_asn.txt")
	ptrPath := filepath.Join(in.OutputDir, "ptr_domains.txt")
	tldPath := filepath.Join(in.OutputDir, "tlds_alive.txt")

	if err := writeLines(asnPath, sortedKeys(asns)); err != nil {
		return modules.Output{}, fmt.Errorf("infra: writing asn.txt: %w", err)
	}
	// On écarte les plages d'edges CDN partagés (Cloudflare…) : la cible derrière
	// un CDN se résout vers ces IP et mapcidr expanserait un /13-/14 entier
	// (centaines de milliers d'IP), qui empoisonneraient ips_asn.txt -> M11
	// portscan / M12 tlsx / M6 vhost = scan de masse d'IP hors-scope, lent et
	// sans valeur (le vrai service s'atteint par hostname via M5). cidr_ranges.txt
	// ne garde donc que les plages attribuables à la cible.
	ownCIDRs, cdnCIDRs := partitionCDN(sortedKeys(cidrs))
	if err := writeLines(cidrPath, ownCIDRs); err != nil {
		return modules.Output{}, fmt.Errorf("infra: writing cidr_ranges.txt: %w", err)
	}
	if len(cdnCIDRs) > 0 {
		cdnPath := filepath.Join(in.OutputDir, "cidr_cdn_excluded.txt")
		if err := writeLines(cdnPath, cdnCIDRs); err != nil {
			warn("writing cidr_cdn_excluded.txt (continuing): %v", err)
		}
		warn("%d CDN-owned CIDR(s) excluded from IP expansion/scan (e.g. %s) — shared CDN edges; reach services by hostname (M5), not by scanning these IPs", len(cdnCIDRs), cdnCIDRs[0])
	}
	if err := writeLines(tldPath, tldLines); err != nil {
		return modules.Output{}, fmt.Errorf("infra: writing tlds_alive.txt: %w", err)
	}

	// Expansion en IP : on borne aussi les plages trop larges (même seuil que le
	// PTR) pour ne pas injecter des dizaines de milliers d'IP dans ips_asn.txt,
	// même si la détection CDN laisse passer une route.
	maxBits := m.ptrMaxHostBits()
	expandList := make([]string, 0, len(ownCIDRs))
	for _, c := range ownCIDRs {
		if ptrTooLarge(c, maxBits) {
			warn("ips_asn: skipping expansion of %s (partie hôte > %d bits, trop d'IP pour un scan utile)", c, maxBits)
			continue
		}
		expandList = append(expandList, c)
	}

	// mapcidr (expansion IP) et dnsx -ptr consomment les CIDR sans dépendance
	// mutuelle (RECON.md les pipe aux deux), donc en parallèle.
	var ips []string
	var ptrLines []string
	if len(ownCIDRs) > 0 {
		g = errgroup.Group{}
		g.Go(func() error {
			if len(expandList) > 0 {
				ips = m.expandCIDRs(ctx, expandList)
			}
			return nil
		})
		g.Go(func() error {
			ptrLines = m.resolvePTR(ctx, ownCIDRs)
			return nil
		})
		g.Wait()
	}
	if in.OrgName != "" {
		ips = append(ips, m.metabigorOrgIPs(ctx, in.OrgName)...)
	}
	ips = dedupSorted(ips)

	if err := writeLines(ipsPath, ips); err != nil {
		return modules.Output{}, fmt.Errorf("infra: writing ips_asn.txt: %w", err)
	}
	if err := writeLines(ptrPath, ptrLines); err != nil {
		return modules.Output{}, fmt.Errorf("infra: writing ptr_domains.txt: %w", err)
	}

	return modules.Output{
		Files: map[string]string{
			"asn":         asnPath,
			"cidr_ranges": cidrPath,
			"ips_asn":     ipsPath,
			"ptr_domains": ptrPath,
			"tlds_alive":  tldPath,
		},
		Summary: fmt.Sprintf("%d ASN, %d CIDR ranges (%d CDN excluded), %d IPs, %d PTR records, %d alive TLD variants",
			len(asns), len(ownCIDRs), len(cdnCIDRs), len(ips), len(ptrLines), len(tldLines)),
		Count: len(ips),
	}, nil
}

// discoverASN lance `asnmap -d domain -silent`, qui renvoie tantôt des
// numéros d'ASN, tantôt des CIDR directement selon la target (comportement
// non garanti sans run réel, voir STATE.md). Les deux formes sont détectées
// par regex ; pour chaque ASN trouvé, `asnmap -a {asn} -silent` complète
// avec ses CIDR, en parallèle.
func (m *Module) discoverASN(ctx context.Context, domain, orgName string) (asns, cidrs map[string]struct{}) {
	asns = make(map[string]struct{})
	cidrs = make(map[string]struct{})
	var mu sync.Mutex

	collect := func(output string) {
		mu.Lock()
		defer mu.Unlock()
		for _, m := range asnRe.FindAllString(output, -1) {
			asns[strings.ToUpper(m)] = struct{}{}
		}
		for _, m := range cidrRe.FindAllString(output, -1) {
			cidrs[m] = struct{}{}
		}
	}

	env := m.pdcpEnv()

	if result, err := m.run.RunWithEnv(ctx, "asnmap", []string{"-d", domain, "-silent"}, env, nil); err != nil {
		warn("asnmap -d failed (continuing): %v", err)
	} else {
		collect(result.Stdout)
	}
	if orgName != "" {
		if result, err := m.run.RunWithEnv(ctx, "asnmap", []string{"-org", orgName, "-silent"}, env, nil); err != nil {
			warn("asnmap -org failed (continuing): %v", err)
		} else {
			collect(result.Stdout)
		}
	}

	mu.Lock()
	asnList := sortedKeys(asns)
	mu.Unlock()

	var g errgroup.Group
	for _, asn := range asnList {
		asn := strings.TrimPrefix(asn, "AS")
		g.Go(func() error {
			result, err := m.run.RunWithEnv(ctx, "asnmap", []string{"-a", asn, "-silent"}, env, nil)
			if err != nil {
				warn("asnmap -a %s failed (continuing): %v", asn, err)
				return nil
			}
			collect(result.Stdout)
			return nil
		})
	}
	g.Wait()

	return asns, cidrs
}

// pdcpEnv renvoie la variable d'environnement PDCP_API_KEY si
// api_keys.pdcp_api_key est configuré, nil sinon. asnmap refuse de tourner
// sans authentification ProjectDiscovery Cloud ("[FTL] please recheck or
// recreate your API key and retry", constaté sur un run réel) ; sans clé
// fournie ici, l'alternative est `asnmap -auth` une fois en dehors de
// recon-cli, qui persiste la clé dans la config d'asnmap lui-même.
func (m *Module) pdcpEnv() []string {
	if m.cfg.APIKeys.PDCPAPIKey == "" {
		return nil
	}
	return []string{"PDCP_API_KEY=" + m.cfg.APIKeys.PDCPAPIKey}
}

// metabigorEnv contourne un panic au démarrage de metabigor observé sur un
// run réel : sa dépendance go4.org/unsafe/assume-no-moving-gc panique si le
// toolchain Go utilisé pour la compilation (via `go install`) est plus
// récent que les versions qu'elle reconnaît comme sûres, sauf si on lui
// donne explicitement le feu vert pour cette version — exactement ce que le
// message de panic lui-même suggère de faire. Le GC de Go n'est pas devenu
// déplaçant entre-temps, seule la liste blanche de la lib est en retard.
func metabigorEnv() []string {
	return []string{"ASSUME_NO_MOVING_GC_UNSAFE_RISK_IT_WITH=" + goMajorMinor()}
}

// goMajorMinor renvoie "go1.26" à partir de runtime.Version() (ex.
// "go1.26.0"), le format attendu par ASSUME_NO_MOVING_GC_UNSAFE_RISK_IT_WITH.
func goMajorMinor() string {
	v := strings.TrimPrefix(runtime.Version(), "go")
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return runtime.Version()
	}
	return "go" + parts[0] + "." + parts[1]
}

// expandCIDRs pipe tous les CIDR trouvés en une seule fois dans `mapcidr
// -silent` (RECON.md documente un appel par CIDR via `echo {cidr} |`, mais
// mapcidr lit chaque ligne de stdin, donc un seul appel groupé produit le
// même résultat sans relancer le binaire N fois).
func (m *Module) expandCIDRs(ctx context.Context, cidrs []string) []string {
	result, err := m.run.RunWithInput(ctx, "mapcidr", []string{"-silent"}, strings.Join(cidrs, "\n"), nil)
	if err != nil {
		warn("mapcidr failed (continuing): %v", err)
		return nil
	}
	return linesOf(result.Stdout)
}

// resolvePTR pipe les CIDR dans `dnsx -silent -resp-only -ptr` (RECON.md),
// après avoir écarté les plages trop larges (m.ptrMaxHostBits), avec une
// échéance dédiée (m.ptrTimeout) et la sortie streamée en direct (sinon infra
// reste en "RUN" muet pendant tout le sweep). Les trois bornes sont
// surchargeables par target via rate_limits.per_module.infra.
func (m *Module) resolvePTR(ctx context.Context, cidrs []string) []string {
	maxBits := m.ptrMaxHostBits()
	targets := make([]string, 0, len(cidrs))
	for _, c := range cidrs {
		if ptrTooLarge(c, maxBits) {
			warn("dnsx -ptr: skipping %s (partie hôte > %d bits, reverse DNS trop coûteux)", c, maxBits)
			continue
		}
		targets = append(targets, c)
	}
	if len(targets) == 0 {
		return nil
	}

	timeout := m.ptrTimeout()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	onLine := func(line string) { fmt.Fprintf(os.Stderr, "infra: dnsx-ptr: %s\n", line) }
	args := []string{"-silent", "-resp-only", "-ptr", "-t", fmt.Sprintf("%d", m.cfg.ThreadsFor(Name))}
	// Reverse DNS vers résolveurs (pas la cible) : débit DNS dédié, hors plafond
	// HTTP et hors canari (voir config.DNSRPSFor).
	args = append(args, ratelimit.ToolRateArgs("dnsx", m.cfg.DNSRPSFor(Name))...)
	result, err := m.run.RunWithInput(ctx, "dnsx", args, strings.Join(targets, "\n"), onLine)
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			warn("dnsx -ptr exceeded its dedicated %s budget (résultats partiels gardés, on continue)", timeout)
		} else {
			warn("dnsx -ptr failed (continuing): %v", err)
		}
	}
	if result == nil {
		return nil
	}
	return linesOf(result.Stdout) // partiel conservé en cas de timeout
}

// ptrTooLarge indique si un CIDR contient trop d'IP pour un reverse DNS
// raisonnable (partie hôte > maxHostBits). Une entrée qui n'est pas un CIDR
// (IP seule) est laissée passer : dnsx la gère directement.
func ptrTooLarge(cidr string, maxHostBits int) bool {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return false
	}
	ones, bits := ipnet.Mask.Size()
	return bits-ones > maxHostBits
}

// cdnNets : plages d'edges CDN partagés qu'il ne faut PAS traiter comme l'infra
// de la cible. Un service derrière CDN se résout vers ces IP ; les y scanner
// (ips_asn.txt -> portscan/tlsx/vhost) serait un scan de masse d'IP hors-scope,
// lent et sans valeur. Liste volontairement centrée sur Cloudflare (cas le plus
// fréquent du fronting bug bounty) ; extensible (Fastly/Akamai/…).
var cdnNets = parseCIDRs([]string{
	// Cloudflare IPv4 — https://www.cloudflare.com/ips-v4
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
	"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
	"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
})

func parseCIDRs(cidrs []string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(c); err == nil {
			out = append(out, n)
		}
	}
	return out
}

// isCDNCIDR indique si un CIDR (ou une IP nue) tombe dans une plage CDN connue.
func isCDNCIDR(cidr string) bool {
	cidr = strings.TrimSpace(cidr)
	ip, _, err := net.ParseCIDR(cidr)
	if err != nil {
		ip = net.ParseIP(cidr) // peut-être une IP nue
	}
	if ip == nil {
		return false
	}
	for _, n := range cdnNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// partitionCDN sépare les CIDR attribuables à la cible (own) des edges CDN
// partagés (cdn), en préservant l'ordre.
func partitionCDN(cidrs []string) (own, cdn []string) {
	for _, c := range cidrs {
		if isCDNCIDR(c) {
			cdn = append(cdn, c)
		} else {
			own = append(own, c)
		}
	}
	return own, cdn
}

// gcVersionRe extrait la version go1.NN que le panic de
// go4.org/unsafe/assume-no-moving-gc réclame dans son propre message
// (`... ASSUME_NO_MOVING_GC_UNSAFE_RISK_IT_WITH=go1.NN set.`).
var gcVersionRe = regexp.MustCompile(`ASSUME_NO_MOVING_GC_UNSAFE_RISK_IT_WITH=(go1\.\d+)`)

// defaultMetabigorTimeout borne metabigor indépendamment du budget global du
// module (rate_limits : 30 min par défaut, partagé par toutes les commandes
// d'infra). metabigor net --org scrape des sources externes sans timeout
// interne : sans cette échéance dédiée, une source lente bloquerait toute la
// branche infra -> merge -> M5... jusqu'à 30 min. Comme metabigor n'est qu'un
// complément d'asnmap (warn-and-continue), on préfère l'abandonner au bout de
// quelques minutes plutôt que de retenir le DAG. Surchargeable par target via
// rate_limits.per_module.infra.metabigor_timeout_minutes.
const defaultMetabigorTimeout = 4 * time.Minute

// Valeurs par défaut des bornes de dnsx -ptr, surchargeables par target via
// rate_limits.per_module.infra (voir config.ModuleRateLimit).
const (
	defaultPTRTimeout     = 10 * time.Minute
	defaultPTRMaxHostBits = 16 // /16 IPv4 = 65536 IP
)

// limits renvoie l'override per_module.infra (zéro-value si absent : lecture
// d'une map nil sûre en Go).
func (m *Module) limits() config.ModuleRateLimit { return m.cfg.RateLimits.PerModule[Name] }

func (m *Module) metabigorTimeout() time.Duration {
	if n := m.limits().MetabigorTimeoutMinutes; n > 0 {
		return time.Duration(n) * time.Minute
	}
	return defaultMetabigorTimeout
}

func (m *Module) ptrTimeout() time.Duration {
	if n := m.limits().PTRTimeoutMinutes; n > 0 {
		return time.Duration(n) * time.Minute
	}
	return defaultPTRTimeout
}

func (m *Module) ptrMaxHostBits() int {
	if n := m.limits().PTRMaxHostBits; n > 0 {
		return n
	}
	return defaultPTRMaxHostBits
}

// runMetabigor lance metabigor avec le garde-fou assume-no-moving-gc.
// Subtilité : ce garde-fou compare la variable d'environnement à la version
// Go avec laquelle *metabigor lui-même* a été compilé (via `go install`), pas
// celle de recon-mcp. Quand les deux diffèrent (metabigor installé avec un
// toolchain plus ancien que celui qui a buildé recon-mcp), la valeur dérivée
// de runtime.Version() ne correspond pas et metabigor panique quand même. On
// lit alors la version exacte que le message de panic réclame et on réessaie
// une fois avec — auto-correctif quel que soit le toolchain de metabigor.
func (m *Module) runMetabigor(ctx context.Context, args []string, stdin string) (*runner.Result, error) {
	// Échéance dédiée (voir defaultMetabigorTimeout) ; se combine avec le
	// timeout du runner (le plus court des deux l'emporte) et avec un quit.
	timeout := m.metabigorTimeout()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Stream la sortie en direct : metabigor n'affiche rien sinon et infra
	// reste en "RUN" muet ; on voit ainsi qu'il travaille (et quoi il trouve).
	onLine := func(line string) { fmt.Fprintf(os.Stderr, "infra: metabigor: %s\n", line) }

	result, err := m.run.RunWithInputEnv(ctx, "metabigor", args, stdin, metabigorEnv(), onLine)
	if err != nil && result != nil {
		if sub := gcVersionRe.FindStringSubmatch(result.Stderr); sub != nil && sub[1] != goMajorMinor() {
			env := []string{"ASSUME_NO_MOVING_GC_UNSAFE_RISK_IT_WITH=" + sub[1]}
			result, err = m.run.RunWithInputEnv(ctx, "metabigor", args, stdin, env, onLine)
		}
	}
	// Notre échéance dédiée a sauté : message précis (le runner, lui, afficherait
	// son propre timeout de 30 min, trompeur ici).
	if ctx.Err() == context.DeadlineExceeded {
		return result, fmt.Errorf("metabigor exceeded its dedicated %s budget (complément d'asnmap, abandonné)", timeout)
	}
	return result, err
}

// metabigorOrgIPs pipe org_name dans `metabigor net --org` (RECON.md),
// complète asnmap avec des IPs enregistrées à l'organisation via d'autres
// sources.
func (m *Module) metabigorOrgIPs(ctx context.Context, orgName string) []string {
	result, err := m.runMetabigor(ctx, []string{"net", "--org"}, orgName)
	if err != nil {
		warn("metabigor failed (continuing): %v", err)
		return nil
	}
	var ips []string
	for _, line := range linesOf(result.Stdout) {
		if cidrRe.MatchString(line) {
			ips = append(ips, cidrRe.FindAllString(line, -1)...)
		}
	}
	return ips
}

// expandTLDs teste, pour le nom de base extrait de `domain`, chaque TLD de
// commonTLDs autre que celui déjà utilisé, en parallèle (pool borné à
// ThreadsFor, cohérent avec le 3e niveau de parallélisme "-t threads"
// documenté dans RECON.md). Pas de binaire externe : requête HTTP directe,
// équivalent du `... | httpx -mc 200` documenté en alternative.
func (m *Module) expandTLDs(ctx context.Context, domain string) []string {
	base, currentTLD := splitBaseTLD(domain)
	if base == "" {
		return nil
	}

	threads := m.cfg.ThreadsFor(Name)
	if threads <= 0 {
		threads = 20
	}
	sem := make(chan struct{}, threads)
	client := &http.Client{Timeout: 8 * time.Second}

	var mu sync.Mutex
	var alive []string
	var g errgroup.Group
	for _, tld := range commonTLDs {
		if tld == currentTLD {
			continue
		}
		tld := tld
		g.Go(func() error {
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return nil
			}
			defer func() { <-sem }()

			candidate := base + "." + tld
			if status, ok := probeAlive(ctx, client, candidate); ok {
				mu.Lock()
				alive = append(alive, fmt.Sprintf("%s [%d]", candidate, status))
				mu.Unlock()
			}
			return nil
		})
	}
	g.Wait()

	sort.Strings(alive)
	return alive
}

func probeAlive(ctx context.Context, client *http.Client, host string) (int, bool) {
	for _, scheme := range []string{"https://", "http://"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+host, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		resp.Body.Close()
		if resp.StatusCode > 0 && resp.StatusCode < 500 {
			return resp.StatusCode, true
		}
	}
	return 0, false
}

// splitBaseTLD extrait un nom de base plausible pour l'expansion (ex.
// "target.com" -> "target", "com"). Heuristique volontairement simple : ne
// gère pas les TLD composés (co.uk) correctement (donnerait base="target",
// tld="co", ratant .uk), acceptable pour un module "bon marché" par défaut.
func splitBaseTLD(domain string) (base, tld string) {
	parts := strings.Split(domain, ".")
	if len(parts) < 2 {
		return "", ""
	}
	return strings.Join(parts[:len(parts)-1], "."), parts[len(parts)-1]
}

func sortedKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func linesOf(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

func dedupSorted(lines []string) []string {
	set := make(map[string]struct{}, len(lines))
	for _, l := range lines {
		set[l] = struct{}{}
	}
	return sortedKeys(set)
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
	fmt.Fprintf(os.Stderr, "infra: "+format+"\n", args...)
}
