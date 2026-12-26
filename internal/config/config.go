// Package config charge et valide recon.config.yaml, voir recon.md pour le
// schéma complet et la justification de chaque champ.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Scope             Scope             `yaml:"scope"`
	Wordlists         Wordlists         `yaml:"wordlists"`
	Resolvers         string            `yaml:"resolvers"`
	ScanProfile       string            `yaml:"scan_profile"`
	RateLimits        RateLimits        `yaml:"rate_limits"`
	BlockingDetection BlockingDetection `yaml:"blocking_detection"`
	APIKeys           APIKeys           `yaml:"api_keys"`
	Modules           ModulesToggle     `yaml:"modules"`
	ToolPaths         map[string]string `yaml:"tool_paths"`
	OutputDir         string            `yaml:"output_dir"`
	Notifications     Notifications     `yaml:"notifications"`

	// rpsFactorMilli est le facteur de débit courant en pour-mille (1000 =
	// 100 %), partagé entre toutes les goroutines du scan. Le canari (voir
	// internal/ratelimit + pipeline.StartCanary) peut le baisser en cours de
	// run via ReduceRPS ; RPSFor l'applique au moment où chaque module
	// construit sa commande. Non sérialisé (état runtime, pas de la config).
	rpsFactorMilli atomic.Int64 `yaml:"-"`
}

type Scope struct {
	Domain  string `yaml:"domain"`
	OrgName string `yaml:"org_name"`
}

// Notifications configure les notifications sortantes (scan démarré / terminé /
// interrompu). Un canal par type ; seul Discord (webhook) est câblé pour
// l'instant. Voir internal/notify.
type Notifications struct {
	Discord DiscordNotify `yaml:"discord"`
}

// DiscordNotify : notifications via un webhook de salon Discord. PRIVILÉGIER
// WebhookEnv (nom d'une variable d'environnement contenant l'URL) pour ne pas
// versionner le secret. Webhook (URL en clair) reste accepté par commodité mais
// n'a pas sa place dans un fichier suivi par git.
type DiscordNotify struct {
	WebhookEnv string   `yaml:"webhook_env"` // nom de la var d'env contenant l'URL du webhook (recommandé)
	Webhook    string   `yaml:"webhook"`     // URL directe (déconseillé : secret) ; fallback si WebhookEnv vide/absent de l'env
	Events     []string `yaml:"events"`      // sous-ensemble d'événements à notifier ; vide = tous
}

// DiscordWebhookURL résout l'URL effective : d'abord la variable d'env nommée
// par WebhookEnv, sinon l'URL en clair. Renvoie "" si rien n'est configuré
// (notifications désactivées).
func (n Notifications) DiscordWebhookURL() string {
	if env := n.Discord.WebhookEnv; env != "" {
		if v := os.Getenv(env); v != "" {
			return v
		}
	}
	return n.Discord.Webhook
}

type Wordlists struct {
	DNS          string `yaml:"dns"`
	Web          string `yaml:"web"`
	GithubDorks  string `yaml:"github_dorks"`
	Permutations string `yaml:"permutations"` // M2 : liste de patterns pour gotator, optionnel (fallback -prefixes intégré à gotator si vide)
}

type RateLimits struct {
	DefaultThreads int `yaml:"default_threads"`
	DefaultRPS     int `yaml:"default_rps"`
	// DNSRPS borne le débit de requêtes DNS/s vers les RÉSOLVEURS (puredns,
	// dnsx). Indépendant de default_rps/-r (politesse HTTP vers la cible) et du
	// canari : ces outils tapent des résolveurs publics, pas la cible, donc les
	// brider au débit HTTP (ex. 10 rps) rendait le bruteforce 100k inutilisable.
	// 0 = pas de plafond (puredns/massdns gèrent leur propre concurrence).
	DNSRPS                int                        `yaml:"dns_rps"`
	DefaultTimeoutMinutes int                        `yaml:"default_timeout_minutes"` // budget par commande externe lancée (pas pour tout le run)
	PerModule             map[string]ModuleRateLimit `yaml:"per_module"`
}

type ModuleRateLimit struct {
	Threads                int `yaml:"threads"`
	RPS                    int `yaml:"rps"` // plafond de requêtes/seconde pour ce module (0 = hérite de default_rps), voir RPSFor
	DelayBetweenRequestsMs int `yaml:"delay_between_requests_ms"`
	TimeoutMinutes         int `yaml:"timeout_minutes"`
	// Bornes dédiées des commandes externes lentes de M3 infra (voir
	// internal/modules/infra) ; n'ont de sens que pour per_module.infra.
	// 0/absent = valeur par défaut codée dans le module.
	MetabigorTimeoutMinutes int `yaml:"metabigor_timeout_minutes,omitempty"` // défaut 4
	PTRTimeoutMinutes       int `yaml:"ptr_timeout_minutes,omitempty"`       // défaut 10
	PTRMaxHostBits          int `yaml:"ptr_max_host_bits,omitempty"`         // défaut 16 (= /16)
}

// BlockingDetection configure la réaction du runner face à une série de
// 403/429 consécutifs (WAF ou rate-limit qui se déclenche en cours de scan).
type BlockingDetection struct {
	MaxConsecutive403 int     `yaml:"max_consecutive_403"`
	MaxConsecutive429 int     `yaml:"max_consecutive_429"`
	OnTrigger         string  `yaml:"on_trigger"` // pause_and_reduce | abort | alert_only
	PauseSeconds      int     `yaml:"pause_seconds"`
	ReduceFactor      float64 `yaml:"reduce_factor"`

	// Canari : une goroutine lancée pour toute la durée d'un `scan` qui sonde
	// l'apex (scope.domain) et réagit aux 429 répétés (réduire puis
	// abandonner), voir internal/ratelimit.Canary et pipeline.StartCanary.
	CanaryEnabled         *bool `yaml:"canary_enabled"`          // nil/absent = activé (défaut true)
	CanaryIntervalSeconds int   `yaml:"canary_interval_seconds"` // défaut 30
	CanaryMaxReductions   int   `yaml:"canary_max_reductions"`   // défaut 3 : après N réductions encore bloqué → abort
}

// CanaryOn indique si le canari doit tourner. Activé par défaut (champ absent
// de la config), désactivable explicitement via `canary_enabled: false` ou le
// flag CLI `--no-canary`.
func (b BlockingDetection) CanaryOn() bool {
	return b.CanaryEnabled == nil || *b.CanaryEnabled
}

type APIKeys struct {
	GithubToken  string `yaml:"github_token"`   // M10 : GitDorker + trufflehog github
	ShodanAPIKey string `yaml:"shodan_api_key"` // M4 : favUp, recherche par hash de favicon
	PDCPAPIKey   string `yaml:"pdcp_api_key"`   // M3 : asnmap refuse de tourner sans clé ProjectDiscovery Cloud, gratuite sur cloud.projectdiscovery.io
}

type ModulesToggle struct {
	DeepPassive  bool `yaml:"deep_passive"`  // M1 : active amass en plus de subfinder/findomain
	FullPorts    bool `yaml:"full_ports"`    // M11 : scan 65535 ports au lieu du top 1000
	FastDirbrute bool `yaml:"fast_dirbrute"` // M9 : feroxbuster (par host) au lieu de dirsearch, alternative vitesse

	// ExtraURLSources (M7) : par défaut seul waymore tourne (il agrège déjà
	// wayback/gau/otx/commoncrawl). true = ajoute waybackurls + gau + katana,
	// plus de couverture au prix de plus de bruit et de 429. Voir urldiscovery.
	ExtraURLSources bool `yaml:"extra_url_sources"`

	// Modules opt-in : exclus du `scan` par défaut (bruyants / fragiles /
	// générateurs de 429), à activer explicitement. `run <module>` et les tools
	// MCP les lancent toujours à la demande. Voir pipeline.DefaultScanModules.
	Vhost         bool `yaml:"vhost"`         // M6  : ffuf Host-header par IP (très bruyant)
	Dirbrute      bool `yaml:"dirbrute"`      // M9  : bruteforce de répertoires (actif, 429)
	OsintDork     bool `yaml:"osintdork"`     // MB  : scraping HTML DuckDuckGo (fragile)
	ParamDiscover bool `yaml:"paramdiscover"` // M15 : arjun, découverte de params (actif)
}

// ToolPath renvoie le chemin configuré pour un outil qui n'a pas de paquet
// installable (pip/go install) avec un binaire sur le PATH sous un nom
// stable : favUp, hosthunter, GitDorker, metafinder, git-wild-hunt, lazyegg
// sont de simples scripts Python distribués en clone git (voir RECON.md,
// M4/M6/M8/M10), invoqués via `python3 {tool_paths.<key>} ...`. Clé absente
// ou vide = pas configuré, au module appelant de warn-and-skip plutôt que
// de deviner un chemin.
func (c *Config) ToolPath(key string) (string, bool) {
	path, ok := c.ToolPaths[key]
	if !ok || path == "" {
		return "", false
	}
	return path, true
}

// Load lit et parse le fichier de config YAML, puis applique les valeurs
// par défaut pour tout champ non renseigné.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config %s: %w", path, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parsing config %s: %w", path, err)
	}
	cfg.applyDefaults()

	// Rend le binaire lançable depuis n'importe quel CWD : les chemins
	// relatifs de la config sont résolus par rapport au DOSSIER du fichier de
	// config, jamais au répertoire courant.
	baseDir := filepath.Dir(path)
	if abs, err := filepath.Abs(baseDir); err == nil {
		baseDir = abs
	}
	cfg.resolvePaths(baseDir)
	return &cfg, nil
}

// resolvePaths rend absolus tous les chemins relatifs de la config, résolus
// par rapport à baseDir (le dossier du fichier de config). Un chemin déjà
// absolu ou un champ vide (optionnel) est laissé tel quel.
func (c *Config) resolvePaths(baseDir string) {
	abs := func(p string) string {
		if p == "" {
			return p
		}
		// ~ et $VAR/${VAR} : rend les configs portables entre machines et
		// utilisateurs (ex. webanalyze_apps: ~/.config/webanalyze/...).
		if p == "~" || strings.HasPrefix(p, "~/") {
			if home, err := os.UserHomeDir(); err == nil {
				p = filepath.Join(home, strings.TrimPrefix(strings.TrimPrefix(p, "~"), "/"))
			}
		}
		p = os.ExpandEnv(p)
		if filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(baseDir, p)
	}
	c.OutputDir = abs(c.OutputDir)
	c.Resolvers = abs(c.Resolvers)
	c.Wordlists.DNS = abs(c.Wordlists.DNS)
	c.Wordlists.Web = abs(c.Wordlists.Web)
	c.Wordlists.GithubDorks = abs(c.Wordlists.GithubDorks)
	c.Wordlists.Permutations = abs(c.Wordlists.Permutations)
	for k, v := range c.ToolPaths {
		c.ToolPaths[k] = abs(v)
	}
}

func (c *Config) applyDefaults() {
	if c.ScanProfile == "" {
		c.ScanProfile = "normal"
	}
	if c.RateLimits.DefaultThreads == 0 {
		c.RateLimits.DefaultThreads = 50
	}
	if c.RateLimits.DefaultTimeoutMinutes == 0 {
		// 5 minutes suffit pour crt.sh/subfinder/assetfinder (M1), mais une
		// commande de bruteforce (puredns, ffuf, gotator sur des wordlists
		// de dizaines de milliers d'entrées) dépasse largement ce budget,
		// d'où un défaut plus généreux, ajustable par module via
		// rate_limits.per_module.<module>.timeout_minutes.
		c.RateLimits.DefaultTimeoutMinutes = 30
	}
	if c.BlockingDetection.MaxConsecutive403 == 0 {
		c.BlockingDetection.MaxConsecutive403 = 15
	}
	if c.BlockingDetection.MaxConsecutive429 == 0 {
		c.BlockingDetection.MaxConsecutive429 = 5
	}
	if c.BlockingDetection.OnTrigger == "" {
		c.BlockingDetection.OnTrigger = "pause_and_reduce"
	}
	if c.BlockingDetection.PauseSeconds == 0 {
		c.BlockingDetection.PauseSeconds = 60
	}
	if c.BlockingDetection.ReduceFactor == 0 {
		c.BlockingDetection.ReduceFactor = 0.5
	}
	if c.BlockingDetection.CanaryIntervalSeconds == 0 {
		c.BlockingDetection.CanaryIntervalSeconds = 30
	}
	if c.BlockingDetection.CanaryMaxReductions == 0 {
		c.BlockingDetection.CanaryMaxReductions = 3
	}
	if c.OutputDir == "" {
		c.OutputDir = "."
	}
	// Facteur de débit à 100 % au démarrage (le canari le baissera au besoin).
	if c.rpsFactorMilli.Load() == 0 {
		c.rpsFactorMilli.Store(1000)
	}
}

// ThreadsFor renvoie le nombre de threads effectif pour un module donné :
// valeur par défaut du scan_profile, puis override per_module s'il existe.
func (c *Config) ThreadsFor(module string) int {
	threads := c.RateLimits.DefaultThreads
	switch c.ScanProfile {
	case "stealth":
		threads = minInt(threads, 10)
	case "aggressive":
		threads = maxInt(threads, 100)
	}
	if override, ok := c.RateLimits.PerModule[module]; ok && override.Threads > 0 {
		threads = override.Threads
	}
	return threads
}

// RPSFor renvoie le plafond de requêtes/seconde effectif pour un module :
// base = override per_module.rps s'il existe, sinon default_rps ; le tout
// multiplié par le facteur de débit courant (abaissé par le canari via
// ReduceRPS). 0 = pas de plafond (comportement par défaut de l'outil, flag
// non ajouté — voir ratelimit.ToolRateArgs). Un plafond non nul ne descend
// jamais sous 1 rps, même après plusieurs réductions.
func (c *Config) RPSFor(module string) int {
	base := c.RateLimits.DefaultRPS
	if override, ok := c.RateLimits.PerModule[module]; ok && override.RPS > 0 {
		base = override.RPS
	}
	if base <= 0 {
		return 0
	}
	factor := c.rpsFactorMilli.Load()
	if factor >= 1000 || factor <= 0 {
		return base
	}
	scaled := int(int64(base) * factor / 1000)
	if scaled < 1 {
		scaled = 1
	}
	return scaled
}

// DNSRPSFor renvoie le plafond de requêtes DNS/s vers les résolveurs pour les
// outils de résolution (puredns, dnsx). Contrairement à RPSFor, il n'applique
// NI le facteur du canari (ReduceRPS) NI default_rps : la résolution DNS ne
// touche pas la cible mais des résolveurs publics, elle ne doit donc pas être
// ralentie par la politesse HTTP ni par un 429 détecté sur l'apex. 0 = pas de
// plafond (flag non ajouté, puredns/massdns s'auto-limitent). Un override
// per_module.<m>.rps n'entre volontairement pas en jeu ici.
func (c *Config) DNSRPSFor(module string) int {
	if c.RateLimits.DNSRPS < 0 {
		return 0
	}
	return c.RateLimits.DNSRPS
}

// ReduceRPS abaisse le facteur de débit courant en le multipliant par factor
// (ex. 0.5 = -50 %), de façon thread-safe. factor hors ]0,1[ est ignoré. Le
// facteur ne tombe jamais à 0 (plancher à 1 pour-mille) pour qu'un module
// garde au moins 1 rps. Appelé par le canari quand il détecte des 429.
func (c *Config) ReduceRPS(factor float64) {
	if factor <= 0 || factor >= 1 {
		return
	}
	for {
		cur := c.rpsFactorMilli.Load()
		next := int64(float64(cur) * factor)
		if next < 1 {
			next = 1
		}
		if c.rpsFactorMilli.CompareAndSwap(cur, next) {
			return
		}
	}
}

// RPSFactor renvoie le facteur de débit courant (1.0 = 100 %), pour les logs.
func (c *Config) RPSFactor() float64 {
	return float64(c.rpsFactorMilli.Load()) / 1000
}

// SetDefaultRPS écrase default_rps, utilisé par le flag CLI global `-r`/`--rps`.
func (c *Config) SetDefaultRPS(rps int) {
	c.RateLimits.DefaultRPS = rps
}

// TimeoutFor renvoie le budget de temps effectif pour une commande externe
// lancée par un module donné : valeur par défaut, puis override per_module
// s'il existe. S'applique par commande (chaque appel à runner.Run), pas au
// module entier.
func (c *Config) TimeoutFor(module string) time.Duration {
	minutes := c.RateLimits.DefaultTimeoutMinutes
	if override, ok := c.RateLimits.PerModule[module]; ok && override.TimeoutMinutes > 0 {
		minutes = override.TimeoutMinutes
	}
	return time.Duration(minutes) * time.Minute
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
