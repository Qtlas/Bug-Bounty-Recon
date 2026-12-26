package ratelimit

import "strconv"

// toolRateFlag associe chaque binaire externe qui frappe la surface
// HTTP/DNS de la target au nom de SON flag natif de débit (requêtes par
// seconde). Seuls les outils dont le trafic va vers la target sont listés :
// les outils passifs ou qui tapent des tiers (subfinder, gau, waybackurls,
// trufflehog, metabigor...) n'y sont pas, les brider ne réduirait pas les 429
// de la target.
//
// ATTENTION : un flag inexact est avalé silencieusement ou fait planter
// l'outil (cf. le bug historique puredns `-o` vs `-w`). Chaque entrée a été
// alignée sur le `--help` du binaire ; revérifier avant d'ajouter un outil.
var toolRateFlag = map[string]string{
	"httpx":       "-rate-limit", // ProjectDiscovery : requêtes/s
	"dnsx":        "-rate-limit", // ProjectDiscovery : requêtes/s (surtout vers les résolveurs)
	"katana":      "-rate-limit", // ProjectDiscovery : requêtes/s
	"naabu":       "-rate",       // ProjectDiscovery : paquets/s
	"ffuf":        "-rate",       // requêtes/s (0 = illimité)
	"feroxbuster": "--rate-limit",
	"dirsearch":   "--max-rate",
	"puredns":     "--rate-limit", // requêtes DNS/s vers les résolveurs
}

// ToolRateArgs renvoie les arguments à ajouter à la commande d'un outil pour
// plafonner son débit à rps requêtes/seconde, ou nil si rps <= 0 (pas de
// plafond, on laisse le défaut de l'outil) ou si l'outil n'expose pas de flag
// de débit connu. L'appelant fait :
//
//	args = append(args, ratelimit.ToolRateArgs("httpx", m.cfg.RPSFor(Name))...)
func ToolRateArgs(tool string, rps int) []string {
	if rps <= 0 {
		return nil
	}
	flag, ok := toolRateFlag[tool]
	if !ok {
		return nil
	}
	return []string{flag, strconv.Itoa(rps)}
}
