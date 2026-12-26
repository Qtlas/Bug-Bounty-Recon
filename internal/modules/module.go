// Package modules définit le contrat commun à tous les modules de recon
// (M1..M13, MA, MB). L'orchestrateur (internal/pipeline, à venir) construit
// le graphe de dépendances de recon.md uniquement à partir de DependsOn(),
// donc ajouter un module ne demande jamais de toucher au scheduler.
package modules

import (
	"context"
	"errors"
	"fmt"
)

// ErrNoInput signale qu'un module n'a rien à traiter parce que son fichier
// d'entrée est absent ou vide — typiquement un module amont a réussi mais
// n'a rien produit (infra sans clé PDCP = 0 IP, alive sans httpx = 0 host).
// Ce n'est pas un échec : l'enregistrement d'état le marque "skipped" plutôt
// que "failed", et le pipeline le traite comme un no-op réussi vis-à-vis des
// dépendances (ses dépendants tournent et décident eux-mêmes de skipper sur
// une entrée vide, plutôt que d'être marqués "dépendance en échec"). À
// distinguer d'une vraie panne (binaire qui crashe, sortie malformée).
var ErrNoInput = errors.New("no input to process")

// NoInput enveloppe ErrNoInput avec une raison lisible, tout en restant
// détectable via errors.Is(err, ErrNoInput).
func NoInput(reason string) error {
	return fmt.Errorf("%w: %s", ErrNoInput, reason)
}

// Input regroupe les données qu'un module peut consommer. Un module ne lit
// que les champs dont il a besoin (ex. M1 n'utilise que Domain).
type Input struct {
	Domain    string
	OrgName   string
	SubsFile  string // chemin vers un fichier de sous-domaines, pour les modules qui en consomment un
	OutputDir string
}

// Output est ce qu'un module produit : les fichiers écrits sur disque, plus
// un résumé court destiné aux surfaces qui ne doivent pas recevoir le
// contenu brut complet (ex. un tool MCP sur M7 qui peut générer des
// milliers de lignes d'URLs).
type Output struct {
	Files   map[string]string // nom logique -> chemin du fichier écrit
	Summary string
	Count   int
}

type Module interface {
	Name() string
	DependsOn() []string
	Run(ctx context.Context, in Input) (Output, error)
}
