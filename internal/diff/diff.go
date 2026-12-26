// Package diff calcule les NOUVEAUTÉS d'un scan par rapport au précédent (recon
// continu) : quels sous-domaines, URLs et fichiers JS sont apparus depuis la
// dernière fois. Le principe est volontairement simple et robuste : à la fin
// d'un scan réussi on compare les fichiers d'actifs (orientés ligne) à une
// copie « baseline » du run précédent, on rapporte les lignes nouvelles, puis
// on rafraîchit la baseline. Au premier scan (pas de baseline) on se contente
// d'établir la baseline sans rien déclarer comme « nouveau ».
package diff

import (
	"os"
	"path/filepath"
	"sort"
)

// baselineDirName est le sous-dossier d'output_dir où est conservée la copie
// des actifs du run précédent. Préfixé d'un point pour ne pas polluer la vue
// des résultats courants. À exclure des diffs eux-mêmes (c'est un dossier, pas
// un fichier d'actifs).
const baselineDirName = ".recon_baseline"

// TrackedAssets liste les fichiers d'actifs orientés ligne qui valent la peine
// d'être diffés entre deux runs. Volontairement curé (pas tous les fichiers de
// sortie) : les listes à forte valeur de hunting, stables et dédupliquées.
var TrackedAssets = []string{
	"all_subs.txt",       // merge_resolve : tous les sous-domaines découverts
	"alive_subs.txt",     // M5 : hosts vivants (la liste « argent »)
	"all_urls.txt",       // M7 : toutes les URLs
	"js_urls.txt",        // M8 : URLs de fichiers JS
	"api_urls.txt",       // M7 catégorisé : endpoints d'API
	"admin_urls.txt",     // M7 catégorisé : panels/admin
	"auth_urls.txt",      // M7 catégorisé : auth/login
	"sensitive_urls.txt", // M7 catégorisé : fichiers sensibles
}

// Result porte les nouveautés d'un fichier d'actif donné.
type Result struct {
	File string   // nom du fichier (ex. "alive_subs.txt")
	New  []string // lignes présentes maintenant, absentes de la baseline, triées
}

// NewItems renvoie les éléments présents dans current mais pas dans previous,
// dédupliqués et triés. Fonction pure (cœur testable du diff).
func NewItems(previous, current []string) []string {
	prev := make(map[string]struct{}, len(previous))
	for _, p := range previous {
		prev[p] = struct{}{}
	}
	seen := make(map[string]struct{}, len(current))
	var out []string
	for _, c := range current {
		if _, inPrev := prev[c]; inPrev {
			continue
		}
		if _, dup := seen[c]; dup {
			continue
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// BaselineDir renvoie le chemin du dossier baseline sous dir.
func BaselineDir(dir string) string {
	return filepath.Join(dir, baselineDirName)
}

// Compute compare les TrackedAssets de dir à leur copie dans la baseline.
// Renvoie un Result par fichier ayant gagné des lignes (les fichiers sans
// nouveauté sont omis). firstRun vaut true si aucune baseline n'existe encore :
// dans ce cas aucun Result n'est renvoyé (on n'inonde pas tout comme « nouveau »).
func Compute(dir string) (results []Result, firstRun bool, err error) {
	baseline := BaselineDir(dir)
	if _, statErr := os.Stat(baseline); os.IsNotExist(statErr) {
		return nil, true, nil
	} else if statErr != nil {
		return nil, false, statErr
	}

	for _, name := range TrackedAssets {
		curPath := filepath.Join(dir, name)
		current, readErr := readLines(curPath)
		if readErr != nil {
			// Fichier absent ce run (module sauté/non lancé) : rien à differ.
			continue
		}
		previous, _ := readLines(filepath.Join(baseline, name)) // absent = baseline vide
		if n := NewItems(previous, current); len(n) > 0 {
			results = append(results, Result{File: name, New: n})
		}
	}
	return results, false, nil
}

// UpdateBaseline rafraîchit la baseline avec les TrackedAssets courants de dir
// (copie de chaque fichier présent). Les actifs absents ce run sont laissés
// tels quels dans la baseline (on ne « perd » pas une liste parce qu'un module
// a été sauté à ce run) — appeler ResetBaseline pour repartir de zéro.
func UpdateBaseline(dir string) error {
	baseline := BaselineDir(dir)
	if err := os.MkdirAll(baseline, 0o755); err != nil {
		return err
	}
	for _, name := range TrackedAssets {
		src := filepath.Join(dir, name)
		data, err := os.ReadFile(src)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(baseline, name), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func readLines(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []string
	start := 0
	s := string(data)
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '\n' {
			line := trimSpace(s[start:i])
			if line != "" {
				out = append(out, line)
			}
			start = i + 1
		}
	}
	return out, nil
}

// trimSpace retire espaces/tabs/CR en bordure (évite d'importer strings juste
// pour ça, et surtout traite le \r des fichiers générés sous Windows).
func trimSpace(s string) string {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t' || s[0] == '\r') {
		s = s[1:]
	}
	for len(s) > 0 {
		c := s[len(s)-1]
		if c == ' ' || c == '\t' || c == '\r' {
			s = s[:len(s)-1]
			continue
		}
		break
	}
	return s
}
