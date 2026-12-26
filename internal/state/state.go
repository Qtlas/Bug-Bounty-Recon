// Package state persiste, par target (un fichier state.json dans
// output_dir), quel module a tourné, quand, et avec quel résultat. Sert de
// base à `recon-cli state`, qui compare ce fichier au roadmap complet de
// RECON.md pour afficher ce qui est fait et ce qui reste.
package state

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"reconmcp/internal/modules"
)

const fileName = "state.json"

type Status string

const (
	StatusDone   Status = "done"
	StatusFailed Status = "failed"
	// StatusRunning marque un module en cours d'exécution par le pipeline
	// (recon-cli scan), pour que `recon-cli status` reflète l'avancement
	// pendant un run, pas seulement une fois terminé.
	StatusRunning Status = "running"
	// StatusInterrupted marque un module pas (ou plus) en train de tourner
	// parce que le scan a été arrêté (Ctrl+C / `recon-cli quit`) avant qu'il
	// ne démarre, ou parce qu'une de ses dépendances a échoué.
	StatusInterrupted Status = "interrupted"
	// StatusSkipped marque un module qui a tourné mais n'avait rien à traiter
	// (entrée absente/vide parce qu'un module amont n'a rien produit, voir
	// modules.ErrNoInput). Ce n'est pas un échec : à distinguer de
	// StatusFailed (vraie panne) au triage.
	StatusSkipped Status = "skipped"
)

type Entry struct {
	Status     Status            `json:"status"`
	StartedAt  time.Time         `json:"started_at"`
	FinishedAt time.Time         `json:"finished_at"`
	Summary    string            `json:"summary,omitempty"`
	Files      map[string]string `json:"files,omitempty"`
	Error      string            `json:"error,omitempty"`
}

// Duration renvoie le temps d'exécution du module (FinishedAt - StartedAt), ou
// 0 si l'un des deux horodatages manque (module jamais fini, ou entrée d'un
// ancien state.json sans StartedAt). Utile pour objectiver les modules lents et
// le réglage des timeouts dédiés.
func (e Entry) Duration() time.Duration {
	if e.StartedAt.IsZero() || e.FinishedAt.IsZero() || e.FinishedAt.Before(e.StartedAt) {
		return 0
	}
	return e.FinishedAt.Sub(e.StartedAt)
}

// State est indexé par nom de module (modules.Module.Name()), une seule
// entrée par module : un rerun écrase le précédent résultat. mu protège
// Entries/Save : le pipeline (recon-cli scan) fait tourner plusieurs
// modules en parallèle, chacun mettant à jour ce même State depuis sa
// propre goroutine.
type State struct {
	Entries map[string]Entry `json:"entries"`
	path    string
	mu      sync.Mutex
}

// Load lit <outputDir>/state.json. Un fichier absent n'est pas une erreur,
// c'est l'état initial normal d'une target jamais scannée.
func Load(outputDir string) (*State, error) {
	path := filepath.Join(outputDir, fileName)
	st := &State{Entries: make(map[string]Entry), path: path}

	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, st); err != nil {
		return nil, err
	}
	if st.Entries == nil {
		st.Entries = make(map[string]Entry)
	}
	st.path = path
	return st, nil
}

// Save persiste l'état complet sous s.mu : deux modules qui terminent en
// même temps ne doivent jamais entrelacer leurs écritures sur state.json.
//
// Écriture ATOMIQUE (fichier temporaire dans le même dossier + rename) : un
// `recon-cli status` lancé depuis un autre terminal pendant un scan lit soit
// l'ancien état complet, soit le nouveau, jamais un JSON tronqué en cours
// d'écriture (os.WriteFile tronque puis réécrit, fenêtre pendant laquelle un
// lecteur concurrent voyait un fichier à moitié écrit → "could not load
// state.json"). rename(2) est atomique sur un même système de fichiers.
func (s *State) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp(dir, fileName+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	// En cas d'échec en cours de route, ne pas laisser traîner le fichier
	// temporaire (le rename réussi le consomme, ce Remove devient alors un
	// no-op inoffensif).
	defer os.Remove(tmpName)

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	// fsync avant rename : garantit que le contenu est sur disque avant de
	// publier le nouveau fichier, pas seulement le rename.
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		return err
	}
	return os.Rename(tmpName, s.path)
}

// Record enregistre le résultat d'un run de module (succès ou échec).
// N'appelle pas Save : à l'appelant de le faire une fois prêt à persister.
func (s *State) Record(module string, started, finished time.Time, out modules.Output, runErr error) {
	e := Entry{
		StartedAt:  started,
		FinishedAt: finished,
		Summary:    out.Summary,
		Files:      out.Files,
	}
	switch {
	case runErr == nil:
		e.Status = StatusDone
	case errors.Is(runErr, modules.ErrNoInput):
		// Rien à traiter : no-op, pas une panne. La raison va dans Summary
		// (lu comme une note bénigne), Error reste vide.
		e.Status = StatusSkipped
		e.Summary = runErr.Error()
	default:
		e.Status = StatusFailed
		e.Error = runErr.Error()
	}
	s.setEntry(module, e)
}

// SetRunning marque un module comme en cours d'exécution, pour que
// `recon-cli status` lancé depuis un autre terminal voie l'avancement en
// direct pendant un `recon-cli scan`.
func (s *State) SetRunning(module string, startedAt time.Time) {
	s.setEntry(module, Entry{Status: StatusRunning, StartedAt: startedAt})
}

// SetInterrupted marque un module qui n'a pas tourné (ou pas fini) à cause
// d'un arrêt du pipeline (Ctrl+C / `recon-cli quit`) ou d'une dépendance en
// échec, avec la raison en clair.
func (s *State) SetInterrupted(module, reason string) {
	s.setEntry(module, Entry{Status: StatusInterrupted, Error: reason, FinishedAt: time.Now()})
}

func (s *State) setEntry(module string, e Entry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Entries == nil {
		s.Entries = make(map[string]Entry)
	}
	s.Entries[module] = e
}

// RoadmapEntry décrit un module du plan complet de RECON.md (M1..M13, MB),
// implémenté ou non, pour que `recon-cli state` puisse afficher aussi les
// modules qui n'existent pas encore dans internal/modules.
type RoadmapEntry struct {
	ID          string // "M1", "M2", "M3"...
	Module      string // nom retourné par modules.Module.Name(), une fois implémenté
	Phase       string // description courte, ex. "passive_subdomain_enum"
	Implemented bool
}

// Roadmap est l'ordre du graphe de dépendances de RECON.md, pas forcément
// l'ordre d'exécution réel une fois le pipeline parallèle en place (voir
// la section "Graphe de dépendances" de RECON.md pour ce qui peut tourner
// en parallèle).
var Roadmap = []RoadmapEntry{
	{"M1", "passive", "passive_subdomain_enum", true},
	{"M2", "activebrute", "active_subdomain_bruteforce", true},
	{"M3", "infra", "infra_mapping", true},
	{"M12", "tlsx", "cert_san_enum", true},
	{"merge", "merge_resolve", "merge_and_resolve", true},
	{"M5", "alive", "alive_detection_and_fingerprint", true},
	{"M4", "originip", "origin_ip_discovery", true},
	{"M6", "vhost", "vhost_enum", true},
	{"M7", "urldiscovery", "url_endpoint_discovery", true},
	{"M8", "jsanalysis", "js_analysis_secrets", true},
	{"M9", "dirbrute", "dir_bruteforce_sensitive", true},
	{"M10", "githubintel", "github_source_intel", true},
	{"M14", "cloudenum", "cloud_bucket_enum", true},
	{"M11", "portscan", "port_scan_fingerprint", true},
	{"M13", "takeover", "subdomain_takeover_check", true},
	{"MB", "osintdork", "smart_osint_dorking", true},
	{"M15", "paramdiscover", "param_discovery", true},
}
