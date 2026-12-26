package state

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"reconmcp/internal/modules"
)

func TestRecord_Statuses(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name       string
		runErr     error
		wantStatus Status
		wantErr    bool // Error renseigné
		wantSumm   bool // Summary renseigné
	}{
		{"succès", nil, StatusDone, false, false},
		{"skip (ErrNoInput)", modules.NoInput("alive_subs.txt is empty or missing"), StatusSkipped, false, true},
		{"skip (sentinelle nue)", modules.ErrNoInput, StatusSkipped, false, true},
		{"échec réel", errToolCrashed{}, StatusFailed, true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st := &State{Entries: map[string]Entry{}}
			out := modules.Output{Summary: "ran"}
			st.Record("m", now, now, out, c.runErr)
			e := st.Entries["m"]
			if e.Status != c.wantStatus {
				t.Errorf("status = %q, want %q", e.Status, c.wantStatus)
			}
			if (e.Error != "") != c.wantErr {
				t.Errorf("Error=%q, wantErr=%v", e.Error, c.wantErr)
			}
			// Un skip remplace le Summary du module par sa raison ; un succès
			// garde le Summary du module.
			if c.wantStatus == StatusSkipped && e.Summary == "" {
				t.Errorf("skip should carry the reason in Summary")
			}
			if c.wantStatus == StatusDone && e.Summary != "ran" {
				t.Errorf("done should keep module Summary, got %q", e.Summary)
			}
		})
	}
}

type errToolCrashed struct{}

func (errToolCrashed) Error() string { return "tool crashed: exit status 2" }

func TestEntry_Duration(t *testing.T) {
	start := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		e    Entry
		want time.Duration
	}{
		{"normal", Entry{StartedAt: start, FinishedAt: start.Add(90 * time.Second)}, 90 * time.Second},
		{"started manquant", Entry{FinishedAt: start}, 0},
		{"finished manquant (en cours)", Entry{StartedAt: start}, 0},
		{"fin avant début (horloge incohérente)", Entry{StartedAt: start, FinishedAt: start.Add(-time.Second)}, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := c.e.Duration(); got != c.want {
				t.Errorf("Duration() = %v, want %v", got, c.want)
			}
		})
	}
}

// TestSave_AtomicNoTemp vérifie que Save ne laisse aucun fichier temporaire
// derrière lui et que le résultat est relisable par Load : la propriété clé
// de l'écriture atomique utilisée pour que `status` depuis un autre terminal
// ne lise jamais un state.json tronqué.
func TestSave_AtomicNoTemp(t *testing.T) {
	dir := t.TempDir()
	st, err := Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	st.SetRunning("alive", time.Now())
	if err := st.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
		if strings.Contains(e.Name(), ".tmp-") {
			t.Errorf("fichier temporaire résiduel: %q", e.Name())
		}
	}
	if len(names) != 1 || names[0] != fileName {
		t.Errorf("contenu du dossier = %v, want [%s] uniquement", names, fileName)
	}

	// Relisable et cohérent.
	reloaded, err := Load(dir)
	if err != nil {
		t.Fatalf("Load après Save: %v", err)
	}
	if reloaded.Entries["alive"].Status != StatusRunning {
		t.Errorf("entrée perdue au rechargement: %+v", reloaded.Entries["alive"])
	}
}

// TestSave_ConcurrentValid exécute de nombreux Save concurrents (comme le
// pipeline multithread) : state.json doit rester un JSON valide à chaque
// instant où un lecteur l'ouvre, jamais un fichier à moitié écrit.
func TestSave_ConcurrentValid(t *testing.T) {
	dir := t.TempDir()
	st, err := Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	var wg sync.WaitGroup
	// Écrivains : chacun pose une entrée puis sauve, en boucle.
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			mod := "m" + string(rune('a'+n))
			for j := 0; j < 50; j++ {
				st.SetRunning(mod, time.Now())
				if err := st.Save(); err != nil {
					t.Errorf("Save: %v", err)
					return
				}
			}
		}(i)
	}
	// Lecteurs concurrents : Load ne doit jamais échouer sur un JSON tronqué.
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				if _, err := Load(dir); err != nil {
					t.Errorf("Load concurrent a vu un fichier invalide: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()

	// Aucun .tmp- ne doit subsister une fois tout terminé.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Errorf("fichier temporaire résiduel après run concurrent: %q", filepath.Join(dir, e.Name()))
		}
	}
}
