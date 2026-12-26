package pipeline

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const lockFileName = "scan.lock"

// LockInfo décrit le scan actif sur une target : quel process (pid), lancé
// quand, avec quels modules. Persisté en JSON dans <output_dir>/scan.lock
// le temps que `recon-cli scan` tourne, pour que `quit`/`status` lancés
// depuis un autre terminal puissent le retrouver.
type LockInfo struct {
	PID       int       `json:"pid"`
	StartedAt time.Time `json:"started_at"`
	Modules   []string  `json:"modules"`
}

func lockPath(outputDir string) string { return filepath.Join(outputDir, lockFileName) }

// AcquireLock crée le fichier de verrou pour outputDir, et échoue si un scan
// tourne déjà pour cette target (process vivant derrière un verrou existant).
// L'appelant doit appeler release() une fois le scan terminé (defer).
func AcquireLock(outputDir string, mods []string) (release func(), err error) {
	if info, running := Status(outputDir); running {
		return nil, fmt.Errorf("a scan is already running for this target (pid %d, started %s) — use `recon-cli quit` to stop it first",
			info.PID, info.StartedAt.Format(time.RFC3339))
	}
	if err := os.MkdirAll(outputDir, 0o755); err != nil {
		return nil, err
	}
	info := LockInfo{PID: os.Getpid(), StartedAt: time.Now(), Modules: mods}
	data, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return nil, err
	}
	path := lockPath(outputDir)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return nil, err
	}
	return func() { os.Remove(path) }, nil
}

func readLock(outputDir string) (LockInfo, error) {
	var info LockInfo
	data, err := os.ReadFile(lockPath(outputDir))
	if err != nil {
		return info, err
	}
	err = json.Unmarshal(data, &info)
	return info, err
}

// processAlive vérifie qu'un pid correspond à un process vivant, sans lui
// envoyer de vrai signal (signal 0 = test de présence uniquement, POSIX).
func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return proc.Signal(syscall.Signal(0)) == nil
}

// Status renvoie les infos du verrou pour outputDir et si le process qui le
// détient est toujours vivant (un verrou orphelin, ex. après un kill -9,
// laisse running=false).
func Status(outputDir string) (info LockInfo, running bool) {
	info, err := readLock(outputDir)
	if err != nil {
		return LockInfo{}, false
	}
	return info, processAlive(info.PID)
}

// Quit envoie SIGTERM au process qui détient le verrou pour outputDir : le
// `recon-cli scan` en cours annule son contexte, laisse les commandes
// externes en vol se faire tuer proprement, marque les modules restants
// "interrupted", et sort.
func Quit(outputDir string) error {
	info, running := Status(outputDir)
	if !running {
		return fmt.Errorf("no scan currently running for this target")
	}
	proc, err := os.FindProcess(info.PID)
	if err != nil {
		return err
	}
	return proc.Signal(syscall.SIGTERM)
}
