package ratelimit

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"time"
)

// CanaryConfig paramètre le thread-canari (voir Canary). Les valeurs viennent
// de config.BlockingDetection, mais Canary reste découplé de config : il ne
// connaît que ces primitives et deux callbacks.
type CanaryConfig struct {
	Interval      time.Duration // délai entre deux sondes de l'apex
	Max429        int           // nombre de 429 consécutifs qui déclenche une réaction
	OnTrigger     string        // pause_and_reduce (défaut) | abort | alert_only
	PauseSeconds  int           // pause après une réduction (laisse le débit baisser réellement)
	ReduceFactor  float64       // transmis tel quel à onReduce (ex. 0.5)
	MaxReductions int           // après ce nombre de réductions encore bloqué → abort
}

// Canary sonde périodiquement l'apex (https://{domain}) pendant toute la
// durée d'un scan et réagit aux 429 répétés, la cause #1 des blocages serveur
// quand plusieurs outils tapent la target en parallèle.
//
// Réaction par défaut (on_trigger=pause_and_reduce) : « réduire puis
// abandonner ». Chaque série de Max429 appelle onReduce (qui abaisse le débit
// des modules PAS ENCORE démarrés — un outil déjà en vol n'est pas
// re-bridable) puis met en pause. Si les 429 persistent après MaxReductions
// réductions, onAbort est appelé (même chemin d'arrêt propre que
// `quit`/Ctrl+C). on_trigger=abort coupe au premier déclenchement ;
// alert_only ne fait que logger.
//
// Limitation connue : le canari ne sonde que l'apex. Un 429 propre à un
// sous-domaine ou un WAF spécifique reste capté par le Detector per-host de
// M2/M6, pas ici.
//
// Canary retourne quand ctx est annulé (fin de scan, interruption) ou après
// avoir appelé onAbort.
func Canary(ctx context.Context, domain string, cfg CanaryConfig, onReduce, onAbort func()) {
	if domain == "" {
		return
	}
	if cfg.Interval <= 0 {
		cfg.Interval = 30 * time.Second
	}
	if cfg.Max429 <= 0 {
		cfg.Max429 = 5
	}

	client := &http.Client{Timeout: 10 * time.Second}
	url := "https://" + domain
	reactor := newCanaryReactor(domain, cfg, onReduce, onAbort)

	ticker := time.NewTicker(cfg.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		pause, abort := reactor.observe(probeStatus(ctx, client, url))
		if abort {
			onAbort()
			return
		}
		if pause > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(pause):
			}
		}
	}
}

// canaryReactor porte la machine à états « réduire puis abandonner »,
// extraite de la boucle I/O pour être testable sans réseau. observe reçoit le
// code de statut d'une sonde et renvoie la pause à observer (avant la
// prochaine sonde) et si le scan doit être abandonné. Il appelle onReduce
// quand il abaisse le débit ; l'abandon est signalé par le retour abort=true
// (l'appelant invoque onAbort), pour que la décision soit vérifiable en test.
type canaryReactor struct {
	domain         string
	cfg            CanaryConfig
	onReduce       func()
	consecutive429 int
	reductions     int
}

func newCanaryReactor(domain string, cfg CanaryConfig, onReduce, _ func()) *canaryReactor {
	return &canaryReactor{domain: domain, cfg: cfg, onReduce: onReduce}
}

func (r *canaryReactor) observe(status int) (pause time.Duration, abort bool) {
	if status != http.StatusTooManyRequests {
		r.consecutive429 = 0
		return 0, false
	}
	r.consecutive429++
	if r.consecutive429 < r.cfg.Max429 {
		return 0, false
	}
	r.consecutive429 = 0

	switch r.cfg.OnTrigger {
	case "alert_only":
		canaryWarn("apex %s returning 429 (alert only, not reducing)", r.domain)
		return 0, false
	case "abort":
		canaryWarn("apex %s returning 429, aborting scan (on_trigger=abort)", r.domain)
		return 0, true
	default: // pause_and_reduce = réduire puis abandonner
		if r.reductions >= r.cfg.MaxReductions {
			canaryWarn("apex %s still 429 after %d reductions, aborting scan", r.domain, r.reductions)
			return 0, true
		}
		r.reductions++
		if r.onReduce != nil {
			r.onReduce()
		}
		canaryWarn("apex %s returning 429, reduced rate (%d/%d), pausing %ds", r.domain, r.reductions, r.cfg.MaxReductions, r.cfg.PauseSeconds)
		return time.Duration(r.cfg.PauseSeconds) * time.Second, false
	}
}

// probeStatus fait un GET sur url et renvoie le code de statut HTTP, ou 0 en
// cas d'erreur (DNS, connexion, timeout, contexte annulé) — une erreur n'est
// pas un 429 et ne doit pas déclencher de réaction.
func probeStatus(ctx context.Context, client *http.Client, url string) int {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0
	}
	req.Header.Set("User-Agent", "recon-mcp-canary/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return 0
	}
	resp.Body.Close()
	return resp.StatusCode
}

func canaryWarn(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "canary: "+format+"\n", args...)
}
