package pipeline

import (
	"context"
	"time"

	"reconmcp/internal/config"
	"reconmcp/internal/ratelimit"
)

// StartCanary lance le thread-canari pour toute la durée d'un scan, câblé sur
// la config. Partagé par `recon-cli scan` et le handler MCP `recon_scan` pour
// que CLI et MCP suivent exactement le même chemin (invariant « 100 % du code
// partagé »).
//
// Il n'est lancé que si le canari est activé (blocking_detection.canary_enabled,
// défaut true) et qu'un domaine est connu. onAbort est le stop() du scan
// (annule le contexte partagé, même chemin d'arrêt propre que quit/Ctrl+C) ;
// onReduce abaisse le débit des modules pas encore démarrés via cfg.ReduceRPS.
//
// Le canari est dérivé de ctx ET du cancel renvoyé : l'appelant invoque ce
// cancel à la fin du scan pour que le canari ne survive pas au pipeline, même
// si le scan s'est terminé normalement (sans interruption). Quand le canari
// n'est pas lancé, un cancel no-op est renvoyé (toujours sûr à appeler).
func StartCanary(ctx context.Context, cfg *config.Config, onAbort context.CancelFunc) context.CancelFunc {
	if !cfg.BlockingDetection.CanaryOn() || cfg.Scope.Domain == "" {
		return func() {}
	}
	canaryCtx, cancel := context.WithCancel(ctx)
	cc := ratelimit.CanaryConfig{
		Interval:      time.Duration(cfg.BlockingDetection.CanaryIntervalSeconds) * time.Second,
		Max429:        cfg.BlockingDetection.MaxConsecutive429,
		OnTrigger:     cfg.BlockingDetection.OnTrigger,
		PauseSeconds:  cfg.BlockingDetection.PauseSeconds,
		ReduceFactor:  cfg.BlockingDetection.ReduceFactor,
		MaxReductions: cfg.BlockingDetection.CanaryMaxReductions,
	}
	go ratelimit.Canary(canaryCtx, cfg.Scope.Domain, cc,
		func() { cfg.ReduceRPS(cc.ReduceFactor) },
		onAbort,
	)
	return cancel
}
