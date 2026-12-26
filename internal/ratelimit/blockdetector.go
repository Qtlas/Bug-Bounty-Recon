// Package ratelimit détecte un WAF/rate-limit qui se déclenche en cours de
// scan, en comptant les codes de statut consécutifs, voir la section
// "blocking_detection" de recon.md pour la justification.
package ratelimit

import "fmt"

// Action indique au module appelant quoi faire après une observation.
type Action int

const (
	ActionNone Action = iota
	ActionPauseAndReduce
	ActionAbort
	ActionAlertOnly
)

type Detector struct {
	Max403    int
	Max429    int
	OnTrigger string // pause_and_reduce | abort | alert_only

	consecutive403 int
	consecutive429 int
}

func NewDetector(max403, max429 int, onTrigger string) *Detector {
	return &Detector{Max403: max403, Max429: max429, OnTrigger: onTrigger}
}

// Observe reçoit un code de statut HTTP et renvoie l'action à prendre.
// Un code hors 403/429 remet les compteurs à zéro (le blocage doit être
// consécutif pour déclencher, un 403 isolé au milieu de 200 est normal).
func (d *Detector) Observe(statusCode int) Action {
	switch statusCode {
	case 403:
		d.consecutive403++
		d.consecutive429 = 0
	case 429:
		d.consecutive429++
		d.consecutive403 = 0
	default:
		d.consecutive403 = 0
		d.consecutive429 = 0
		return ActionNone
	}

	if d.consecutive403 >= d.Max403 || d.consecutive429 >= d.Max429 {
		d.consecutive403 = 0
		d.consecutive429 = 0
		return actionFor(d.OnTrigger)
	}
	return ActionNone
}

// actionFor traduit la chaîne on_trigger (config) en Action. Partagé par le
// Detector (codes consécutifs, outils streamés) et AggregateAction (lot de
// codes, outils dont la sortie est bufferisée comme httpx dans M5).
func actionFor(onTrigger string) Action {
	switch onTrigger {
	case "abort":
		return ActionAbort
	case "alert_only":
		return ActionAlertOnly
	default:
		return ActionPauseAndReduce
	}
}

// AggregateAction évalue un LOT de codes de statut d'un coup, pour les modules
// dont la sortie n'est pas streamée ligne par ligne (httpx -json de M5 est
// bufferisé : on connaît tous les codes seulement une fois l'outil terminé, pas
// au fil de l'eau comme ffuf). Le blocage est déclaré dès qu'un total par code
// atteint son seuil (max403/max429) — sémantique « total » et non « consécutif »
// du Detector, car l'ordre des réponses d'un run httpx groupé n'est pas
// significatif. Renvoie l'Action correspondant à onTrigger (ActionNone si aucun
// seuil atteint) et un libellé lisible de la raison.
func AggregateAction(count403, count429, max403, max429 int, onTrigger string) (Action, string) {
	if max429 > 0 && count429 >= max429 {
		return actionFor(onTrigger), fmt.Sprintf("%d responses were HTTP 429 (>= %d)", count429, max429)
	}
	if max403 > 0 && count403 >= max403 {
		return actionFor(onTrigger), fmt.Sprintf("%d responses were HTTP 403 (>= %d)", count403, max403)
	}
	return ActionNone, ""
}
