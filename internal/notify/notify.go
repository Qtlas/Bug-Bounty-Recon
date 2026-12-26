// Package notify envoie des notifications sortantes best-effort (scan démarré /
// terminé / interrompu) vers un canal externe. Seul Discord (webhook) est câblé
// pour l'instant. Règles :
//   - best-effort : un échec d'envoi n'interrompt jamais le scan (warn-and-continue).
//   - sans secret dans les logs : on ne journalise jamais l'URL du webhook.
//   - l'appelant construit des messages déjà rédigés (pas de token/secret brut).
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// Event identifie un type de notification. L'appelant peut restreindre les
// événements notifiés via la config (Events) ; vide = tous.
type Event string

const (
	EventScanStarted     Event = "scan_started"
	EventScanDone        Event = "scan_done"
	EventScanInterrupted Event = "scan_interrupted"
	EventModuleDone      Event = "module_done" // fin d'un module (M1, M2…), résumé 1 ligne
)

// AllEvents est l'ensemble par défaut (config Events vide = tout notifier).
var AllEvents = []Event{EventScanStarted, EventScanDone, EventScanInterrupted, EventModuleDone}

// Notifier envoie des messages vers Discord si un webhook est configuré. Le
// zéro-valeur / un Notifier issu d'un webhook vide est désactivé (Send no-op).
type Notifier struct {
	webhook string
	events  map[Event]bool
	client  *http.Client
}

// New construit un Notifier. webhook == "" → notifier désactivé. events vide →
// tous les événements sont notifiés.
func New(webhook string, events []string) *Notifier {
	n := &Notifier{
		webhook: webhook,
		events:  map[Event]bool{},
		client:  &http.Client{Timeout: 8 * time.Second},
	}
	if len(events) == 0 {
		for _, e := range AllEvents {
			n.events[e] = true
		}
	} else {
		for _, e := range events {
			n.events[Event(e)] = true
		}
	}
	return n
}

// Enabled indique si des notifications seront effectivement envoyées.
func (n *Notifier) Enabled() bool { return n != nil && n.webhook != "" }

// Send poste une notification best-effort. Renvoie une erreur (pour log
// éventuel par l'appelant) mais ne doit jamais faire échouer un scan : un
// webhook vide ou un événement filtré est un no-op silencieux (err == nil).
func (n *Notifier) Send(ctx context.Context, event Event, title, message string) error {
	if !n.Enabled() || !n.events[event] {
		return nil
	}
	return n.sendDiscord(ctx, event, title, message)
}

// colorFor associe une couleur d'embed Discord à un événement (vert = fini,
// orange = interrompu, bleu = démarré).
func colorFor(e Event) int {
	switch e {
	case EventScanDone:
		return 0x2ecc71
	case EventScanInterrupted:
		return 0xe67e22
	case EventModuleDone:
		return 0x95a5a6 // gris discret : étape intermédiaire, signal faible
	default:
		return 0x3498db
	}
}

func (n *Notifier) sendDiscord(ctx context.Context, event Event, title, message string) error {
	payload := map[string]any{
		"username": "recon-mcp",
		"embeds": []map[string]any{{
			"title":       title,
			"description": message,
			"color":       colorFor(event),
			"timestamp":   time.Now().UTC().Format(time.RFC3339),
		}},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.webhook, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		// On ne renvoie pas le corps (ni l'URL) pour ne rien divulguer.
		return fmt.Errorf("discord webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}
