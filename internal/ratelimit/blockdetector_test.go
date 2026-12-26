package ratelimit

import "testing"

func TestDetector_ConsecutiveTriggers(t *testing.T) {
	d := NewDetector(3, 2, "pause_and_reduce")

	// Deux 403 isolés coupés par un 200 ne déclenchent pas (compteur remis
	// à zéro par le 200).
	if got := d.Observe(403); got != ActionNone {
		t.Fatalf("1er 403: got %v, want None", got)
	}
	if got := d.Observe(200); got != ActionNone {
		t.Fatalf("200: got %v, want None", got)
	}
	if got := d.Observe(403); got != ActionNone {
		t.Fatalf("403 après reset: got %v, want None", got)
	}

	// Deux 429 consécutifs atteignent Max429=2.
	if got := d.Observe(429); got != ActionNone {
		t.Fatalf("1er 429: got %v, want None", got)
	}
	if got := d.Observe(429); got != ActionPauseAndReduce {
		t.Fatalf("2e 429 consécutif: got %v, want PauseAndReduce", got)
	}
	// Les compteurs sont remis à zéro après un déclenchement.
	if got := d.Observe(429); got != ActionNone {
		t.Fatalf("429 juste après déclenchement: got %v, want None (compteur reset)", got)
	}
}

func TestDetector_OnTriggerMapping(t *testing.T) {
	cases := map[string]Action{
		"abort":            ActionAbort,
		"alert_only":       ActionAlertOnly,
		"pause_and_reduce": ActionPauseAndReduce,
		"":                 ActionPauseAndReduce, // défaut
	}
	for onTrigger, want := range cases {
		d := NewDetector(1, 1, onTrigger)
		if got := d.Observe(429); got != want {
			t.Errorf("on_trigger=%q: got %v, want %v", onTrigger, got, want)
		}
	}
}

func TestAggregateAction(t *testing.T) {
	cases := []struct {
		name                       string
		c403, c429, max403, max429 int
		onTrigger                  string
		want                       Action
	}{
		{"sous les seuils", 10, 3, 15, 5, "pause_and_reduce", ActionNone},
		{"429 atteint le seuil", 0, 5, 15, 5, "pause_and_reduce", ActionPauseAndReduce},
		{"403 atteint le seuil", 15, 0, 15, 5, "pause_and_reduce", ActionPauseAndReduce},
		{"429 prioritaire sur 403", 20, 9, 15, 5, "abort", ActionAbort},
		{"alert_only", 0, 9, 15, 5, "alert_only", ActionAlertOnly},
		{"seuil 0 = désactivé", 100, 100, 0, 0, "pause_and_reduce", ActionNone},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, reason := AggregateAction(c.c403, c.c429, c.max403, c.max429, c.onTrigger)
			if got != c.want {
				t.Errorf("AggregateAction = %v, want %v", got, c.want)
			}
			if got != ActionNone && reason == "" {
				t.Errorf("un déclenchement doit porter une raison lisible")
			}
			if got == ActionNone && reason != "" {
				t.Errorf("pas de déclenchement mais reason=%q", reason)
			}
		})
	}
}
