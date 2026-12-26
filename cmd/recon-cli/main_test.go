package main

import (
	"reflect"
	"testing"

	"reconmcp/internal/state"
)

// TestFilterResume vérifie le tri --resume : done/skipped sont sautés, tout le
// reste (jamais lancé, failed, interrupted, running) est relancé, et l'ordre de
// la sélection est préservé.
func TestFilterResume(t *testing.T) {
	st := &state.State{Entries: map[string]state.Entry{
		"passive":      {Status: state.StatusDone},
		"activebrute":  {Status: state.StatusSkipped},
		"infra":        {Status: state.StatusFailed},
		"alive":        {Status: state.StatusInterrupted},
		"urldiscovery": {Status: state.StatusRunning},
		// "takeover" absent = jamais lancé
	}}
	selected := []string{"passive", "activebrute", "infra", "alive", "urldiscovery", "takeover"}

	remaining, alreadyDone := filterResume(selected, st)

	wantRemaining := []string{"infra", "alive", "urldiscovery", "takeover"}
	wantDone := []string{"passive", "activebrute"}
	if !reflect.DeepEqual(remaining, wantRemaining) {
		t.Errorf("remaining = %v, want %v", remaining, wantRemaining)
	}
	if !reflect.DeepEqual(alreadyDone, wantDone) {
		t.Errorf("alreadyDone = %v, want %v", alreadyDone, wantDone)
	}
}

// TestFilterResume_AllDone : si tout est terminé, remaining est vide (le caller
// s'arrête alors proprement).
func TestFilterResume_AllDone(t *testing.T) {
	st := &state.State{Entries: map[string]state.Entry{
		"passive": {Status: state.StatusDone},
		"infra":   {Status: state.StatusSkipped},
	}}
	remaining, alreadyDone := filterResume([]string{"passive", "infra"}, st)
	if len(remaining) != 0 {
		t.Errorf("remaining = %v, want vide", remaining)
	}
	if len(alreadyDone) != 2 {
		t.Errorf("alreadyDone = %v, want 2 éléments", alreadyDone)
	}
}
