package runner

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestFirstInstalled(t *testing.T) {
	// "sh" est présent sur tout système POSIX ; le second nom ne l'est pas.
	got, ok := FirstInstalled("definitely-not-a-real-binary-xyz", "sh")
	if !ok || got != "sh" {
		t.Errorf("FirstInstalled(...) = %q,%v ; want sh,true", got, ok)
	}

	if _, ok := FirstInstalled("definitely-not-a-real-binary-xyz", "also-not-real-abc"); ok {
		t.Error("FirstInstalled should return false when no candidate is on PATH")
	}

	if _, ok := FirstInstalled(); ok {
		t.Error("FirstInstalled() with no names should return false")
	}
}

// TestRun_TimeoutReportsActualElapsed vérifie le correctif du message trompeur :
// quand l'appelant pose un deadline dérivé court (comme les timeouts dédiés de
// M2/M3/M7) sous un budget global large, l'erreur doit rapporter le temps réel
// écoulé, PAS r.Timeout.
func TestRun_TimeoutReportsActualElapsed(t *testing.T) {
	r := New(30 * time.Minute) // budget global large, comme en prod
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	_, err := r.Run(ctx, "sh", []string{"-c", "sleep 5"}, nil)
	if err == nil {
		t.Fatal("attendu une erreur de timeout, got nil")
	}
	if !strings.Contains(err.Error(), "timed out after") {
		t.Fatalf("err = %v ; want un message 'timed out after'", err)
	}
	// Le deadline dérivé (200ms) a expiré bien avant le budget global : le
	// message ne doit pas mentionner 30m.
	if strings.Contains(err.Error(), "30m") {
		t.Errorf("message trompeur: %v (rapporte r.Timeout au lieu de l'écoulé réel)", err)
	}
}
