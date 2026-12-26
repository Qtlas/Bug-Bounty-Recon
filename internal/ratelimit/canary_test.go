package ratelimit

import (
	"net/http"
	"testing"
)

// feed envoie n fois le statut status au réacteur et renvoie le dernier
// (pause, abort). Pratique pour simuler des sondes consécutives.
func feed(r *canaryReactor, status, n int) (pause int64, abort bool) {
	for i := 0; i < n; i++ {
		p, a := r.observe(status)
		pause, abort = int64(p), a
	}
	return
}

func TestCanaryReactor_ReduceThenAbort(t *testing.T) {
	reduces := 0
	cfg := CanaryConfig{Max429: 3, OnTrigger: "pause_and_reduce", MaxReductions: 2, PauseSeconds: 1}
	r := newCanaryReactor("ex.com", cfg, func() { reduces++ }, nil)

	// 2 x 429 < Max429 : rien ne se déclenche.
	if _, abort := feed(r, 429, 2); abort {
		t.Fatal("abort prématuré avant d'atteindre Max429")
	}
	if reduces != 0 {
		t.Fatalf("réduction prématurée: %d", reduces)
	}

	// 3e 429 d'affilée = 1re réduction, pas d'abort.
	if p, abort := r.observe(429); abort || p <= 0 {
		t.Fatalf("1re série: pause=%v abort=%v, want pause>0 abort=false", p, abort)
	}
	if reduces != 1 {
		t.Fatalf("après 1re série, reduces=%d want 1", reduces)
	}

	// Un code sain remet le compteur à zéro.
	if _, abort := r.observe(200); abort {
		t.Fatal("200 ne doit pas abort")
	}

	// 2e série de Max429 = 2e réduction (= MaxReductions atteint, mais pas
	// encore dépassé → on réduit, pas encore d'abort).
	feed(r, 429, 2)
	if p, abort := r.observe(429); abort || p <= 0 {
		t.Fatalf("2e série: pause=%v abort=%v, want pause>0 abort=false", p, abort)
	}
	if reduces != 2 {
		t.Fatalf("après 2e série, reduces=%d want 2", reduces)
	}

	// 3e série : reductions (2) >= MaxReductions (2) → abort, plus de réduction.
	feed(r, 429, 2)
	if _, abort := r.observe(429); !abort {
		t.Fatal("3e série au-delà de MaxReductions: abort attendu")
	}
	if reduces != 2 {
		t.Fatalf("pas de réduction supplémentaire à l'abort, reduces=%d want 2", reduces)
	}
}

func TestCanaryReactor_AbortMode(t *testing.T) {
	r := newCanaryReactor("ex.com", CanaryConfig{Max429: 2, OnTrigger: "abort"}, func() {
		t.Fatal("onReduce ne doit pas être appelé en mode abort")
	}, nil)
	if _, abort := r.observe(429); abort {
		t.Fatal("abort au 1er 429 (< Max429)")
	}
	if _, abort := r.observe(429); !abort {
		t.Fatal("abort attendu au 2e 429 consécutif")
	}
}

func TestCanaryReactor_AlertOnlyNeverReducesOrAborts(t *testing.T) {
	reduces := 0
	r := newCanaryReactor("ex.com", CanaryConfig{Max429: 1, OnTrigger: "alert_only"}, func() { reduces++ }, nil)
	for i := 0; i < 5; i++ {
		if _, abort := r.observe(429); abort {
			t.Fatal("alert_only ne doit jamais abort")
		}
	}
	if reduces != 0 {
		t.Fatalf("alert_only ne doit jamais réduire, reduces=%d", reduces)
	}
}

func TestCanaryReactor_Non429ResetsStreak(t *testing.T) {
	r := newCanaryReactor("ex.com", CanaryConfig{Max429: 3, OnTrigger: "abort"}, nil, nil)
	r.observe(429)
	r.observe(429)
	r.observe(http.StatusOK) // reset
	// Deux 429 de plus ne suffisent pas (streak repartie de 0).
	r.observe(429)
	if _, abort := r.observe(429); abort {
		t.Fatal("un 200 doit avoir remis le compteur à zéro")
	}
}
