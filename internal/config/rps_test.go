package config

import "testing"

// newCfg construit une config minimale avec le facteur de débit initialisé
// (comme le ferait Load via applyDefaults).
func newCfg(defaultRPS int, perModule map[string]ModuleRateLimit) *Config {
	c := &Config{}
	c.RateLimits.DefaultRPS = defaultRPS
	c.RateLimits.PerModule = perModule
	c.applyDefaults()
	// applyDefaults ne touche pas DefaultRPS (0 reste "illimité"), on le
	// repose après coup pour les cas de test.
	c.RateLimits.DefaultRPS = defaultRPS
	return c
}

func TestRPSFor_BaseAndOverride(t *testing.T) {
	c := newCfg(50, map[string]ModuleRateLimit{
		"dirbrute": {RPS: 10},
	})
	if got := c.RPSFor("alive"); got != 50 {
		t.Errorf("RPSFor(alive) = %d, want 50 (default_rps)", got)
	}
	if got := c.RPSFor("dirbrute"); got != 10 {
		t.Errorf("RPSFor(dirbrute) = %d, want 10 (override per_module)", got)
	}
}

func TestRPSFor_ZeroIsUnlimited(t *testing.T) {
	c := newCfg(0, nil)
	if got := c.RPSFor("alive"); got != 0 {
		t.Errorf("RPSFor avec default_rps=0 = %d, want 0 (illimité)", got)
	}
	// Une réduction sur un débit illimité reste illimitée (0 * facteur = 0).
	c.ReduceRPS(0.5)
	if got := c.RPSFor("alive"); got != 0 {
		t.Errorf("RPSFor reste 0 après réduction sur illimité, got %d", got)
	}
}

func TestDNSRPSFor_IndependentOfHTTPCapAndCanary(t *testing.T) {
	c := newCfg(10, nil) // politesse HTTP agressive (-r 10)
	c.RateLimits.DNSRPS = 0
	// Le plafond HTTP ne doit pas s'appliquer au DNS : 0 = illimité.
	if got := c.DNSRPSFor("activebrute"); got != 0 {
		t.Errorf("DNSRPSFor avec dns_rps=0 = %d, want 0 (illimité, puredns s'auto-limite)", got)
	}
	// Une réduction du canari (HTTP) ne doit pas toucher le débit DNS.
	c.ReduceRPS(0.5)
	if got := c.DNSRPSFor("activebrute"); got != 0 {
		t.Errorf("DNSRPSFor reste 0 après ReduceRPS (canari HTTP), got %d", got)
	}
	// Un plafond DNS explicite est renvoyé tel quel, sans facteur canari.
	c.RateLimits.DNSRPS = 2000
	c.ReduceRPS(0.5)
	if got := c.DNSRPSFor("activebrute"); got != 2000 {
		t.Errorf("DNSRPSFor = %d, want 2000 (non affecté par le canari)", got)
	}
}

func TestReduceRPS_AppliesFactor(t *testing.T) {
	c := newCfg(100, nil)
	c.ReduceRPS(0.5)
	if got := c.RPSFor("alive"); got != 50 {
		t.Errorf("après 1 réduction x0.5: RPSFor = %d, want 50", got)
	}
	c.ReduceRPS(0.5)
	if got := c.RPSFor("alive"); got != 25 {
		t.Errorf("après 2 réductions x0.5: RPSFor = %d, want 25", got)
	}
	if f := c.RPSFactor(); f != 0.25 {
		t.Errorf("RPSFactor = %v, want 0.25", f)
	}
}

func TestReduceRPS_FloorsAtOne(t *testing.T) {
	c := newCfg(2, nil)
	// Réductions répétées : le débit effectif ne tombe jamais sous 1.
	for i := 0; i < 20; i++ {
		c.ReduceRPS(0.5)
	}
	if got := c.RPSFor("alive"); got < 1 {
		t.Errorf("RPSFor = %d, want >= 1 (plancher)", got)
	}
}

func TestReduceRPS_IgnoresInvalidFactor(t *testing.T) {
	c := newCfg(100, nil)
	c.ReduceRPS(0)   // ignoré
	c.ReduceRPS(1.5) // ignoré (augmentation interdite)
	c.ReduceRPS(1)   // ignoré
	if got := c.RPSFor("alive"); got != 100 {
		t.Errorf("facteurs invalides ignorés attendu, RPSFor = %d, want 100", got)
	}
}

func TestSetDefaultRPS(t *testing.T) {
	c := newCfg(50, nil)
	c.SetDefaultRPS(20)
	if got := c.RPSFor("alive"); got != 20 {
		t.Errorf("après SetDefaultRPS(20): RPSFor = %d, want 20", got)
	}
}

func TestCanaryOn_DefaultEnabled(t *testing.T) {
	c := newCfg(0, nil)
	if !c.BlockingDetection.CanaryOn() {
		t.Error("canari devrait être activé par défaut (canary_enabled absent)")
	}
	disabled := false
	c.BlockingDetection.CanaryEnabled = &disabled
	if c.BlockingDetection.CanaryOn() {
		t.Error("canari devrait être désactivé quand canary_enabled=false")
	}
}
