package pipeline

import (
	"testing"

	"reconmcp/internal/config"
)

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func TestDefaultScanModules_ExcludesOptInByDefault(t *testing.T) {
	cfg := &config.Config{} // tous les toggles opt-in à false
	def := DefaultScanModules(cfg)

	for _, optIn := range []string{"vhost", "dirbrute", "osintdork", "paramdiscover"} {
		if contains(def, optIn) {
			t.Errorf("module opt-in %q ne devrait pas être dans la sélection par défaut", optIn)
		}
	}
	// Un module par défaut doit rester présent.
	if !contains(def, "passive") {
		t.Errorf("passive devrait être dans la sélection par défaut")
	}
	// Les nouveaux modules non opt-in (tlsx, cloudenum) aussi.
	for _, on := range []string{"tlsx", "cloudenum"} {
		if !contains(def, on) {
			t.Errorf("%q devrait être dans la sélection par défaut", on)
		}
	}
}

func TestDefaultScanModules_IncludesOptInWhenEnabled(t *testing.T) {
	cfg := &config.Config{}
	cfg.Modules.Vhost = true
	cfg.Modules.Dirbrute = true
	cfg.Modules.OsintDork = true
	cfg.Modules.ParamDiscover = true

	def := DefaultScanModules(cfg)
	for _, optIn := range []string{"vhost", "dirbrute", "osintdork", "paramdiscover"} {
		if !contains(def, optIn) {
			t.Errorf("module opt-in %q activé devrait être présent", optIn)
		}
	}
	// Avec tout activé, la sélection = tous les modules enregistrés.
	if len(def) != len(Names()) {
		t.Errorf("tout activé: %d modules, want %d (tous)", len(def), len(Names()))
	}
}
