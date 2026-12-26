package originip

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCdnFrontedHosts(t *testing.T) {
	dir := t.TempDir()
	// Format réel de tech_stack.json (tableau de techInfo, champ cdn).
	body := `[
	  {"host":"www.zerobounce.net","cdn":true,"cdn_name":"cloudflare"},
	  {"host":"API.zerobounce.net","cdn":true},
	  {"host":"direct.zerobounce.net","cdn":false},
	  {"host":"nocdn.zerobounce.net"}
	]`
	if err := os.WriteFile(filepath.Join(dir, "tech_stack.json"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	set, ok := cdnFrontedHosts(dir)
	if !ok {
		t.Fatal("ok=false alors que le fichier est valide")
	}
	if len(set) != 2 {
		t.Fatalf("got %d CDN hosts, want 2: %v", len(set), set)
	}
	if !set["www.zerobounce.net"] {
		t.Error("www.zerobounce.net devrait être CDN")
	}
	if !set["api.zerobounce.net"] { // normalisé en minuscules
		t.Error("API.zerobounce.net devrait matcher en minuscules")
	}
	if set["direct.zerobounce.net"] || set["nocdn.zerobounce.net"] {
		t.Error("les hosts sans cdn:true ne doivent pas être dans l'ensemble")
	}
}

func TestCdnFrontedHosts_MissingOrInvalid(t *testing.T) {
	dir := t.TempDir()
	if _, ok := cdnFrontedHosts(dir); ok {
		t.Error("fichier absent -> ok doit être false (fallback)")
	}
	if err := os.WriteFile(filepath.Join(dir, "tech_stack.json"), []byte("pas du json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := cdnFrontedHosts(dir); ok {
		t.Error("JSON invalide -> ok doit être false (fallback)")
	}
}
