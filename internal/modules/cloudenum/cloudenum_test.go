package cloudenum

import (
	"reflect"
	"testing"
)

func TestKeywords(t *testing.T) {
	got := keywords("example.com", "Example Inc")
	want := []string{"example", "exampleinc", "example-inc"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("keywords = %v, want %v", got, want)
	}
}

func TestKeywords_DomainOnly(t *testing.T) {
	got := keywords("giffgaff.co.uk", "")
	// label avant le premier point uniquement.
	want := []string{"giffgaff"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("keywords = %v, want %v", got, want)
	}
}

func TestKeywords_Empty(t *testing.T) {
	if got := keywords("", ""); len(got) != 0 {
		t.Errorf("keywords('','') = %v, want vide", got)
	}
}

func TestBucketCandidates(t *testing.T) {
	cands := bucketCandidates([]string{"acme"})
	set := make(map[string]bool, len(cands))
	for _, c := range cands {
		set[c] = true
	}
	// Le mot-clé nu, un suffixe et un préfixe doivent être présents.
	for _, want := range []string{"acme", "acme-backup", "dev-acme"} {
		if !set[want] {
			t.Errorf("bucketCandidates manque %q (got %d candidats)", want, len(cands))
		}
	}
	// Dédup : pas de doublon.
	if len(set) != len(cands) {
		t.Errorf("doublons dans bucketCandidates: %d uniques pour %d entrées", len(set), len(cands))
	}
}
