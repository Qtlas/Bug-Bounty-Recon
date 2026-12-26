package diff

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestNewItems(t *testing.T) {
	cases := []struct {
		name          string
		previous, cur []string
		want          []string
	}{
		{"nouveautés simples", []string{"a", "b"}, []string{"a", "b", "c", "d"}, []string{"c", "d"}},
		{"rien de neuf", []string{"a", "b"}, []string{"b", "a"}, nil},
		{"baseline vide = tout neuf", nil, []string{"b", "a"}, []string{"a", "b"}},
		{"doublons dans current dédupliqués", []string{"a"}, []string{"b", "b", "c"}, []string{"b", "c"}},
		{"retraits ignorés (on ne liste que les ajouts)", []string{"a", "b", "c"}, []string{"a"}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := NewItems(c.previous, c.cur); !reflect.DeepEqual(got, c.want) {
				t.Errorf("NewItems() = %v, want %v", got, c.want)
			}
		})
	}
}

// TestComputeAndBaseline couvre le cycle recon continu : premier run = baseline
// établie sans nouveauté, puis un run ultérieur ne rapporte que les ajouts.
func TestComputeAndBaseline(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, lines ...string) {
		data := ""
		for _, l := range lines {
			data += l + "\n"
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	// Run 1 : des actifs, pas de baseline → firstRun, aucun Result.
	write("alive_subs.txt", "a.example.com", "b.example.com")
	write("all_urls.txt", "https://a.example.com/x")
	results, firstRun, err := Compute(dir)
	if err != nil {
		t.Fatalf("Compute run1: %v", err)
	}
	if !firstRun || len(results) != 0 {
		t.Fatalf("run1: firstRun=%v results=%v ; want true, aucun", firstRun, results)
	}
	if err := UpdateBaseline(dir); err != nil {
		t.Fatalf("UpdateBaseline run1: %v", err)
	}

	// Run 2 : un sous-domaine en plus, une URL en plus ; all_urls inchangé pour
	// une catégorie, alive gagne un item.
	write("alive_subs.txt", "a.example.com", "b.example.com", "c.example.com")
	write("all_urls.txt", "https://a.example.com/x") // inchangé
	results, firstRun, err = Compute(dir)
	if err != nil {
		t.Fatalf("Compute run2: %v", err)
	}
	if firstRun {
		t.Fatal("run2 ne devrait pas être un firstRun")
	}
	if len(results) != 1 || results[0].File != "alive_subs.txt" {
		t.Fatalf("run2 results = %+v ; want 1 Result sur alive_subs.txt", results)
	}
	if !reflect.DeepEqual(results[0].New, []string{"c.example.com"}) {
		t.Errorf("run2 nouveautés = %v, want [c.example.com]", results[0].New)
	}
}

// TestUpdateBaseline_KeepsAbsentAssets : un actif absent à un run ne doit pas
// effacer sa copie baseline (module sauté ce run-là).
func TestUpdateBaseline_KeepsAbsentAssets(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "alive_subs.txt"), []byte("a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := UpdateBaseline(dir); err != nil {
		t.Fatal(err)
	}
	// Supprime l'actif, re-baseline : la copie baseline doit survivre.
	os.Remove(filepath.Join(dir, "alive_subs.txt"))
	if err := UpdateBaseline(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(BaselineDir(dir), "alive_subs.txt")); err != nil {
		t.Errorf("la baseline a perdu alive_subs.txt alors que l'actif était juste absent ce run: %v", err)
	}
}
