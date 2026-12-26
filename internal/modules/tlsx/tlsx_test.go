package tlsx

import (
	"reflect"
	"testing"
)

func TestInScopeHosts(t *testing.T) {
	// Sortie brute plausible de `tlsx -san -cn -resp-only` : noms seuls,
	// wildcards, formats `host:443 [..]`, et des noms hors-scope à écarter.
	raw := `
api.example.com
*.example.com
example.com:443 [www.example.com cdn.example.com]
mail.other.com
shared.example.com
EXAMPLE.COM
`
	got := inScopeHosts(raw, "example.com")
	want := []string{
		"api.example.com",
		"cdn.example.com",
		"example.com",
		"shared.example.com",
		"www.example.com",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("inScopeHosts =\n  %v\nwant\n  %v", got, want)
	}
}

func TestInScopeHosts_NoDomainKeepsAll(t *testing.T) {
	raw := "a.foo.com\nb.bar.net\n"
	got := inScopeHosts(raw, "")
	want := []string{"a.foo.com", "b.bar.net"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("sans domaine on garde tout: got %v, want %v", got, want)
	}
}

func TestInScopeHosts_RejectsLookalike(t *testing.T) {
	// notexample.com ne doit PAS passer pour example.com (suffixe strict `.`).
	raw := "notexample.com\nreal.example.com\n"
	got := inScopeHosts(raw, "example.com")
	want := []string{"real.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v (notexample.com doit être rejeté)", got, want)
	}
}
