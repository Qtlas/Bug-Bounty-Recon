package infra

import (
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// Le vrai message de panic observé sur un run réel (metabigor compilé avec
// go1.26, recon-mcp avec go1.27), tronqué à l'essentiel.
const realPanic = `panic: Something in this program imports go4.org/unsafe/assume-no-moving-gc to declare that it assumes a non-moving garbage collector, but your version of go4.org/unsafe/assume-no-moving-gc hasn't been updated to assert that it's safe against the go1.26 runtime. If you want to risk it, run with environment variable ASSUME_NO_MOVING_GC_UNSAFE_RISK_IT_WITH=go1.26 set.`

func TestGCVersionRe_ExtractsRequestedVersion(t *testing.T) {
	sub := gcVersionRe.FindStringSubmatch(realPanic)
	if sub == nil {
		t.Fatal("regex did not match the real panic message")
	}
	if sub[1] != "go1.26" {
		t.Errorf("extracted %q, want go1.26", sub[1])
	}
}

func TestGCVersionRe_NoMatchOnUnrelatedError(t *testing.T) {
	if gcVersionRe.MatchString("exit status 1 (stderr: some other failure)") {
		t.Error("regex matched an unrelated error")
	}
}

func TestPtrTooLarge(t *testing.T) {
	cases := []struct {
		cidr string
		want bool
	}{
		{"203.0.113.0/24", false},  // 256 IP, OK
		{"198.51.100.0/22", false}, // 1024 IP, OK
		{"192.0.0.0/16", false},    // 65536 IP, pile la limite, OK
		{"10.0.0.0/15", true},      // 131072 IP, trop large
		{"10.0.0.0/8", true},       // énorme
		{"2001:db8::/112", false},  // 65536 IP v6, OK
		{"2001:db8::/32", true},    // astronomique
		{"203.0.113.5", false},     // IP seule (pas un CIDR) : laissée passer
		{"garbage", false},         // non parsable : laissée passer
	}
	for _, c := range cases {
		if got := ptrTooLarge(c.cidr, defaultPTRMaxHostBits); got != c.want {
			t.Errorf("ptrTooLarge(%q) = %v, want %v", c.cidr, got, c.want)
		}
	}
}

func TestGoMajorMinor(t *testing.T) {
	got := goMajorMinor()
	if !strings.HasPrefix(got, "go1.") {
		t.Errorf("goMajorMinor() = %q, want go1.x form", got)
	}
	// Doit être strictement major.minor (deux segments), pas le patch.
	if regexp.MustCompile(`^go\d+\.\d+$`).MatchString(got) == false {
		t.Errorf("goMajorMinor() = %q, want exactly goMAJOR.MINOR (got runtime %q)", got, runtime.Version())
	}
}

func TestIsCDNCIDR(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"104.16.0.0/14", true},   // Cloudflare (le cas zerobounce)
		{"104.20.0.0/18", true},   // Cloudflare
		{"172.64.0.0/13", true},   // Cloudflare
		{"104.16.1.2", true},      // IP nue dans Cloudflare
		{"8.8.8.0/24", false},     // Google DNS, pas CDN listé
		{"203.0.113.0/24", false}, // doc range, non CDN
		{"203.0.113.5", false},    // IP nue non CDN
		{"pas-un-cidr", false},    // entrée invalide
	}
	for _, c := range cases {
		if got := isCDNCIDR(c.in); got != c.want {
			t.Errorf("isCDNCIDR(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestPartitionCDN(t *testing.T) {
	own, cdn := partitionCDN([]string{"104.16.0.0/14", "8.8.8.0/24", "104.20.0.0/18", "203.0.113.0/24"})
	if len(cdn) != 2 {
		t.Errorf("cdn = %v, want 2 entries", cdn)
	}
	if len(own) != 2 {
		t.Errorf("own = %v, want 2 entries", own)
	}
	for _, c := range own {
		if isCDNCIDR(c) {
			t.Errorf("own contient un CIDR CDN: %q", c)
		}
	}
}
