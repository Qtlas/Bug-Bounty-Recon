package alive

import (
	"encoding/json"
	"strings"
	"testing"
)

// Ligne réelle de `httpx -json` (zerobounce.net), tronquée aux champs qu'on lit.
const realHTTPXLine = `{"url":"https://www.zerobounce.net","input":"www.zerobounce.net","title":"ZeroBounce","webserver":"cloudflare","status_code":200,"cdn_name":"cloudflare","cdn_type":"waf","cdn":true,"a":["104.18.144.198","104.17.79.196"],"aaaa":["2606:4700::6811:4fc4"],"tech":["Cloudflare","Next.js","hCaptcha"]}`

func TestParseWhatweb_KeepsRichestLinePerHost(t *testing.T) {
	// whatweb émet plusieurs lignes par host ; on doit garder la plus riche
	// (le 200 avec WordPress), pas un 301 de redirection.
	lines := []string{
		`http://www.zerobounce.net [301 Moved Permanently] HTTPServer[cloudflare], RedirectLocation[https://www.zerobounce.net/]`,
		`https://www.zerobounce.net [200 OK] HTML5, HTTPServer[cloudflare], Title[ZeroBounce], WordPress, X-Frame-Options[SAMEORIGIN]`,
		`http://api.zerobounce.net [301 Moved Permanently] HTTPServer[cloudflare]`,
		``,
	}
	got := parseWhatweb(lines)
	if len(got) != 2 {
		t.Fatalf("got %d hosts, want 2: %v", len(got), got)
	}
	if !strings.Contains(got["www.zerobounce.net"], "WordPress") || !strings.Contains(got["www.zerobounce.net"], "200 OK") {
		t.Errorf("www: ligne gardée = %q (devrait être le 200 avec WordPress)", got["www.zerobounce.net"])
	}
	if !strings.Contains(got["api.zerobounce.net"], "301") {
		t.Errorf("api: %q", got["api.zerobounce.net"])
	}
}

func TestHTTPXRecord_ParsesCDNAndIPs(t *testing.T) {
	var rec httpxRecord
	if err := json.Unmarshal([]byte(realHTTPXLine), &rec); err != nil {
		t.Fatalf("unmarshal real httpx line: %v", err)
	}
	if rec.Input != "www.zerobounce.net" || rec.StatusCode != 200 || rec.Webserver != "cloudflare" {
		t.Errorf("champs de base mal lus: %+v", rec)
	}
	if !rec.CDN || rec.CDNName != "cloudflare" || rec.CDNType != "waf" {
		t.Errorf("CDN mal lu: cdn=%v name=%q type=%q", rec.CDN, rec.CDNName, rec.CDNType)
	}
	if len(rec.A) != 2 || len(rec.AAAA) != 1 {
		t.Errorf("IPs mal lues: a=%v aaaa=%v", rec.A, rec.AAAA)
	}
	if len(rec.Tech) != 3 {
		t.Errorf("tech mal lu: %v", rec.Tech)
	}
}

// Sortie réelle de `webanalyze -output json` (tronquée) : bannière en tête
// puis un objet JSON par ligne (JSONL), PAS un tableau global.
const realWebanalyze = ` :: webanalyze        : v0.3.9
 :: workers           : 4
 :: technologies      : technologies.json

{"hostname":"http://api.zerobounce.net","matches":[{"app":{"cats":["16"]},"app_name":"HSTS","version":""},{"app":{"cats":["31"]},"app_name":"Cloudflare","version":""},{"app_name":"HTTP/3"}]}
{"hostname":"http://www.zerobounce.net","matches":[{"app_name":"Amazon S3"},{"app_name":"hCaptcha"}]}`

func TestParseWebanalyze(t *testing.T) {
	recs := parseWebanalyze(realWebanalyze)
	if len(recs) != 2 {
		t.Fatalf("got %d records, want 2 (la bannière ne doit pas être parsée)", len(recs))
	}
	if recs[0].Hostname != "http://api.zerobounce.net" {
		t.Errorf("hostname = %q", recs[0].Hostname)
	}
	// Le champ lisible est app_name (et non app), et hostOf doit normaliser.
	if host := hostOf(recs[0].Hostname); host != "api.zerobounce.net" {
		t.Errorf("hostOf = %q, want api.zerobounce.net", host)
	}
	var names []string
	for _, m := range recs[0].Matches {
		names = append(names, m.AppName)
	}
	want := []string{"HSTS", "Cloudflare", "HTTP/3"}
	if len(names) != len(want) {
		t.Fatalf("app_names = %v, want %v", names, want)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Errorf("app_name[%d] = %q, want %q", i, names[i], want[i])
		}
	}
}

func TestIsPythonHTTPX(t *testing.T) {
	// Signature réelle du CLI de la lib Python httpx (click) servi à la place
	// du httpx de ProjectDiscovery.
	pythonErr := "Usage: httpx [OPTIONS] URL\n\nError: No such option '-s'."
	if !isPythonHTTPX(pythonErr) {
		t.Error("should detect the Python httpx CLI signature")
	}

	// Une vraie erreur de PD httpx (ou tout autre échec) ne doit pas matcher.
	for _, s := range []string{
		"",
		"connection refused",
		"httpx: context canceled",
		"[ERR] could not resolve host",
	} {
		if isPythonHTTPX(s) {
			t.Errorf("false positive on %q", s)
		}
	}
}
