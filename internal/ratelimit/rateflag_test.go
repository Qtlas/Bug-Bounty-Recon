package ratelimit

import (
	"reflect"
	"testing"
)

func TestToolRateArgs(t *testing.T) {
	tests := []struct {
		name string
		tool string
		rps  int
		want []string
	}{
		{"httpx rate-limit", "httpx", 20, []string{"-rate-limit", "20"}},
		{"ffuf rate", "ffuf", 50, []string{"-rate", "50"}},
		{"naabu rate", "naabu", 2000, []string{"-rate", "2000"}},
		{"dirsearch max-rate", "dirsearch", 10, []string{"--max-rate", "10"}},
		{"feroxbuster rate-limit", "feroxbuster", 10, []string{"--rate-limit", "10"}},
		{"puredns rate-limit", "puredns", 100, []string{"--rate-limit", "100"}},
		{"rps zero = pas de flag", "httpx", 0, nil},
		{"rps négatif = pas de flag", "httpx", -5, nil},
		{"outil inconnu = pas de flag", "gau", 20, nil},
		{"outil passif non bridé", "subfinder", 20, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ToolRateArgs(tc.tool, tc.rps)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("ToolRateArgs(%q, %d) = %v, want %v", tc.tool, tc.rps, got, tc.want)
			}
		})
	}
}
