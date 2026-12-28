package core

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestNormalizeDomain(t *testing.T) {
	valid := []struct {
		input string
		want  string
	}{
		{"example.com", "example.com"},
		{"Example.COM.", "example.com"},
		{"  sub.example.com  ", "sub.example.com"},
		{"*.example.com", "example.com"},
		{"*.EXAMPLE.COM.", "example.com"},
		{"*.sub.example.com", "sub.example.com"},
		{".example.com", "example.com"},
		{".example.com.", "example.com"},
		{"domain:example.com", "example.com"},
		{"DOMAIN:Example.COM.", "example.com"},
		{"localhost", "localhost"},
		{"*.localhost", "localhost"},
	}
	for _, tc := range valid {
		got, ok := normalizeDomain(tc.input)
		if !ok || got != tc.want {
			t.Errorf("normalizeDomain(%q) = (%q, %v), want (%q, true)", tc.input, got, ok, tc.want)
		}
	}

	invalid := []string{
		"",
		"   ",
		"*",
		"*.",
		".",
		"domain:",
		"*.*.example.com",
		"a.*.example.com",
		"example.*",
		"*example.com",
		"..example.com",
		"domain:*.example.com",
		"domain:.example.com",
		"*.1.2.3.4",
		"example.com..",
		"domain:example.com/path",
		"https://example.com",
		"bad\n.example",
		"invalid_domain.test",
	}
	for _, input := range invalid {
		got, ok := normalizeDomain(input)
		if ok {
			t.Errorf("normalizeDomain(%q) unexpectedly accepted as %q", input, got)
		}
	}
}

func TestReadConfigNormalizesAndDeduplicatesSubdomainForms(t *testing.T) {
	raw := `{
		"wanInterface": "eth0",
		"zapretArgs": ["--filter-tcp=80,443", "--dpi-desync=fake"],
		"rules": [
			{
				"domains": ["example.com", "*.example.com", ".EXAMPLE.COM.", "domain:example.com", "*.deep.sub.example.org"],
				"action": "zapret"
			}
		]
	}`
	cfg, err := ReadConfig(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	wantDomains := []string{"example.com", "deep.sub.example.org"}
	if strings.Join(cfg.Rules[0].Domains, ",") != strings.Join(wantDomains, ",") {
		t.Fatalf("got domains %v, want %v", cfg.Rules[0].Domains, wantDomains)
	}

	artifacts, err := Compile(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	var xray struct {
		Routing struct {
			Rules []struct {
				Domain      []string
				OutboundTag string
			}
		}
	}
	if err := json.Unmarshal(artifacts.Xray, &xray); err != nil {
		t.Fatal(err)
	}
	if len(xray.Routing.Rules) != 1 {
		t.Fatalf("expected 1 routing rule, got %d: %s", len(xray.Routing.Rules), artifacts.Xray)
	}
	wantXray := "domain:example.com,domain:deep.sub.example.org"
	if got := strings.Join(xray.Routing.Rules[0].Domain, ","); got != wantXray {
		t.Fatalf("got xray domains %q, want %q", got, wantXray)
	}
	wantHosts := "deep.sub.example.org\nexample.com\n"
	if got := string(artifacts.Hosts); got != wantHosts {
		t.Fatalf("got zapret hostlist %q, want %q", got, wantHosts)
	}
}

func TestReadConfigRejectsMalformedWildcardReportsOriginalInput(t *testing.T) {
	for _, input := range []string{"*.", ".", "domain:", "*.*.example.com", "domain:*.example.com"} {
		raw, _ := json.Marshal(map[string]any{
			"rules": []any{map[string]any{"domains": []string{input}, "action": "block"}},
		})
		_, err := ReadConfig(strings.NewReader(string(raw)))
		var issue *RuleValidationError
		if !errors.As(err, &issue) || issue.Field != "domains" {
			t.Fatalf("input %q: expected domains RuleValidationError, got %v", input, err)
		}
		if !strings.Contains(issue.Message, `"`+input+`"`) {
			t.Fatalf("input %q: error message %q did not echo original value", input, issue.Message)
		}
	}
}
