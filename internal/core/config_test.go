package core

import (
	"errors"
	"strings"
	"testing"
)

func TestReadConfigRejectsWhitespaceAndDelimiterOnlyMatchers(t *testing.T) {
	cases := []struct {
		name      string
		config    string
		wantField string
	}{
		{
			name:      "network-whitespace-direct",
			config:    `{"rules":[{"network":"   ","action":"direct"}]}`,
			wantField: "matchers",
		},
		{
			name:      "network-tab-newline-direct",
			config:    `{"rules":[{"network":"\t\n","action":"direct"}]}`,
			wantField: "matchers",
		},
		{
			name:      "network-comma-direct",
			config:    `{"rules":[{"network":" , ","action":"direct"}]}`,
			wantField: "network",
		},
		{
			name:      "network-whitespace-zapret",
			config:    `{"wanInterface":"eth0","zapretArgs":["--dpi-desync=fake"],"rules":[{"network":"   ","action":"zapret"}]}`,
			wantField: "matchers",
		},
		{
			name:      "network-whitespace-zapret-without-args",
			config:    `{"rules":[{"network":"   ","action":"zapret"}]}`,
			wantField: "matchers",
		},
		{
			name:      "ports-empty-string-direct",
			config:    `{"rules":[{"ports":[""],"action":"direct"}]}`,
			wantField: "matchers",
		},
		{
			name:      "ports-comma-whitespace-direct",
			config:    `{"rules":[{"ports":[" , "],"action":"direct"}]}`,
			wantField: "matchers",
		},
		{
			name:      "ports-comma-whitespace-zapret",
			config:    `{"wanInterface":"eth0","zapretArgs":["--dpi-desync=fake"],"rules":[{"ports":[" , ","  "],"action":"zapret"}]}`,
			wantField: "matchers",
		},
		{
			name:      "zapret-l7-empty-string-zapret",
			config:    `{"wanInterface":"eth0","zapretArgs":["--dpi-desync=fake"],"rules":[{"zapretL7":[""],"action":"zapret"}]}`,
			wantField: "matchers",
		},
		{
			name:      "zapret-l7-whitespace-zapret",
			config:    `{"wanInterface":"eth0","zapretArgs":["--dpi-desync=fake"],"rules":[{"zapretL7":["  "],"action":"zapret"}]}`,
			wantField: "matchers",
		},
		{
			name:      "zapret-l7-comma-whitespace-zapret",
			config:    `{"wanInterface":"eth0","zapretArgs":["--dpi-desync=fake"],"rules":[{"zapretL7":[" , "],"action":"zapret"}]}`,
			wantField: "matchers",
		},
		{
			name:      "all-transport-empty-after-normalization-zapret",
			config:    `{"wanInterface":"eth0","zapretArgs":["--dpi-desync=fake"],"rules":[{"network":"   ","ports":[" , "],"zapretL7":["  "," , "],"action":"zapret"}]}`,
			wantField: "matchers",
		},
		{
			name:      "all-transport-empty-after-normalization-conditions-enabled",
			config:    `{"rules":[{"conditions":{"domains":false,"ips":false,"sets":false,"transport":true},"network":"   ","ports":[" , "],"action":"direct"}]}`,
			wantField: "matchers",
		},
		{
			name:      "domains-whitespace-only",
			config:    `{"rules":[{"domains":["   "],"action":"direct"}]}`,
			wantField: "domains",
		},
		{
			name:      "ips-whitespace-only",
			config:    `{"rules":[{"ips":["   "],"action":"direct"}]}`,
			wantField: "ips",
		},
		{
			name:      "sets-whitespace-only",
			config:    `{"rules":[{"sets":["   "],"action":"direct"}]}`,
			wantField: "sets",
		},
		{
			name:      "lists-whitespace-only",
			config:    `{"rules":[{"lists":["   "],"action":"direct"}]}`,
			wantField: "lists",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ReadConfig(strings.NewReader(tc.config))
			var issue *RuleValidationError
			if !errors.As(err, &issue) {
				t.Fatalf("expected *RuleValidationError (field=%s), got %T: %v", tc.wantField, err, err)
			}
			if issue.RuleIndex != 0 || issue.Field != tc.wantField {
				t.Fatalf("got RuleIndex=%d Field=%q (%v), want RuleIndex=0 Field=%q", issue.RuleIndex, issue.Field, err, tc.wantField)
			}
		})
	}
}

func TestReadConfigNormalizesEmptyTransportWhenOtherMatcherPresent(t *testing.T) {
	raw := `{"wanInterface":"eth0","zapretArgs":["--dpi-desync=fake"],"rules":[{"domains":["example.com"],"network":"   ","ports":[" , "],"zapretL7":["  "],"action":"zapret"}]}`
	cfg, err := ReadConfig(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	r := cfg.Rules[0]
	if r.Network != "" || len(r.Ports) != 0 || len(r.ZapretL7) != 0 {
		t.Fatalf("expected normalized empty transport fields, got network=%q ports=%v zapretL7=%v", r.Network, r.Ports, r.ZapretL7)
	}
}
