package core

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestIPOnDemandProxyRuleOrderRisk(t *testing.T) {
	geo := geoFixture(t)
	nodes, err := ParseSubscription("provider", []byte(`[
		{"tag":"exit-a","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":2080}]}},
		{"tag":"exit-b","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":2081}]}}
	]`))
	if err != nil {
		t.Fatal(err)
	}
	nodes[0].serverID = "srv_00000000000000000000000000000001"
	nodes[1].serverID = "srv_00000000000000000000000000000002"

	cases := []struct {
		name      string
		rules     []any
		wantRisk  *IPOnDemandRisk
		wantTerms []string
	}{
		{
			name: "proxy-domain-before-direct-geoip-is-safe",
			rules: []any{
				map[string]any{"domains": []string{"googleapis.com"}, "action": "proxy", "node": "provider/exit-a"},
				map[string]any{"sets": []string{"geoip:service"}, "action": "direct"},
			},
			wantRisk: nil,
		},
		{
			name: "single-mixed-proxy-rule-is-safe",
			rules: []any{
				map[string]any{"sets": []string{"mixed:service"}, "action": "proxy", "node": "provider/exit-a"},
			},
			wantRisk: nil,
		},
		{
			name: "direct-geoip-before-proxy-domain-warns",
			rules: []any{
				map[string]any{"sets": []string{"geoip:service"}, "action": "direct"},
				map[string]any{"domains": []string{"googleapis.com"}, "action": "proxy", "node": "provider/exit-a"},
			},
			wantRisk:  &IPOnDemandRisk{IPRule: 1, IPAction: "direct", ProxyRule: 2},
			wantTerms: []string{"Rule 1 (direct", "proxy domain rule 2", "IPOnDemand", "direct dnsUpstream (127.0.0.1)", "routing them direct"},
		},
		{
			name: "zapret-ip-before-proxy-group-domain-warns",
			rules: []any{
				map[string]any{"ips": []string{"203.0.113.0/24"}, "action": "zapret"},
				map[string]any{"domains": []string{"googleapis.com"}, "action": "proxy", "nodeRefs": []string{nodes[0].serverID, nodes[1].serverID}},
			},
			wantRisk:  &IPOnDemandRisk{IPRule: 1, IPAction: "zapret", ProxyRule: 2},
			wantTerms: []string{"Rule 1 (zapret", "proxy domain rule 2", "routing them zapret"},
		},
		{
			name: "mixed-proxy-before-proxy-domain-warns-dns-leak",
			rules: []any{
				map[string]any{"sets": []string{"mixed:service"}, "action": "proxy", "node": "provider/exit-a"},
				map[string]any{"domains": []string{"googleapis.com"}, "action": "proxy", "node": "provider/exit-a"},
			},
			wantRisk:  &IPOnDemandRisk{IPRule: 1, IPAction: "proxy", ProxyRule: 2},
			wantTerms: []string{"Rule 1 (proxy", "proxy domain rule 2", "leaking hostnames"},
		},
		{
			name: "direct-ip-hazard-prioritized-over-earlier-block-ip",
			rules: []any{
				map[string]any{"ips": []string{"192.0.2.0/24"}, "action": "block"},
				map[string]any{"domains": []string{"first.example"}, "action": "proxy", "node": "provider/exit-a"},
				map[string]any{"ips": []string{"203.0.113.0/24"}, "action": "direct"},
				map[string]any{"domains": []string{"second.example"}, "action": "proxy", "node": "provider/exit-a"},
			},
			wantRisk:  &IPOnDemandRisk{IPRule: 3, IPAction: "direct", ProxyRule: 4},
			wantTerms: []string{"Rule 3 (direct", "proxy domain rule 4", "routing them direct"},
		},
		{
			name: "inactive-ip-condition-before-proxy-domain-is-safe",
			rules: []any{
				map[string]any{
					"domains":    []string{"local.example"},
					"ips":        []string{"203.0.113.0/24"},
					"conditions": map[string]any{"domains": true, "ips": false, "sets": false},
					"action":     "direct",
				},
				map[string]any{"domains": []string{"googleapis.com"}, "action": "proxy", "node": "provider/exit-a"},
			},
			wantRisk: nil,
		},
		{
			name: "direct-ip-before-block-domain-does-not-warn",
			rules: []any{
				map[string]any{"ips": []string{"203.0.113.0/24"}, "action": "direct"},
				map[string]any{"domains": []string{"blocked.example"}, "action": "block"},
			},
			wantRisk: nil,
		},
		{
			name: "direct-ip-before-proxy-ip-only-does-not-warn",
			rules: []any{
				map[string]any{"ips": []string{"203.0.113.0/24"}, "action": "direct"},
				map[string]any{"ips": []string{"198.51.100.0/24"}, "action": "proxy", "node": "provider/exit-a"},
			},
			wantRisk: nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := productConfig(t, map[string]any{
				"wanInterface": "eth0",
				"zapretArgs":   []string{"--dpi-desync=fake"},
				"transparent":  map[string]any{"enabled": true, "interfaces": []string{"br-lan"}},
				"rules":        tc.rules,
			})
			a, err := CompileWithGeo(c, nodes, geo)
			if err != nil {
				t.Fatal(err)
			}
			var plan RuntimeSettings
			if err := json.Unmarshal(a.Runtime, &plan); err != nil {
				t.Fatal(err)
			}
			if tc.wantRisk == nil {
				if plan.IPOnDemandRisk != nil {
					t.Fatalf("unexpected risk: %+v", plan.IPOnDemandRisk)
				}
				return
			}
			if plan.IPOnDemandRisk == nil || *plan.IPOnDemandRisk != *tc.wantRisk {
				t.Fatalf("got risk %+v, want %+v", plan.IPOnDemandRisk, tc.wantRisk)
			}
			warning := plan.IPOnDemandRisk.Warning(plan.Transparent)
			for _, term := range tc.wantTerms {
				if !strings.Contains(warning, term) {
					t.Fatalf("warning %q missing %q", warning, term)
				}
			}
		})
	}
}

func TestIPOnDemandRiskWarningDefensiveBoundary(t *testing.T) {
	for _, risk := range []*IPOnDemandRisk{
		nil,
		{IPRule: 0, IPAction: "direct", ProxyRule: 2},
		{IPRule: 2, IPAction: "direct", ProxyRule: 2},
		{IPRule: 3, IPAction: "direct", ProxyRule: 2},
		{IPRule: 1, IPAction: "injected-secret", ProxyRule: 2},
	} {
		if got := risk.Warning(TransparentSettings{Enabled: true, DNSUpstream: "127.0.0.1"}); got != "" {
			t.Fatalf("expected empty warning for %+v, got %q", risk, got)
		}
	}
	valid := &IPOnDemandRisk{IPRule: 1, IPAction: "direct", ProxyRule: 2}
	if got := valid.Warning(TransparentSettings{Enabled: false}); !strings.Contains(got, "direct system DNS") {
		t.Fatalf("SOCKS-only warning unexpected: %q", got)
	}
	if got := valid.Warning(TransparentSettings{Enabled: true, DNSUpstream: "not-an-ip"}); !strings.Contains(got, "direct dnsUpstream (127.0.0.1)") {
		t.Fatalf("invalid dnsUpstream was not sanitized: %q", got)
	}
}
