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

	type xrayRule struct {
		InboundTag  []string `json:"inboundTag"`
		Domain      []string `json:"domain"`
		IP          []string `json:"ip"`
		OutboundTag string   `json:"outboundTag"`
		BalancerTag string   `json:"balancerTag"`
	}
	ruleSig := func(r xrayRule) string {
		target := r.OutboundTag
		if r.BalancerTag != "" {
			target = r.BalancerTag
		}
		if len(r.IP) > 0 {
			return "ip:" + target
		}
		return "domain:" + target
	}

	cases := []struct {
		name      string
		rules     []any
		wantSeq   []string
		wantStrat string
	}{
		{
			name: "proxy-domain-before-direct-geoip-keeps-order",
			rules: []any{
				map[string]any{"domains": []string{"googleapis.com"}, "action": "proxy", "node": "provider/exit-a"},
				map[string]any{"sets": []string{"geoip:service"}, "action": "direct"},
			},
			wantSeq:   []string{"domain:provider/exit-a", "ip:direct"},
			wantStrat: "IPOnDemand",
		},
		{
			name: "single-mixed-proxy-rule-keeps-domain-before-ip",
			rules: []any{
				map[string]any{"sets": []string{"mixed:service"}, "action": "proxy", "node": "provider/exit-a"},
			},
			wantSeq:   []string{"domain:provider/exit-a", "ip:provider/exit-a"},
			wantStrat: "IPOnDemand",
		},
		{
			name: "direct-geoip-before-proxy-domain-reorders-proxy-first",
			rules: []any{
				map[string]any{"sets": []string{"geoip:service"}, "action": "direct"},
				map[string]any{"domains": []string{"googleapis.com"}, "action": "proxy", "node": "provider/exit-a"},
			},
			wantSeq:   []string{"domain:provider/exit-a", "ip:direct"},
			wantStrat: "IPOnDemand",
		},
		{
			name: "zapret-ip-before-proxy-group-domain-reorders-balancer-first",
			rules: []any{
				map[string]any{"ips": []string{"203.0.113.0/24"}, "action": "zapret"},
				map[string]any{"domains": []string{"googleapis.com"}, "action": "proxy", "nodeRefs": []string{nodes[0].serverID, nodes[1].serverID}},
			},
			wantSeq:   []string{"domain:__nadkop:rule-1", "ip:__nadkop:zapret"},
			wantStrat: "IPOnDemand",
		},
		{
			name: "mixed-zapret-before-proxy-domain-preserves-domain-order-above-ip",
			rules: []any{
				map[string]any{"sets": []string{"mixed:service"}, "action": "zapret"},
				map[string]any{"domains": []string{"googleapis.com"}, "action": "proxy", "node": "provider/exit-a"},
			},
			wantSeq:   []string{"domain:__nadkop:zapret", "domain:provider/exit-a", "ip:__nadkop:zapret"},
			wantStrat: "IPOnDemand",
		},
		{
			name: "mixed-proxy-before-proxy-domain-splits-domain-before-ip",
			rules: []any{
				map[string]any{"sets": []string{"mixed:service"}, "action": "proxy", "node": "provider/exit-a"},
				map[string]any{"domains": []string{"googleapis.com"}, "action": "proxy", "node": "provider/exit-b"},
			},
			wantSeq:   []string{"domain:provider/exit-a", "domain:provider/exit-b", "ip:provider/exit-a"},
			wantStrat: "IPOnDemand",
		},
		{
			name: "direct-domain-exception-between-zapret-ip-and-proxy-domain-stays-above-proxy",
			rules: []any{
				map[string]any{"domains": []string{"dns.google"}, "action": "block"},
				map[string]any{"ips": []string{"203.0.113.0/24"}, "action": "zapret"},
				map[string]any{"domains": []string{"except.googleapis.com"}, "action": "direct"},
				map[string]any{"domains": []string{"googleapis.com"}, "action": "proxy", "node": "provider/exit-a"},
				map[string]any{"ips": []string{"192.0.2.0/24"}, "action": "block"},
				map[string]any{"domains": []string{"tail.example"}, "action": "direct"},
			},
			wantSeq: []string{
				"domain:block",
				"domain:direct",
				"domain:provider/exit-a",
				"ip:__nadkop:zapret",
				"ip:block",
				"domain:direct",
			},
			wantStrat: "IPOnDemand",
		},
		{
			name: "multiple-ip-and-proxy-domain-rules-preserve-relative-orders",
			rules: []any{
				map[string]any{"ips": []string{"192.0.2.0/24"}, "action": "block"},
				map[string]any{"domains": []string{"first.example"}, "action": "proxy", "node": "provider/exit-a"},
				map[string]any{"ips": []string{"203.0.113.0/24"}, "action": "direct"},
				map[string]any{"domains": []string{"second.example"}, "ips": []string{"198.51.100.0/24"}, "action": "proxy", "node": "provider/exit-b"},
			},
			wantSeq: []string{
				"domain:provider/exit-a",
				"domain:provider/exit-b",
				"ip:block",
				"ip:direct",
				"ip:provider/exit-b",
			},
			wantStrat: "IPOnDemand",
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
			wantSeq:   []string{"domain:direct", "domain:provider/exit-a"},
			wantStrat: "AsIs",
		},
		{
			name: "direct-ip-before-block-domain-keeps-original-order",
			rules: []any{
				map[string]any{"ips": []string{"203.0.113.0/24"}, "action": "direct"},
				map[string]any{"domains": []string{"blocked.example"}, "action": "block"},
			},
			wantSeq:   []string{"ip:direct", "domain:block"},
			wantStrat: "IPOnDemand",
		},
		{
			name: "direct-ip-before-proxy-ip-only-keeps-original-order",
			rules: []any{
				map[string]any{"ips": []string{"203.0.113.0/24"}, "action": "direct"},
				map[string]any{"ips": []string{"198.51.100.0/24"}, "action": "proxy", "node": "provider/exit-a"},
			},
			wantSeq:   []string{"ip:direct", "ip:provider/exit-a"},
			wantStrat: "IPOnDemand",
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
			if plan.IPOnDemandRisk != nil {
				t.Fatalf("unexpected risk: %+v", plan.IPOnDemandRisk)
			}
			var xray struct {
				Routing struct {
					DomainStrategy string     `json:"domainStrategy"`
					Rules          []xrayRule `json:"rules"`
				} `json:"routing"`
			}
			if err := json.Unmarshal(a.Xray, &xray); err != nil {
				t.Fatal(err)
			}
			if xray.Routing.DomainStrategy != tc.wantStrat {
				t.Fatalf("domainStrategy = %q, want %q", xray.Routing.DomainStrategy, tc.wantStrat)
			}
			var gotSeq []string
			for _, r := range xray.Routing.Rules {
				if len(r.InboundTag) > 0 {
					continue
				}
				if len(r.IP) == 1 && r.IP[0] == "198.18.0.0/15" && r.OutboundTag == "block" {
					continue
				}
				gotSeq = append(gotSeq, ruleSig(r))
			}
			if strings.Join(gotSeq, ",") != strings.Join(tc.wantSeq, ",") {
				t.Fatalf("got rule order %v, want %v", gotSeq, tc.wantSeq)
			}
			// Invariant: no IP rule precedes any proxy domain rule.
			seenIP := false
			for _, r := range xray.Routing.Rules {
				if len(r.InboundTag) > 0 {
					continue
				}
				if len(r.IP) > 0 {
					seenIP = true
					continue
				}
				isProxy := r.OutboundTag != "direct" && r.OutboundTag != "block" && r.OutboundTag != "__nadkop:zapret"
				if seenIP && isProxy && len(r.Domain) > 0 {
					t.Fatalf("IP rule preceded proxy domain rule %+v in %v", r, gotSeq)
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
	if got := valid.Warning(TransparentSettings{Enabled: true, DNSUpstream: "127.0.0.1", DNSUpstreamURL: "https+local://1.1.1.1/dns-query"}); !strings.Contains(got, "encrypted dnsUpstreamURL (https+local://1.1.1.1/dns-query)") || !strings.Contains(got, "fails closed") {
		t.Fatalf("dnsUpstreamURL warning unexpected: %q", got)
	}
	if got := (RuntimeSettings{Transparent: TransparentSettings{Enabled: true, DNSUpstream: "127.0.0.1"}, HasIPRules: true}).DNSUpstreamNote(); !strings.Contains(got, "dnsUpstreamURL") || !strings.Contains(got, "127.0.0.1") {
		t.Fatalf("expected non-intrusive DNS hint, got %q", got)
	}
	if got := (RuntimeSettings{Transparent: TransparentSettings{Enabled: true, DNSUpstream: "127.0.0.1", DNSUpstreamURL: "https://invalid.example/dns-query"}, HasIPRules: true}).DNSUpstreamNote(); got != "" {
		t.Fatalf("invalid dnsUpstreamURL should not be echoed in note: %q", got)
	}
}
