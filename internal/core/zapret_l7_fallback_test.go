package core

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type testXrayRoutingDoc struct {
	Routing struct {
		DomainStrategy string `json:"domainStrategy"`
		Rules          []struct {
			InboundTag  []string `json:"inboundTag"`
			Domain      []string `json:"domain"`
			IP          []string `json:"ip"`
			Network     string   `json:"network"`
			Port        string   `json:"port"`
			OutboundTag string   `json:"outboundTag"`
		} `json:"rules"`
	} `json:"routing"`
}

func decodeXrayRouting(t *testing.T, raw []byte) testXrayRoutingDoc {
	t.Helper()
	var doc testXrayRoutingDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid xray.json: %v\n%s", err, string(raw))
	}
	return doc
}

func splitNFQWSProfiles(t *testing.T, raw []byte) [][]string {
	t.Helper()
	var args []string
	if err := json.Unmarshal(raw, &args); err != nil {
		t.Fatalf("invalid nfqws-args.json: %v", err)
	}
	if len(args) < 3 {
		t.Fatalf("unexpected short nfqws args: %v", args)
	}
	var profiles [][]string
	var cur []string
	for _, tok := range args[3:] {
		if tok == "--new" {
			profiles = append(profiles, cur)
			cur = nil
			continue
		}
		cur = append(cur, tok)
	}
	if len(cur) > 0 {
		profiles = append(profiles, cur)
	}
	return profiles
}

func TestCombinedZapretRuleWithDomainlessL7(t *testing.T) {
	listsDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(listsDir, "social.txt"), []byte("domain:voice.example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	nodes, err := ParseSubscription("provider", []byte(`[
		{"tag":"exit-a","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":2080}]}}
	]`))
	if err != nil {
		t.Fatal(err)
	}

	c := productConfig(t, map[string]any{
		"wanInterface": "eth0",
		"default":      "direct",
		"zapretArgs":   []string{"--filter-tcp=80,443", "--dpi-desync=multidisorder", "--dpi-desync-fooling=badseq"},
		"transparent": map[string]any{
			"enabled":           true,
			"interfaces":        []string{"br-lan"},
			"blockEncryptedDNS": true,
		},
		"lists": []any{
			map[string]any{"name": "social", "url": "https://example.com/social.txt", "kind": "domains"},
		},
		"rules": []any{
			map[string]any{
				"name":     "Social (Zapret)",
				"domains":  []string{"social.example"},
				"lists":    []string{"social"},
				"zapretL7": []string{"discord", "stun"},
				"action":   "zapret",
			},
			map[string]any{
				"name":    "VPN",
				"domains": []string{"vpn.example"},
				"action":  "proxy",
				"node":    "provider/exit-a",
			},
		},
	})
	a, err := CompileWithAssets(c, nodes, filepath.Join(t.TempDir(), "missing"), listsDir)
	if err != nil {
		t.Fatal(err)
	}

	doc := decodeXrayRouting(t, a.Xray)
	// Expected non-inbound order:
	// 0: public DoH domains -> block
	// 1: Social domains (NO network/port restriction!) -> __nadkop:zapret
	// 2: VPN domains -> provider/exit-a
	// 3: public DoH IPs -> block
	// 4: unmapped FakeDNS pool -> block
	// 5: trailing UDP fallback -> __nadkop:zapret
	var nonInbound []struct {
		domain      []string
		ip          []string
		network     string
		port        string
		outboundTag string
	}
	for _, r := range doc.Routing.Rules {
		if len(r.InboundTag) > 0 {
			continue
		}
		nonInbound = append(nonInbound, struct {
			domain      []string
			ip          []string
			network     string
			port        string
			outboundTag string
		}{r.Domain, r.IP, r.Network, r.Port, r.OutboundTag})
	}
	if len(nonInbound) != 6 {
		t.Fatalf("expected 6 non-inbound rules, got %d: %s", len(nonInbound), string(a.Xray))
	}
	if nonInbound[1].outboundTag != "__nadkop:zapret" || nonInbound[1].network != "" || nonInbound[1].port != "" {
		t.Fatalf("domain rule should stay unrestricted at rule position, got %+v", nonInbound[1])
	}
	if strings.Join(nonInbound[1].domain, ",") != "domain:social.example,domain:voice.example" {
		t.Fatalf("unexpected domain rule domains: %v", nonInbound[1].domain)
	}
	if nonInbound[2].outboundTag != "provider/exit-a" || len(nonInbound[2].domain) != 1 || nonInbound[2].domain[0] != "domain:vpn.example" {
		t.Fatalf("VPN rule misplaced: %+v", nonInbound[2])
	}
	if nonInbound[3].outboundTag != "block" || len(nonInbound[3].ip) == 0 {
		t.Fatalf("expected DoH IP block before trailing fallback, got %+v", nonInbound[3])
	}
	if nonInbound[4].outboundTag != "block" || strings.Join(nonInbound[4].ip, ",") != fakeDNSPoolV4 {
		t.Fatalf("expected FakeDNS block before trailing fallback, got %+v", nonInbound[4])
	}
	last := nonInbound[5]
	if last.outboundTag != "__nadkop:zapret" || last.network != "udp" || last.port != "" || len(last.domain) != 0 || len(last.ip) != 0 {
		t.Fatalf("expected trailing all-UDP zapret fallback as last rule, got %+v", last)
	}

	// Verify nfqws profiles: UDP --filter-l7=discord,stun first (clean UDP args),
	// TCP --hostlist second (with zapretArgs). No shadowing or TCP flag leakage.
	profiles := splitNFQWSProfiles(t, a.Zapret)
	if len(profiles) != 2 {
		t.Fatalf("expected 2 nfqws profiles, got %d: %v", len(profiles), profiles)
	}
	p0 := strings.Join(profiles[0], " ")
	p1 := strings.Join(profiles[1], " ")
	if !strings.Contains(p0, "--filter-udp=1-65535") || !strings.Contains(p0, "--filter-l7=discord,stun") {
		t.Fatalf("unexpected UDP L7 profile: %s", p0)
	}
	if strings.Contains(p0, "multidisorder") || strings.Contains(p0, "badseq") || strings.Contains(p0, "--hostlist=") {
		t.Fatalf("UDP L7 profile leaked TCP/hostlist flags: %s", p0)
	}
	if !strings.Contains(p1, "--hostlist=/var/run/nadkop/current/zapret-hosts.txt") || !strings.Contains(p1, "--filter-tcp=80,443") || !strings.Contains(p1, "multidisorder") {
		t.Fatalf("unexpected hostlist profile: %s", p1)
	}

	// Verify rules.nft packet cap on both TCP and wildcard UDP queue rules.
	nft := string(a.NFT)
	if !strings.Contains(nft, `oifname "eth0" meta mark & 0x70000000 == 0x10000000 tcp dport { 80, 443 } ct original packets 1-10 counter queue num 200 bypass comment "nadkop:nfqws_queue"`) {
		t.Fatalf("missing capped TCP queue rule:\n%s", nft)
	}
	if !strings.Contains(nft, `oifname "eth0" meta mark & 0x70000000 == 0x10000000 meta l4proto udp ct original packets 1-10 counter queue num 200 bypass comment "nadkop:nfqws_queue"`) {
		t.Fatalf("missing capped wildcard UDP queue rule:\n%s", nft)
	}
}

func TestPureL4DomainlessL7DoesNotHijackOrCreateBarrier(t *testing.T) {
	nodes, err := ParseSubscription("provider", []byte(`[
		{"tag":"exit-a","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":2080}]}}
	]`))
	if err != nil {
		t.Fatal(err)
	}
	c := productConfig(t, map[string]any{
		"wanInterface": "eth0",
		"default":      "direct",
		"zapretArgs":   []string{"--filter-tcp=80,443", "--dpi-desync=fake"},
		"transparent":  map[string]any{"enabled": true, "interfaces": []string{"br-lan"}},
		"rules": []any{
			map[string]any{"zapretL7": []string{"discord"}, "ports": []string{"50000-65535"}, "action": "zapret"},
			map[string]any{"ips": []string{"203.0.113.0/24"}, "action": "direct"},
			map[string]any{"zapretL7": []string{"stun"}, "ports": []string{"3478"}, "action": "zapret"},
			map[string]any{"domains": []string{"vpn.example"}, "action": "proxy", "node": "provider/exit-a"},
		},
	})
	a, err := Compile(c, nodes)
	if err != nil {
		t.Fatal(err)
	}
	doc := decodeXrayRouting(t, a.Xray)
	if doc.Routing.DomainStrategy != "IPOnDemand" {
		t.Fatalf("expected IPOnDemand, got %q", doc.Routing.DomainStrategy)
	}
	var seq []string
	for _, r := range doc.Routing.Rules {
		if len(r.InboundTag) > 0 {
			continue
		}
		if len(r.Domain) > 0 {
			seq = append(seq, "D("+r.OutboundTag+")")
		} else if len(r.IP) > 0 {
			seq = append(seq, "I("+r.OutboundTag+")")
		} else {
			seq = append(seq, "L("+r.OutboundTag+":"+r.Network+":"+r.Port+")")
		}
	}
	// Proxy domain rule MUST hoist ahead of direct IP rule; both domainless L7
	// rules merge into a single trailing UDP fallback AFTER FakeDNS block.
	want := []string{
		"D(provider/exit-a)",
		"I(direct)",
		"I(block)",
		"L(__nadkop:zapret:udp:3478,50000-65535)",
	}
	if strings.Join(seq, ",") != strings.Join(want, ",") {
		t.Fatalf("got rule seq %v, want %v", seq, want)
	}
	var rt RuntimeSettings
	if err := json.Unmarshal(a.Runtime, &rt); err != nil {
		t.Fatal(err)
	}
	if rt.IPOnDemandRisk != nil {
		t.Fatalf("domainless L7 must not trigger hoisting barrier risk, got %+v", rt.IPOnDemandRisk)
	}
}

func TestDomainBearingL7ScopedWithHostlist(t *testing.T) {
	c := productConfig(t, map[string]any{
		"wanInterface": "eth0",
		"default":      "direct",
		"zapretArgs":   []string{"--filter-tcp=80,443", "--dpi-desync=multidisorder"},
		"rules": []any{
			map[string]any{
				"domains":  []string{"discord.com"},
				"zapretL7": []string{"quic", "discord"},
				"action":   "zapret",
			},
		},
	})
	a, err := Compile(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	profiles := splitNFQWSProfiles(t, a.Zapret)
	if len(profiles) != 3 {
		t.Fatalf("expected 3 nfqws profiles (discord, hostlist+quic, hostlist), got %d: %v", len(profiles), profiles)
	}
	p0 := strings.Join(profiles[0], " ")
	p1 := strings.Join(profiles[1], " ")
	p2 := strings.Join(profiles[2], " ")
	if !strings.Contains(p0, "--filter-udp=1-65535") || !strings.Contains(p0, "--filter-l7=discord") {
		t.Fatalf("profile 0 should be domainless discord L7: %s", p0)
	}
	if strings.Contains(p0, "--hostlist=") || strings.Contains(p0, "quic") {
		t.Fatalf("profile 0 must not include hostlist or quic: %s", p0)
	}
	if !strings.Contains(p1, "--hostlist=/var/run/nadkop/current/zapret-hosts.txt") || !strings.Contains(p1, "--filter-udp=1-65535") || !strings.Contains(p1, "--filter-l7=quic") {
		t.Fatalf("profile 1 must scope quic L7 with --hostlist: %s", p1)
	}
	if strings.Contains(p1, "discord") {
		t.Fatalf("profile 1 must not include discord: %s", p1)
	}
	if !strings.Contains(p2, "--hostlist=/var/run/nadkop/current/zapret-hosts.txt") || !strings.Contains(p2, "--filter-tcp=80,443") {
		t.Fatalf("profile 2 must be generic hostlist: %s", p2)
	}

	// Separate rules: domain-scoped quic rule + pure-L4 discord rule.
	c2 := productConfig(t, map[string]any{
		"wanInterface": "eth0",
		"default":      "direct",
		"zapretArgs":   []string{"--filter-tcp=80,443", "--dpi-desync=multidisorder"},
		"rules": []any{
			map[string]any{"domains": []string{"youtube.com"}, "zapretL7": []string{"quic"}, "action": "zapret"},
			map[string]any{"zapretL7": []string{"discord"}, "action": "zapret"},
		},
	})
	a2, err := Compile(c2, nil)
	if err != nil {
		t.Fatal(err)
	}
	profiles2 := splitNFQWSProfiles(t, a2.Zapret)
	if len(profiles2) != 3 {
		t.Fatalf("expected 3 profiles for separate rules, got %d: %v", len(profiles2), profiles2)
	}
	q0 := strings.Join(profiles2[0], " ")
	q1 := strings.Join(profiles2[1], " ")
	if !strings.Contains(q0, "--filter-l7=discord") || strings.Contains(q0, "--hostlist=") {
		t.Fatalf("separate discord profile must be unscoped: %s", q0)
	}
	if !strings.Contains(q1, "--filter-l7=quic") || !strings.Contains(q1, "--hostlist=/var/run/nadkop/current/zapret-hosts.txt") {
		t.Fatalf("separate domain-scoped quic profile must include --hostlist: %s", q1)
	}
}

func TestPureL4UnknownL7DefersBothTCPAndUDPWithoutBarrier(t *testing.T) {
	nodes, err := ParseSubscription("provider", []byte(`[
		{"tag":"exit-a","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":2080}]}}
	]`))
	if err != nil {
		t.Fatal(err)
	}
	c := productConfig(t, map[string]any{
		"wanInterface": "eth0",
		"default":      "direct",
		"zapretArgs":   []string{"--filter-tcp=80,443", "--dpi-desync=fake"},
		"transparent":  map[string]any{"enabled": true, "interfaces": []string{"br-lan"}},
		"rules": []any{
			map[string]any{"zapretL7": []string{"unknown"}, "ports": []string{"4000-4010"}, "action": "zapret"},
			map[string]any{"ips": []string{"203.0.113.0/24"}, "action": "direct"},
			map[string]any{"domains": []string{"vpn.example"}, "action": "proxy", "node": "provider/exit-a"},
		},
	})
	a, err := Compile(c, nodes)
	if err != nil {
		t.Fatal(err)
	}
	doc := decodeXrayRouting(t, a.Xray)
	var seq []string
	for _, r := range doc.Routing.Rules {
		if len(r.InboundTag) > 0 {
			continue
		}
		if len(r.Domain) > 0 {
			seq = append(seq, "D("+r.OutboundTag+")")
		} else if len(r.IP) > 0 {
			seq = append(seq, "I("+r.OutboundTag+")")
		} else {
			seq = append(seq, "L("+r.OutboundTag+":"+r.Network+":"+r.Port+")")
		}
	}
	// VPN domain rule MUST hoist ahead of direct IP rule; pure-L4 unknown must
	// NOT emit an inline TCP/UDP hijack or barrier and instead lands after FakeDNS block.
	want := []string{
		"D(provider/exit-a)",
		"I(direct)",
		"I(block)",
		"L(__nadkop:zapret:tcp,udp:4000-4010)",
	}
	if strings.Join(seq, ",") != strings.Join(want, ",") {
		t.Fatalf("got rule seq %v, want %v", seq, want)
	}
	var rt RuntimeSettings
	if err := json.Unmarshal(a.Runtime, &rt); err != nil {
		t.Fatal(err)
	}
	if rt.IPOnDemandRisk != nil {
		t.Fatalf("pure-L4 unknown must not trigger hoisting barrier risk, got %+v", rt.IPOnDemandRisk)
	}
}

func TestPureL4UnknownWithTLSKeepsOnlyDomainBearingTCPInline(t *testing.T) {
	nodes, err := ParseSubscription("provider", []byte(`[
		{"tag":"exit-a","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":2080}]}}
	]`))
	if err != nil {
		t.Fatal(err)
	}
	c := productConfig(t, map[string]any{
		"wanInterface": "eth0",
		"zapretArgs":   []string{"--filter-tcp=80,443", "--dpi-desync=fake"},
		"rules": []any{
			map[string]any{"zapretL7": []string{"tls", "unknown"}, "ports": []string{"4000-4010"}, "action": "zapret"},
			map[string]any{"domains": []string{"vpn.example"}, "action": "proxy", "node": "provider/exit-a"},
		},
	})
	a, err := Compile(c, nodes)
	if err != nil {
		t.Fatal(err)
	}
	doc := decodeXrayRouting(t, a.Xray)
	if len(doc.Routing.Rules) != 3 {
		t.Fatalf("expected 3 rules (inline tcp for tls, vpn domain, trailing tcp,udp for unknown), got %d: %s", len(doc.Routing.Rules), string(a.Xray))
	}
	if doc.Routing.Rules[0].Network != "tcp" || doc.Routing.Rules[0].Port != "4000-4010" || doc.Routing.Rules[0].OutboundTag != "__nadkop:zapret" {
		t.Fatalf("inline rule must be TCP-only for domain-bearing tls, got %+v", doc.Routing.Rules[0])
	}
	if doc.Routing.Rules[1].OutboundTag != "provider/exit-a" {
		t.Fatalf("expected VPN rule second, got %+v", doc.Routing.Rules[1])
	}
	if doc.Routing.Rules[2].Network != "tcp,udp" || doc.Routing.Rules[2].Port != "4000-4010" || doc.Routing.Rules[2].OutboundTag != "__nadkop:zapret" {
		t.Fatalf("trailing fallback must cover tcp,udp for unknown, got %+v", doc.Routing.Rules[2])
	}
}

func TestDomainlessZapretL7WithDefaultBlock(t *testing.T) {
	listsDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(listsDir, "voice-ips.txt"), []byte("198.51.100.0/24\n"), 0600); err != nil {
		t.Fatal(err)
	}
	missingGeo := filepath.Join(t.TempDir(), "missing")

	rejectCases := []struct {
		name string
		cfg  map[string]any
	}{
		{
			name: "pure-l4-discord",
			cfg: map[string]any{
				"wanInterface": "eth0",
				"default":      "block",
				"rules": []any{
					map[string]any{"zapretL7": []string{"discord"}, "action": "zapret"},
				},
			},
		},
		{
			name: "combined-domains-and-discord-no-ips",
			cfg: map[string]any{
				"wanInterface": "eth0",
				"default":      "block",
				"zapretArgs":   []string{"--dpi-desync=fake"},
				"rules": []any{
					map[string]any{"domains": []string{"discord.com"}, "zapretL7": []string{"discord"}, "action": "zapret"},
				},
			},
		},
		{
			name: "pure-l4-unknown-udp-allowed",
			cfg: map[string]any{
				"wanInterface": "eth0",
				"default":      "block",
				"zapretArgs":   []string{"--dpi-desync=fake"},
				"rules": []any{
					map[string]any{"zapretL7": []string{"unknown"}, "ports": []string{"4000-4010"}, "action": "zapret"},
				},
			},
		},
		{
			name: "tcp-only-unknown",
			cfg: map[string]any{
				"wanInterface": "eth0",
				"default":      "block",
				"zapretArgs":   []string{"--dpi-desync=fake"},
				"rules": []any{
					map[string]any{"network": "tcp", "zapretL7": []string{"unknown"}, "ports": []string{"4000-4010"}, "action": "zapret"},
				},
			},
		},
	}
	for _, tc := range rejectCases {
		t.Run("reject-"+tc.name, func(t *testing.T) {
			c := productConfig(t, tc.cfg)
			for _, phase := range []string{"validate", "compile"} {
				var err error
				if phase == "validate" {
					err = ValidateRuleAssets(c, missingGeo, listsDir)
				} else {
					_, err = CompileWithAssets(c, nil, missingGeo, listsDir)
				}
				var rve *RuleValidationError
				if !errors.As(err, &rve) || rve.Field != "zapretL7" {
					t.Fatalf("%s: expected RuleValidationError on zapretL7, got %v", phase, err)
				}
			}
		})
	}

	allowCases := []struct {
		name string
		cfg  map[string]any
	}{
		{
			name: "explicit-ips",
			cfg: map[string]any{
				"wanInterface": "eth0",
				"default":      "block",
				"zapretArgs":   []string{"--dpi-desync=fake"},
				"rules": []any{
					map[string]any{"ips": []string{"203.0.113.0/24"}, "zapretL7": []string{"discord"}, "action": "zapret"},
				},
			},
		},
		{
			name: "ip-rule-list",
			cfg: map[string]any{
				"wanInterface": "eth0",
				"default":      "block",
				"zapretArgs":   []string{"--dpi-desync=fake"},
				"lists":        []any{map[string]any{"name": "voice-ips", "url": "https://example.com/ips.txt", "kind": "ips"}},
				"rules": []any{
					map[string]any{"lists": []string{"voice-ips"}, "zapretL7": []string{"discord"}, "action": "zapret"},
				},
			},
		},
		{
			name: "domain-bearing-quic-only",
			cfg: map[string]any{
				"wanInterface": "eth0",
				"default":      "block",
				"rules": []any{
					map[string]any{"zapretL7": []string{"quic"}, "ports": []string{"443"}, "action": "zapret"},
				},
			},
		},
	}
	for _, tc := range allowCases {
		t.Run("allow-"+tc.name, func(t *testing.T) {
			c := productConfig(t, tc.cfg)
			if err := ValidateRuleAssets(c, missingGeo, listsDir); err != nil {
				t.Fatalf("validate unexpectedly failed: %v", err)
			}
			a, err := CompileWithAssets(c, nil, missingGeo, listsDir)
			if err != nil {
				t.Fatalf("compile unexpectedly failed: %v", err)
			}
			// Under default=block, no trailing catch-all rule without IP scope may be emitted.
			doc := decodeXrayRouting(t, a.Xray)
			for _, r := range doc.Routing.Rules {
				if r.OutboundTag == "__nadkop:zapret" && r.Network != "" && len(r.IP) == 0 && tc.name != "domain-bearing-quic-only" {
					t.Fatalf("unexpected unscoped fallback under default=block: %+v", r)
				}
			}
		})
	}
}

func TestIPScopedZapretL7DoesNotLeakIntoDirectFallback(t *testing.T) {
	t.Run("explicit-ips-with-unknown-fallback", func(t *testing.T) {
		c := productConfig(t, map[string]any{
			"wanInterface": "eth0",
			"default":      "direct",
			"zapretArgs":   []string{"--filter-tcp=80,443", "--dpi-desync=multidisorder", "--dpi-desync-fooling=badseq"},
			"transparent":  map[string]any{"enabled": true, "interfaces": []string{"br-lan"}},
			"rules": []any{
				map[string]any{
					"name":     "IP-scoped L7",
					"ips":      []string{"198.51.100.0/24"},
					"zapretL7": []string{"http", "tls", "quic", "discord"},
					"action":   "zapret",
				},
				map[string]any{
					"name":     "Unknown fallback",
					"zapretL7": []string{"unknown"},
					"ports":    []string{"80", "443", "50000-50010"},
					"action":   "zapret",
				},
			},
		})
		a, err := Compile(c, nil)
		if err != nil {
			t.Fatal(err)
		}
		profiles := splitNFQWSProfiles(t, a.Zapret)
		if len(profiles) != 5 {
			t.Fatalf("expected 5 nfqws profiles (udp unknown, tcp unknown, ipset udp quic/discord, ipset tcp http/tls, legacy ipset), got %d: %v", len(profiles), profiles)
		}
		p0 := strings.Join(profiles[0], " ")
		p1 := strings.Join(profiles[1], " ")
		p2 := strings.Join(profiles[2], " ")
		p3 := strings.Join(profiles[3], " ")
		p4 := strings.Join(profiles[4], " ")

		if !strings.Contains(p0, "--filter-udp=80,443,50000-50010") || !strings.Contains(p0, "--filter-l7=unknown") || strings.Contains(p0, "--ipset=") || strings.Contains(p0, "--hostlist=") {
			t.Fatalf("unexpected profile 0: %s", p0)
		}
		if !strings.Contains(p1, "--filter-tcp=80,443,50000-50010") || !strings.Contains(p1, "--filter-l7=unknown") || strings.Contains(p1, "--ipset=") || strings.Contains(p1, "--hostlist=") {
			t.Fatalf("unexpected profile 1: %s", p1)
		}
		if !strings.Contains(p2, "--ipset=/var/run/nadkop/current/zapret-ips.txt") || !strings.Contains(p2, "--filter-udp=1-65535") || !strings.Contains(p2, "--filter-l7=quic,discord") {
			t.Fatalf("unexpected ipset UDP L7 profile 2: %s", p2)
		}
		if strings.Contains(p2, "--hostlist=") || strings.Contains(p2, "multidisorder") || strings.Contains(p2, "badseq") {
			t.Fatalf("ipset UDP L7 profile 2 leaked hostlist/TCP flags: %s", p2)
		}
		if !strings.Contains(p3, "--ipset=/var/run/nadkop/current/zapret-ips.txt") || !strings.Contains(p3, "--filter-tcp=1-65535") || !strings.Contains(p3, "--filter-l7=http,tls") || !strings.Contains(p3, "multidisorder") {
			t.Fatalf("unexpected ipset TCP L7 profile 3: %s", p3)
		}
		if strings.Contains(p3, "--hostlist=") {
			t.Fatalf("ipset TCP L7 profile 3 leaked hostlist flag: %s", p3)
		}
		if !strings.Contains(p4, "--ipset=/var/run/nadkop/current/zapret-ips.txt") || !strings.Contains(p4, "--filter-tcp=80,443") || strings.Contains(p4, "--filter-l7=") {
			t.Fatalf("unexpected legacy ipset profile 4: %s", p4)
		}

		// Trailing fallback must come only from rule 1 (unknown).
		doc := decodeXrayRouting(t, a.Xray)
		last := doc.Routing.Rules[len(doc.Routing.Rules)-1]
		if last.OutboundTag != "__nadkop:zapret" || last.Network != "tcp,udp" || last.Port != "80,443,50000-50010" {
			t.Fatalf("unexpected trailing fallback rule: %+v", last)
		}

		// Unrelated direct traffic entering via trailing fallback must NOT match IP-scoped L7 profiles.
		for _, req := range []TraceRequest{
			{Target: "unrelated.example", Network: "tcp", Port: 443, Protocol: "tls"},
			{Target: "unrelated.example", Network: "tcp", Port: 80, Protocol: "http"},
			{Target: "unrelated.example", Network: "udp", Port: 443, Protocol: "quic"},
			{Target: "93.184.216.34", Network: "tcp", Port: 443, Protocol: "tls"},
			{Target: "93.184.216.34", Network: "udp", Port: 443, Protocol: "quic"},
		} {
			res, err := Trace(c, nil, req)
			if err != nil {
				t.Fatal(err)
			}
			if res.Action != "zapret" || !strings.HasPrefix(res.Reason, "zapret L7 fallback") {
				t.Fatalf("expected trailing fallback for %+v, got %+v", req, res)
			}
			if res.NFQWSProfile == nil || res.NFQWSProfile.Matched {
				t.Fatalf("unrelated direct traffic %+v must NOT match IP-scoped L7 profile, got %+v", req, res.NFQWSProfile)
			}
		}

		// Target IP traffic MUST match the --ipset-scoped L7 profiles.
		for _, tc := range []struct {
			req      TraceRequest
			wantPart string
		}{
			{TraceRequest{Target: "198.51.100.10", Network: "tcp", Port: 443, Protocol: "tls"}, "l7:http,tls"},
			{TraceRequest{Target: "198.51.100.10", Network: "udp", Port: 443, Protocol: "quic"}, "l7:quic,discord"},
			{TraceRequest{Target: "198.51.100.10", Network: "udp", Port: 50005, Protocol: "discord"}, "l7:quic,discord"},
		} {
			res, err := Trace(c, nil, tc.req)
			if err != nil {
				t.Fatal(err)
			}
			if res.RuleIndex != 0 || res.Action != "zapret" {
				t.Fatalf("expected rule 0 zapret for %+v, got %+v", tc.req, res)
			}
			if res.NFQWSProfile == nil || !res.NFQWSProfile.Matched || !strings.Contains(res.NFQWSProfile.Summary, "ipset") || !strings.Contains(res.NFQWSProfile.Summary, tc.wantPart) {
				t.Fatalf("expected ipset-scoped %s match for %+v, got %+v", tc.wantPart, tc.req, res.NFQWSProfile)
			}
		}
	})

	t.Run("geoip-and-ip-list-with-domainless-fallback", func(t *testing.T) {
		geoDir := geoFixture(t)
		listsDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(listsDir, "cdn-ips.txt"), []byte("198.51.100.0/24\n"), 0600); err != nil {
			t.Fatal(err)
		}
		c := productConfig(t, map[string]any{
			"wanInterface": "eth0",
			"default":      "direct",
			"zapretArgs":   []string{"--filter-tcp=80,443", "--dpi-desync=multidisorder"},
			"lists": []any{
				map[string]any{"name": "cdn-ips", "url": "https://example.com/cdn-ips.txt", "kind": "ips"},
			},
			"rules": []any{
				map[string]any{"sets": []string{"geoip:service"}, "zapretL7": []string{"quic"}, "action": "zapret"},
				map[string]any{"lists": []string{"cdn-ips"}, "zapretL7": []string{"http", "tls"}, "action": "zapret"},
				map[string]any{"zapretL7": []string{"discord"}, "action": "zapret"},
			},
		})
		a, err := CompileWithAssets(c, nil, geoDir, listsDir)
		if err != nil {
			t.Fatal(err)
		}
		profiles := splitNFQWSProfiles(t, a.Zapret)
		if len(profiles) != 4 {
			t.Fatalf("expected 4 profiles (discord, ipset quic, ipset http/tls, legacy ipset), got %d: %v", len(profiles), profiles)
		}
		for i, prof := range profiles {
			joined := strings.Join(prof, " ")
			if strings.Contains(joined, "--hostlist=") {
				t.Fatalf("unexpected --hostlist in profile %d: %s", i, joined)
			}
			if (strings.Contains(joined, "quic") || strings.Contains(joined, "http") || strings.Contains(joined, "tls")) && !strings.Contains(joined, "--ipset=/var/run/nadkop/current/zapret-ips.txt") {
				t.Fatalf("domain-bearing L7 profile %d must be scoped with --ipset: %s", i, joined)
			}
		}

		otherQuic, err := TraceWithAssets(c, nil, nil, geoDir, listsDir, TraceRequest{Target: "unrelated.example", Network: "udp", Port: 443, Protocol: "quic"})
		if err != nil {
			t.Fatal(err)
		}
		if otherQuic.Action != "zapret" || !strings.HasPrefix(otherQuic.Reason, "zapret L7 fallback") {
			t.Fatalf("expected trailing UDP fallback for unrelated.example, got %+v", otherQuic)
		}
		if otherQuic.NFQWSProfile == nil || otherQuic.NFQWSProfile.Matched {
			t.Fatalf("unrelated.example QUIC must NOT match geoip/ip-list scoped profile, got %+v", otherQuic.NFQWSProfile)
		}

		geoIPQuic, err := TraceWithAssets(c, nil, nil, geoDir, listsDir, TraceRequest{Target: "127.0.0.1", Network: "udp", Port: 443, Protocol: "quic"})
		if err != nil {
			t.Fatal(err)
		}
		if geoIPQuic.RuleIndex != 0 || geoIPQuic.NFQWSProfile == nil || !geoIPQuic.NFQWSProfile.Matched || !strings.Contains(geoIPQuic.NFQWSProfile.Summary, "ipset") {
			t.Fatalf("expected geoip:service QUIC to match ipset-scoped profile, got %+v", geoIPQuic)
		}
	})

	t.Run("stun-and-wireguard-with-unknown-fallback", func(t *testing.T) {
		c := productConfig(t, map[string]any{
			"wanInterface": "eth0",
			"default":      "direct",
			"zapretArgs":   []string{"--filter-tcp=80,443", "--dpi-desync=multidisorder", "--dpi-desync-fooling=badseq"},
			"transparent":  map[string]any{"enabled": true, "interfaces": []string{"br-lan"}},
			"rules": []any{
				map[string]any{
					"name":     "IP-scoped STUN/WG",
					"ips":      []string{"203.0.113.0/24"},
					"zapretL7": []string{"stun", "wireguard"},
					"action":   "zapret",
				},
				map[string]any{
					"name":     "Unknown fallback",
					"zapretL7": []string{"unknown"},
					"ports":    []string{"3478", "51820"},
					"action":   "zapret",
				},
			},
		})
		a, err := Compile(c, nil)
		if err != nil {
			t.Fatal(err)
		}
		profiles := splitNFQWSProfiles(t, a.Zapret)
		if len(profiles) != 4 {
			t.Fatalf("expected 4 profiles (udp unknown, tcp unknown, ipset udp stun/wireguard, legacy ipset), got %d: %v", len(profiles), profiles)
		}
		p0 := strings.Join(profiles[0], " ")
		p1 := strings.Join(profiles[1], " ")
		p2 := strings.Join(profiles[2], " ")
		p3 := strings.Join(profiles[3], " ")

		if !strings.Contains(p0, "--filter-udp=3478,51820") || !strings.Contains(p0, "--filter-l7=unknown") || strings.Contains(p0, "--ipset=") || strings.Contains(p0, "--hostlist=") {
			t.Fatalf("unexpected profile 0: %s", p0)
		}
		if !strings.Contains(p1, "--filter-tcp=3478,51820") || !strings.Contains(p1, "--filter-l7=unknown") || strings.Contains(p1, "--ipset=") || strings.Contains(p1, "--hostlist=") {
			t.Fatalf("unexpected profile 1: %s", p1)
		}
		if !strings.Contains(p2, "--ipset=/var/run/nadkop/current/zapret-ips.txt") || !strings.Contains(p2, "--filter-udp=1-65535") || !strings.Contains(p2, "--filter-l7=stun,wireguard") {
			t.Fatalf("unexpected ipset UDP L7 profile 2: %s", p2)
		}
		if strings.Contains(p2, "--hostlist=") || strings.Contains(p2, "multidisorder") || strings.Contains(p2, "badseq") {
			t.Fatalf("ipset UDP L7 profile 2 leaked hostlist/TCP flags: %s", p2)
		}
		if !strings.Contains(p3, "--ipset=/var/run/nadkop/current/zapret-ips.txt") || !strings.Contains(p3, "--filter-tcp=80,443") || strings.Contains(p3, "--filter-l7=") {
			t.Fatalf("unexpected legacy ipset profile 3: %s", p3)
		}

		// Verify targeted STUN and WireGuard traffic matches the ipset-scoped profile.
		for _, req := range []TraceRequest{
			{Target: "203.0.113.10", Network: "udp", Port: 3478, Protocol: "stun"},
			{Target: "203.0.113.10", Network: "udp", Port: 51820, Protocol: "wireguard"},
		} {
			res, err := Trace(c, nil, req)
			if err != nil {
				t.Fatal(err)
			}
			if res.RuleIndex != 0 || res.Action != "zapret" {
				t.Fatalf("expected rule 0 zapret for %+v, got %+v", req, res)
			}
			if res.NFQWSProfile == nil || !res.NFQWSProfile.Matched || !strings.Contains(res.NFQWSProfile.Summary, "ipset") || !strings.Contains(res.NFQWSProfile.Summary, "l7:stun,wireguard") {
				t.Fatalf("expected ipset-scoped stun,wireguard match for %+v, got %+v", req, res.NFQWSProfile)
			}
		}

		// Unrelated direct STUN/WireGuard traffic entering via trailing fallback must NOT match the ipset-scoped profile.
		for _, req := range []TraceRequest{
			{Target: "93.184.216.34", Network: "udp", Port: 3478, Protocol: "stun"},
			{Target: "93.184.216.34", Network: "udp", Port: 51820, Protocol: "wireguard"},
		} {
			res, err := Trace(c, nil, req)
			if err != nil {
				t.Fatal(err)
			}
			if res.Action != "zapret" || !strings.HasPrefix(res.Reason, "zapret L7 fallback") {
				t.Fatalf("expected trailing fallback for %+v, got %+v", req, res)
			}
			if res.NFQWSProfile == nil || res.NFQWSProfile.Matched {
				t.Fatalf("unrelated direct traffic %+v must NOT match IP-scoped stun/wireguard profile, got %+v", req, res.NFQWSProfile)
			}
		}
	})
}

func TestMixedDomainAndIPZapretL7SplitsHostlistAndIPSetProfiles(t *testing.T) {
	t.Run("mixed-domain-and-ip-with-unknown-fallback", func(t *testing.T) {
		c := productConfig(t, map[string]any{
			"wanInterface": "eth0",
			"default":      "direct",
			"zapretArgs":   []string{"--filter-tcp=80,443", "--dpi-desync=multidisorder", "--dpi-desync-fooling=badseq"},
			"transparent":  map[string]any{"enabled": true, "interfaces": []string{"br-lan"}},
			"rules": []any{
				map[string]any{
					"name":     "Mixed L7",
					"domains":  []string{"mixed.example"},
					"ips":      []string{"198.51.100.0/24"},
					"zapretL7": []string{"http", "tls", "quic", "discord"},
					"action":   "zapret",
				},
				map[string]any{
					"name":     "Unknown fallback",
					"zapretL7": []string{"unknown"},
					"ports":    []string{"80", "443", "50000-50010"},
					"action":   "zapret",
				},
			},
		})
		a, err := Compile(c, nil)
		if err != nil {
			t.Fatal(err)
		}
		profiles := splitNFQWSProfiles(t, a.Zapret)
		if len(profiles) != 8 {
			t.Fatalf("expected 8 profiles (2 unknown, 4 scoped L7, legacy hostlist, legacy ipset), got %d: %v", len(profiles), profiles)
		}
		for i, prof := range profiles {
			joined := strings.Join(prof, " ")
			if strings.Contains(joined, "--hostlist=") && strings.Contains(joined, "--ipset=") {
				t.Fatalf("profile %d must never AND --hostlist and --ipset together: %s", i, joined)
			}
		}
		p0 := strings.Join(profiles[0], " ")
		p1 := strings.Join(profiles[1], " ")
		p2 := strings.Join(profiles[2], " ")
		p3 := strings.Join(profiles[3], " ")
		p4 := strings.Join(profiles[4], " ")
		p5 := strings.Join(profiles[5], " ")
		p6 := strings.Join(profiles[6], " ")
		p7 := strings.Join(profiles[7], " ")

		if !strings.Contains(p0, "--filter-udp=80,443,50000-50010") || !strings.Contains(p0, "--filter-l7=unknown") || strings.Contains(p0, "--hostlist=") || strings.Contains(p0, "--ipset=") {
			t.Fatalf("unexpected profile 0: %s", p0)
		}
		if !strings.Contains(p1, "--filter-tcp=80,443,50000-50010") || !strings.Contains(p1, "--filter-l7=unknown") || strings.Contains(p1, "--hostlist=") || strings.Contains(p1, "--ipset=") {
			t.Fatalf("unexpected profile 1: %s", p1)
		}
		if !strings.Contains(p2, "--hostlist=/var/run/nadkop/current/zapret-hosts.txt") || !strings.Contains(p2, "--filter-udp=1-65535") || !strings.Contains(p2, "--filter-l7=quic") || strings.Contains(p2, "discord") {
			t.Fatalf("unexpected hostlist UDP L7 profile 2: %s", p2)
		}
		if !strings.Contains(p3, "--ipset=/var/run/nadkop/current/zapret-ips.txt") || !strings.Contains(p3, "--filter-udp=1-65535") || !strings.Contains(p3, "--filter-l7=quic,discord") {
			t.Fatalf("unexpected ipset UDP L7 profile 3: %s", p3)
		}
		for idx, p := range []string{p2, p3} {
			if strings.Contains(p, "multidisorder") || strings.Contains(p, "badseq") {
				t.Fatalf("UDP profile %d leaked TCP flags: %s", idx+2, p)
			}
		}
		if !strings.Contains(p4, "--hostlist=/var/run/nadkop/current/zapret-hosts.txt") || !strings.Contains(p4, "--filter-tcp=1-65535") || !strings.Contains(p4, "--filter-l7=http,tls") || !strings.Contains(p4, "multidisorder") {
			t.Fatalf("unexpected hostlist TCP L7 profile 4: %s", p4)
		}
		if !strings.Contains(p5, "--ipset=/var/run/nadkop/current/zapret-ips.txt") || !strings.Contains(p5, "--filter-tcp=1-65535") || !strings.Contains(p5, "--filter-l7=http,tls") || !strings.Contains(p5, "multidisorder") {
			t.Fatalf("unexpected ipset TCP L7 profile 5: %s", p5)
		}
		if !strings.Contains(p6, "--hostlist=/var/run/nadkop/current/zapret-hosts.txt") || strings.Contains(p6, "--filter-l7=") {
			t.Fatalf("unexpected legacy hostlist profile 6: %s", p6)
		}
		if !strings.Contains(p7, "--ipset=/var/run/nadkop/current/zapret-ips.txt") || strings.Contains(p7, "--filter-l7=") {
			t.Fatalf("unexpected legacy ipset profile 7: %s", p7)
		}

		// Intended mixed rule traffic matches its corresponding scoped L7 profile.
		for _, tc := range []struct {
			req      TraceRequest
			wantPart string
			wantL7   string
		}{
			{TraceRequest{Target: "mixed.example", Network: "tcp", Port: 443, Protocol: "tls"}, "hostlist", "l7:http,tls"},
			{TraceRequest{Target: "mixed.example", Network: "udp", Port: 443, Protocol: "quic"}, "hostlist", "l7:quic"},
			{TraceRequest{Target: "198.51.100.10", Network: "tcp", Port: 443, Protocol: "tls"}, "ipset", "l7:http,tls"},
			{TraceRequest{Target: "198.51.100.10", Network: "udp", Port: 443, Protocol: "quic"}, "ipset", "l7:quic,discord"},
			{TraceRequest{Target: "198.51.100.10", Network: "udp", Port: 50005, Protocol: "discord"}, "ipset", "l7:quic,discord"},
		} {
			res, err := Trace(c, nil, tc.req)
			if err != nil {
				t.Fatal(err)
			}
			if res.RuleIndex != 0 || res.Action != "zapret" {
				t.Fatalf("expected rule 0 zapret for %+v, got %+v", tc.req, res)
			}
			if res.NFQWSProfile == nil || !res.NFQWSProfile.Matched || !strings.Contains(res.NFQWSProfile.Summary, tc.wantPart) || !strings.Contains(res.NFQWSProfile.Summary, tc.wantL7) {
				t.Fatalf("expected %s %s match for %+v, got %+v", tc.wantPart, tc.wantL7, tc.req, res.NFQWSProfile)
			}
		}

		// Unrelated direct traffic entering via trailing fallback must NOT match either scoped profile.
		for _, req := range []TraceRequest{
			{Target: "unrelated.example", Network: "tcp", Port: 443, Protocol: "tls"},
			{Target: "unrelated.example", Network: "udp", Port: 443, Protocol: "quic"},
			{Target: "93.184.216.34", Network: "tcp", Port: 443, Protocol: "tls"},
			{Target: "93.184.216.34", Network: "udp", Port: 443, Protocol: "quic"},
			{Target: "93.184.216.34", Network: "udp", Port: 50005, Protocol: "discord"},
		} {
			res, err := Trace(c, nil, req)
			if err != nil {
				t.Fatal(err)
			}
			if res.Action != "zapret" || !strings.HasPrefix(res.Reason, "zapret L7 fallback") {
				t.Fatalf("expected trailing fallback for %+v, got %+v", req, res)
			}
			if res.NFQWSProfile == nil || res.NFQWSProfile.Matched {
				t.Fatalf("unrelated direct traffic %+v must NOT match mixed L7 profile, got %+v", req, res.NFQWSProfile)
			}
		}
	})

	t.Run("mixed-set-unknown-only", func(t *testing.T) {
		geoDir := geoFixture(t)
		c := productConfig(t, map[string]any{
			"wanInterface": "eth0",
			"default":      "direct",
			"zapretArgs":   []string{"--filter-tcp=80,443", "--dpi-desync=fake"},
			"rules": []any{
				map[string]any{"sets": []string{"mixed:service"}, "zapretL7": []string{"unknown"}, "action": "zapret"},
			},
		})
		a, err := CompileWithAssets(c, nil, geoDir, filepath.Join(t.TempDir(), "missing"))
		if err != nil {
			t.Fatal(err)
		}
		profiles := splitNFQWSProfiles(t, a.Zapret)
		if len(profiles) != 4 {
			t.Fatalf("expected 4 profiles (ipset udp unknown, ipset tcp unknown, legacy hostlist, legacy ipset), got %d: %v", len(profiles), profiles)
		}
		p0 := strings.Join(profiles[0], " ")
		p1 := strings.Join(profiles[1], " ")
		if !strings.Contains(p0, "--ipset=/var/run/nadkop/current/zapret-ips.txt") || !strings.Contains(p0, "--filter-udp=1-65535") || !strings.Contains(p0, "--filter-l7=unknown") || strings.Contains(p0, "--hostlist=") {
			t.Fatalf("unexpected profile 0: %s", p0)
		}
		if !strings.Contains(p1, "--ipset=/var/run/nadkop/current/zapret-ips.txt") || !strings.Contains(p1, "--filter-tcp=1-65535") || !strings.Contains(p1, "--filter-l7=unknown") || strings.Contains(p1, "--hostlist=") {
			t.Fatalf("unexpected profile 1: %s", p1)
		}
		doc := decodeXrayRouting(t, a.Xray)
		for _, r := range doc.Routing.Rules {
			if r.OutboundTag == "__nadkop:zapret" && len(r.Domain) == 0 && len(r.IP) == 0 {
				t.Fatalf("mixed set with unknown must not emit trailing fallback: %+v", r)
			}
		}
	})
}
