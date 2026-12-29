package core

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestRuleL4L7SchemaValidationAndNormalization(t *testing.T) {
	// Valid normalization: network whitespace/order, ports dedupe/range, zapretL7 allowlist.
	raw := `{
		"wanInterface": "eth0",
		"zapretArgs": ["--filter-tcp=80,443", "--dpi-desync=multidisorder"],
		"zapretUdpArgs": ["--dpi-desync=fake", "--dpi-desync-repeats=4", "--dpi-desync-ttl=3"],
		"rules": [
			{
				"domains": ["example.com"],
				"network": " UDP , tcp ",
				"ports": ["443", "19294-19344", "443", "50000-65535", "80-80"],
				"zapretL7": ["QUIC", "discord", "quic"],
				"action": "zapret"
			},
			{
				"network": "udp",
				"ports": ["50000-65535"],
				"action": "direct"
			},
			{
				"zapretL7": ["discord"],
				"action": "zapret"
			},
			{
				"domains": ["keep.test"],
				"zapretL7": ["invalid-but-dormant"],
				"action": "direct"
			}
		]
	}`
	c, err := ReadConfig(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	r0 := c.Rules[0]
	if r0.Network != "tcp,udp" {
		t.Fatalf("network = %q, want tcp,udp", r0.Network)
	}
	wantPorts := "443,19294-19344,50000-65535,80"
	if got := strings.Join(r0.Ports, ","); got != wantPorts {
		t.Fatalf("ports = %q, want %q", got, wantPorts)
	}
	if got := strings.Join(r0.ZapretL7, ","); got != "quic,discord" {
		t.Fatalf("zapretL7 = %q, want quic,discord", got)
	}
	// Dormant zapretL7 preserved when action != zapret, cleared by Active().
	if len(c.Rules[3].ZapretL7) != 1 || c.Rules[3].ZapretL7[0] != "invalid-but-dormant" {
		t.Fatalf("dormant zapretL7 lost: %+v", c.Rules[3].ZapretL7)
	}
	if len(c.Rules[3].Active().ZapretL7) != 0 {
		t.Fatalf("dormant zapretL7 leaked into Active(): %+v", c.Rules[3].Active().ZapretL7)
	}

	// Pure-UDP zapret rule works without zapretArgs (built-in clean UDP default).
	udpOnly := `{"wanInterface":"eth0","rules":[{"zapretL7":["discord"],"ports":["50000-65535"],"action":"zapret"}]}`
	if _, err := ReadConfig(strings.NewReader(udpOnly)); err != nil {
		t.Fatalf("UDP-only zapret rule should not require zapretArgs: %v", err)
	}

	// Invalid cases rejected.
	invalid := []struct {
		name string
		json string
	}{
		{"empty-no-transport", `{"rules":[{"action":"direct"}]}`},
		{"bad-network", `{"rules":[{"network":"icmp","action":"direct"}]}`},
		{"trailing-comma-network", `{"rules":[{"network":"tcp,","action":"direct"}]}`},
		{"port-zero", `{"rules":[{"ports":["0"],"action":"direct"}]}`},
		{"port-65536", `{"rules":[{"ports":["65536"],"action":"direct"}]}`},
		{"port-leading-zero", `{"rules":[{"ports":["0443"],"action":"direct"}]}`},
		{"port-reversed-range", `{"rules":[{"ports":["500-400"],"action":"direct"}]}`},
		{"bad-l7-proto", `{"wanInterface":"eth0","zapretArgs":["--dpi-desync=fake"],"rules":[{"zapretL7":["bittorrent"],"action":"zapret"}]}`},
		{"l7-network-mismatch", `{"wanInterface":"eth0","zapretArgs":["--dpi-desync=fake"],"rules":[{"network":"tcp","zapretL7":["discord"],"action":"zapret"}]}`},
		{"dormant-l7-only-non-zapret", `{"rules":[{"zapretL7":["discord"],"action":"direct"}]}`},
		{"tcp-desync-in-udp-args", `{"wanInterface":"eth0","zapretArgs":["--dpi-desync=fake"],"zapretUdpArgs":["--dpi-desync=multidisorder"],"rules":[{"zapretL7":["discord"],"action":"zapret"}]}`},
		{"tcp-fooling-in-udp-args", `{"wanInterface":"eth0","zapretArgs":["--dpi-desync=fake"],"zapretUdpArgs":["--dpi-desync=fake","--dpi-desync-fooling=badseq"],"rules":[{"zapretL7":["discord"],"action":"zapret"}]}`},
		{"md5sig-in-udp-args", `{"wanInterface":"eth0","zapretArgs":["--dpi-desync=fake"],"zapretUdpArgs":["--dpi-desync=fake","--dpi-desync-fooling=md5sig"],"rules":[{"zapretL7":["discord"],"action":"zapret"}]}`},
		{"filter-in-udp-args", `{"wanInterface":"eth0","zapretArgs":["--dpi-desync=fake"],"zapretUdpArgs":["--filter-udp=443"],"rules":[{"zapretL7":["discord"],"action":"zapret"}]}`},
		{"fwmark-in-udp-args", `{"wanInterface":"eth0","zapretArgs":["--dpi-desync=fake"],"zapretUdpArgs":["--dpi-desync-fwmark=0x1"],"rules":[{"zapretL7":["discord"],"action":"zapret"}]}`},
		{"tcp-l4-zapret-missing-args", `{"wanInterface":"eth0","rules":[{"network":"tcp","ports":["443"],"action":"zapret"}]}`},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ReadConfig(strings.NewReader(tc.json)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestRuleConditionsTransportNilMeansActiveAndPreservesInactive(t *testing.T) {
	// Legacy saved conditions omitting transport must keep transport active.
	raw := `{"rules":[{"conditions":{"domains":true,"ips":false,"sets":false},"domains":["a.test"],"network":"udp","ports":["443"],"action":"direct"}]}`
	c, err := ReadConfig(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if c.Rules[0].Conditions.Transport != nil || !c.Rules[0].Conditions.TransportEnabled() {
		t.Fatalf("expected nil/active transport: %+v", c.Rules[0].Conditions)
	}
	if c.Rules[0].Active().Network != "udp" || strings.Join(c.Rules[0].Active().Ports, ",") != "443" {
		t.Fatalf("transport dropped on upgrade: %+v", c.Rules[0].Active())
	}

	// Explicit transport:false keeps invalid draft fields intact without compiling them.
	disabled := `{"rules":[{"conditions":{"domains":true,"ips":false,"sets":false,"transport":false},"domains":["a.test"],"network":"bogus","ports":["99999"],"zapretL7":["nope"],"action":"direct"}]}`
	c2, err := ReadConfig(strings.NewReader(disabled))
	if err != nil {
		t.Fatalf("disabled transport should not fail validation: %v", err)
	}
	if c2.Rules[0].Network != "bogus" || c2.Rules[0].Ports[0] != "99999" || c2.Rules[0].ZapretL7[0] != "nope" {
		t.Fatalf("inactive transport draft erased: %+v", c2.Rules[0])
	}
	a, err := Compile(c2, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"bogus", "99999", "nope"} {
		if bytes.Contains(a.Xray, []byte(s)) {
			t.Fatalf("inactive transport leaked into xray.json: %s", s)
		}
	}

	// Re-enabling transport with invalid values fails validation.
	tr := true
	c2.Rules[0].Conditions.Transport = &tr
	encoded, _ := json.Marshal(c2)
	if _, err := ReadConfig(bytes.NewReader(encoded)); err == nil {
		t.Fatal("reactivated invalid transport accepted")
	}

	// Empty domains/ips/sets with transport:false fails.
	empty := `{"rules":[{"conditions":{"domains":false,"ips":false,"sets":false,"transport":false},"network":"udp","ports":["443"],"action":"direct"}]}`
	if _, err := ReadConfig(strings.NewReader(empty)); err == nil {
		t.Fatal("rule with all conditions disabled accepted")
	}
}

func TestDomainsAndIPsSplitCopiesL4ToBothXrayRules(t *testing.T) {
	c := productConfig(t, map[string]any{
		"rules": []any{
			map[string]any{
				"domains": []string{"example.com"},
				"ips":     []string{"203.0.113.10"},
				"network": "tcp,udp",
				"ports":   []string{"443", "8443"},
				"action":  "direct",
			},
		},
	})
	a, err := Compile(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	var xray struct {
		Routing struct {
			Rules []struct {
				Domain      []string `json:"domain"`
				IP          []string `json:"ip"`
				Network     string   `json:"network"`
				Port        string   `json:"port"`
				OutboundTag string   `json:"outboundTag"`
			} `json:"rules"`
		} `json:"routing"`
	}
	if err := json.Unmarshal(a.Xray, &xray); err != nil {
		t.Fatal(err)
	}
	if len(xray.Routing.Rules) != 2 {
		t.Fatalf("expected 2 split rules, got %d: %s", len(xray.Routing.Rules), string(a.Xray))
	}
	for i, r := range xray.Routing.Rules {
		if r.Network != "tcp,udp" || r.Port != "443,8443" {
			t.Fatalf("split rule %d missing L4 fields: %+v", i, r)
		}
	}
	if len(xray.Routing.Rules[0].Domain) != 1 || len(xray.Routing.Rules[1].IP) != 1 {
		t.Fatalf("unexpected split contents: %+v", xray.Routing.Rules)
	}
}

func TestFenceBasedIPOnDemandHoisting(t *testing.T) {
	nodes, err := ParseSubscription("provider", []byte(`[
		{"tag":"exit-a","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":2080}]}}
	]`))
	if err != nil {
		t.Fatal(err)
	}

	type xrayRule struct {
		InboundTag  []string `json:"inboundTag"`
		Domain      []string `json:"domain"`
		IP          []string `json:"ip"`
		Network     string   `json:"network"`
		Port        string   `json:"port"`
		OutboundTag string   `json:"outboundTag"`
	}
	sig := func(r xrayRule) string {
		kind := "L"
		if len(r.Domain) > 0 {
			kind = "D"
		} else if len(r.IP) > 0 {
			kind = "I"
		}
		extra := ""
		if r.Network != "" {
			extra += ":" + r.Network
		}
		if r.Port != "" {
			extra += ":" + r.Port
		}
		return kind + "(" + r.OutboundTag + extra + ")"
	}

	cases := []struct {
		name        string
		rules       []any
		wantStrat   string
		wantSeq     []string
		wantRisk    bool
		wantBarrier int
	}{
		{
			name: "pure-l4-only-does-not-trigger-ipondemand",
			rules: []any{
				map[string]any{"network": "udp", "ports": []string{"50000-65535"}, "action": "zapret"},
				map[string]any{"domains": []string{"example.com"}, "action": "proxy", "node": "provider/exit-a"},
			},
			wantStrat: "AsIs",
			wantSeq:   []string{"L(__nadkop:zapret:udp:50000-65535)", "D(provider/exit-a)"},
			wantRisk:  false,
		},
		{
			name: "barrier-prevents-hoisting-and-emits-risk",
			rules: []any{
				map[string]any{"ips": []string{"203.0.113.0/24"}, "action": "direct"},
				map[string]any{"network": "udp", "ports": []string{"443"}, "action": "block"},
				map[string]any{"domains": []string{"googleapis.com"}, "action": "proxy", "node": "provider/exit-a"},
			},
			wantStrat:   "IPOnDemand",
			wantSeq:     []string{"I(direct)", "L(block:udp:443)", "D(provider/exit-a)"},
			wantRisk:    true,
			wantBarrier: 2,
		},
		{
			name: "hoists-within-each-segment-never-across-barrier",
			rules: []any{
				map[string]any{"ips": []string{"192.0.2.0/24"}, "action": "direct"},
				map[string]any{"domains": []string{"seg1.example"}, "action": "proxy", "node": "provider/exit-a"},
				map[string]any{"network": "udp", "ports": []string{"50000-65535"}, "action": "zapret"},
				map[string]any{"ips": []string{"198.51.100.0/24"}, "action": "block"},
				map[string]any{"domains": []string{"seg2.example"}, "network": "tcp", "ports": []string{"443"}, "action": "proxy", "node": "provider/exit-a"},
			},
			wantStrat: "IPOnDemand",
			wantSeq: []string{
				"D(provider/exit-a)",
				"I(direct)",
				"L(__nadkop:zapret:udp:50000-65535)",
				"D(provider/exit-a:tcp:443)",
				"I(block)",
			},
			wantRisk:    true,
			wantBarrier: 3,
		},
		{
			name: "barrier-before-ip-does-not-trigger-risk",
			rules: []any{
				map[string]any{"network": "udp", "ports": []string{"50000-65535"}, "action": "zapret"},
				map[string]any{"ips": []string{"203.0.113.0/24"}, "action": "direct"},
				map[string]any{"domains": []string{"after.example"}, "action": "proxy", "node": "provider/exit-a"},
			},
			wantStrat: "IPOnDemand",
			wantSeq:   []string{"L(__nadkop:zapret:udp:50000-65535)", "D(provider/exit-a)", "I(direct)"},
			wantRisk:  false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := productConfig(t, map[string]any{
				"wanInterface": "eth0",
				"zapretArgs":   []string{"--filter-tcp=80,443", "--dpi-desync=fake"},
				"transparent":  map[string]any{"enabled": true, "interfaces": []string{"br-lan"}},
				"rules":        tc.rules,
			})
			a, err := Compile(c, nodes)
			if err != nil {
				t.Fatal(err)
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
				gotSeq = append(gotSeq, sig(r))
			}
			if strings.Join(gotSeq, ",") != strings.Join(tc.wantSeq, ",") {
				t.Fatalf("got seq %v, want %v", gotSeq, tc.wantSeq)
			}
			var rt RuntimeSettings
			if err := json.Unmarshal(a.Runtime, &rt); err != nil {
				t.Fatal(err)
			}
			if tc.wantRisk {
				if rt.IPOnDemandRisk == nil || rt.IPOnDemandRisk.BarrierRule != tc.wantBarrier {
					t.Fatalf("got risk %+v, want barrier %d", rt.IPOnDemandRisk, tc.wantBarrier)
				}
				msg := rt.IPOnDemandRisk.Warning(rt.Transparent)
				if !strings.Contains(msg, "L4 barrier") {
					t.Fatalf("warning did not mention L4 barrier: %q", msg)
				}
			} else if rt.IPOnDemandRisk != nil {
				t.Fatalf("unexpected risk: %+v", rt.IPOnDemandRisk)
			}
		})
	}
}

func TestNFQWSProfileOrderAndUDPNoTCPLeak(t *testing.T) {
	c := productConfig(t, map[string]any{
		"wanInterface": "eth0",
		"zapretArgs":   []string{"--filter-tcp=80,443", "--dpi-desync=multidisorder", "--dpi-desync-fooling=badseq,md5sig"},
		"transparent":  map[string]any{"enabled": true, "interfaces": []string{"br-lan"}},
		"rules": []any{
			map[string]any{"network": "udp", "ports": []string{"19294-19344"}, "action": "zapret"},
			map[string]any{"ips": []string{"198.51.100.1"}, "action": "zapret"},
			map[string]any{"domains": []string{"example.org"}, "action": "zapret"},
			map[string]any{"zapretL7": []string{"discord"}, "ports": []string{"50000-65535"}, "action": "zapret"},
		},
	})
	a, err := Compile(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	var args []string
	if err := json.Unmarshal(a.Zapret, &args); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	// Split profiles after global options.
	body := args[3:]
	var profiles [][]string
	var cur []string
	for _, tok := range body {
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
	if len(profiles) != 4 {
		t.Fatalf("expected 4 profiles, got %d: %s", len(profiles), joined)
	}
	p0 := strings.Join(profiles[0], " ")
	p1 := strings.Join(profiles[1], " ")
	p2 := strings.Join(profiles[2], " ")
	p3 := strings.Join(profiles[3], " ")
	// Exact order: 1) L7, 2) --hostlist, 3) --ipset, 4) L4-only.
	if !strings.Contains(p0, "--filter-l7=discord") || strings.Contains(p0, "--hostlist=") || strings.Contains(p0, "--ipset=") {
		t.Fatalf("profile 0 must be L7 without hostlist/ipset: %s", p0)
	}
	if !strings.Contains(p1, "--hostlist=/var/run/nadkop/current/zapret-hosts.txt") || !strings.Contains(p1, "multidisorder") {
		t.Fatalf("profile 1 must be hostlist with zapretArgs: %s", p1)
	}
	if !strings.Contains(p2, "--ipset=/var/run/nadkop/current/zapret-ips.txt") || !strings.Contains(p2, "multidisorder") {
		t.Fatalf("profile 2 must be ipset with zapretArgs: %s", p2)
	}
	if !strings.Contains(p3, "--filter-udp=19294-19344") || strings.Contains(p3, "--hostlist=") || strings.Contains(p3, "--ipset=") || strings.Contains(p3, "--filter-l7=") {
		t.Fatalf("profile 3 must be L4-only without hostlist/ipset/l7: %s", p3)
	}
	// UDP profiles must use clean default UDP desync and NEVER leak TCP flags.
	for idx, p := range []string{p0, p3} {
		if !strings.Contains(p, "--dpi-desync=fake") || !strings.Contains(p, "--dpi-desync-repeats=6") {
			t.Fatalf("UDP profile %d missing clean default desync: %s", idx, p)
		}
		for _, forbidden := range []string{"multidisorder", "multisplit", "badseq", "md5sig"} {
			if strings.Contains(p, forbidden) {
				t.Fatalf("UDP profile %d leaked TCP flag %q: %s", idx, forbidden, p)
			}
		}
	}
	// Runtime Zapret flag is true.
	var rt RuntimeSettings
	if err := json.Unmarshal(a.Runtime, &rt); err != nil || !rt.Zapret {
		t.Fatalf("expected runtime zapret=true, got %+v err=%v", rt, err)
	}
	// Transparent postrouting isolates with 0x70000000 == 0x10000000 and unions UDP ports.
	nft := string(a.NFT)
	if !strings.Contains(nft, `oifname "eth0" meta mark & 0x70000000 == 0x10000000 tcp dport { 80, 443 } ct original packets 1-10 counter queue num 200 bypass comment "nadkop:nfqws_queue"`) {
		t.Fatalf("missing transparent TCP isolated queue rule:\n%s", nft)
	}
	if !strings.Contains(nft, `oifname "eth0" meta mark & 0x70000000 == 0x10000000 udp dport { 19294-19344, 50000-65535 } ct original packets 1-10 counter queue num 200 bypass comment "nadkop:nfqws_queue"`) {
		t.Fatalf("missing transparent UDP union isolated queue rule:\n%s", nft)
	}
	if strings.Contains(nft, "0x60000000") {
		t.Fatalf("transparent mode must not emit 0x60000000 rule:\n%s", nft)
	}
}

func TestPostroutingIsolationSOCKSOnlyVsTransparent(t *testing.T) {
	// SOCKS-only with both legacy hostlist AND pure-L4/L7 rules.
	c := productConfig(t, map[string]any{
		"wanInterface": "eth0",
		"zapretArgs":   []string{"--filter-tcp=80,443", "--filter-udp=443", "--dpi-desync=fake"},
		"transparent":  map[string]any{"enabled": false},
		"rules": []any{
			map[string]any{"domains": []string{"example.org"}, "action": "zapret"},
			map[string]any{"zapretL7": []string{"discord"}, "ports": []string{"443", "50000-65535"}, "action": "zapret"},
		},
	})
	a, err := Compile(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	nft := string(a.NFT)
	if !strings.Contains(nft, `oifname "eth0" meta mark & 0x60000000 == 0 tcp dport { 80, 443 } ct original packets 1-10 counter queue num 200 bypass comment "nadkop:nfqws_queue"`) {
		t.Fatalf("SOCKS-only missing legacy TCP rule:\n%s", nft)
	}
	if !strings.Contains(nft, `oifname "eth0" meta mark & 0x60000000 == 0 udp dport { 443 } ct original packets 1-10 counter queue num 200 bypass comment "nadkop:nfqws_queue"`) {
		t.Fatalf("SOCKS-only missing legacy UDP rule:\n%s", nft)
	}
	// Port 443 is already covered by legacy UDP 443, so pure-L4/L7 profile rule only adds 50000-65535 with 0x70000000 == 0x10000000.
	if !strings.Contains(nft, `oifname "eth0" meta mark & 0x70000000 == 0x10000000 udp dport { 50000-65535 } ct original packets 1-10 counter queue num 200 bypass comment "nadkop:nfqws_queue"`) {
		t.Fatalf("SOCKS-only missing isolated L4/L7 UDP rule:\n%s", nft)
	}

	// SOCKS-only with ONLY pure-L4/L7 rule: NO 0x60000000 rule at all!
	pureOnly := productConfig(t, map[string]any{
		"wanInterface": "eth0",
		"transparent":  map[string]any{"enabled": false},
		"rules": []any{
			map[string]any{"zapretL7": []string{"discord"}, "ports": []string{"50000-65535"}, "action": "zapret"},
		},
	})
	a2, err := Compile(pureOnly, nil)
	if err != nil {
		t.Fatal(err)
	}
	nft2 := string(a2.NFT)
	if strings.Contains(nft2, "0x60000000") {
		t.Fatalf("pure L4/L7 SOCKS-only must not emit 0x60000000 rule:\n%s", nft2)
	}
	if !strings.Contains(nft2, `oifname "eth0" meta mark & 0x70000000 == 0x10000000 udp dport { 50000-65535 } ct original packets 1-10 counter queue num 200 bypass comment "nadkop:nfqws_queue"`) {
		t.Fatalf("pure L4/L7 SOCKS-only missing isolated rule:\n%s", nft2)
	}
	var rt RuntimeSettings
	if err := json.Unmarshal(a2.Runtime, &rt); err != nil || !rt.Zapret {
		t.Fatalf("pure L4/L7 runtime zapret must be true: %+v err=%v", rt, err)
	}
	if len(a2.Hosts) != 0 || len(a2.IPs) != 0 {
		t.Fatalf("pure L4/L7 must leave hosts/ips empty")
	}
}

func TestZapretL7UnknownSplitCustomUDPArgsAndBarrierBounds(t *testing.T) {
	c := productConfig(t, map[string]any{
		"wanInterface":  "eth0",
		"zapretArgs":    []string{"--filter-tcp=80,443", "--dpi-desync=multidisorder", "--dpi-desync-fooling=badseq"},
		"zapretUdpArgs": []string{"--dpi-desync=fake", "--dpi-desync-repeats=9"},
		"transparent":   map[string]any{"enabled": true, "interfaces": []string{"br-lan"}},
		"rules": []any{
			map[string]any{"zapretL7": []string{"unknown"}, "ports": []string{"4000-4010"}, "action": "zapret"},
		},
	})
	a, err := Compile(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	var args []string
	if err := json.Unmarshal(a.Zapret, &args); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	parts := strings.Split(joined, "--new")
	if len(parts) != 2 {
		t.Fatalf("expected 2 profiles (UDP and TCP) for unknown L7, got %d: %s", len(parts), joined)
	}
	udpProf, tcpProf := parts[0], parts[1]
	if !strings.Contains(udpProf, "--filter-udp=4000-4010") || !strings.Contains(udpProf, "--filter-l7=unknown") || !strings.Contains(udpProf, "--dpi-desync-repeats=9") {
		t.Fatalf("UDP unknown profile missing expected args: %s", udpProf)
	}
	if strings.Contains(udpProf, "multidisorder") || strings.Contains(udpProf, "badseq") {
		t.Fatalf("UDP unknown profile leaked TCP flags: %s", udpProf)
	}
	if !strings.Contains(tcpProf, "--filter-tcp=4000-4010") || !strings.Contains(tcpProf, "--filter-l7=unknown") || !strings.Contains(tcpProf, "multidisorder") {
		t.Fatalf("TCP unknown profile missing expected args: %s", tcpProf)
	}

	// BarrierRule defensive boundary checks.
	for _, r := range []*IPOnDemandRisk{
		{IPRule: 1, IPAction: "direct", ProxyRule: 3, BarrierRule: 1},
		{IPRule: 1, IPAction: "direct", ProxyRule: 3, BarrierRule: 3},
		{IPRule: 1, IPAction: "direct", ProxyRule: 3, BarrierRule: -1},
	} {
		if got := r.Warning(TransparentSettings{Enabled: true}); got != "" {
			t.Fatalf("expected empty warning for invalid BarrierRule %+v, got %q", r, got)
		}
	}
	valid := &IPOnDemandRisk{IPRule: 1, IPAction: "direct", ProxyRule: 3, BarrierRule: 2}
	if got := valid.Warning(TransparentSettings{Enabled: true, DNSUpstream: "127.0.0.1"}); !strings.Contains(got, "barrier rule 2") || !strings.Contains(got, "L4 barrier") {
		t.Fatalf("unexpected barrier warning: %q", got)
	}
}
