package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func productConfig(t *testing.T, fields map[string]any) Config {
	t.Helper()
	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ReadConfig(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestProductNetworkConfigurationBoundary(t *testing.T) {
	cases := []struct {
		name  string
		value any
		valid bool
	}{
		{"disabled", map[string]any{"enabled": false}, true},
		{"defaults", map[string]any{"enabled": true, "interfaces": []string{"br-lan"}}, true},
		{"dual-stack", map[string]any{"enabled": true, "interfaces": []string{"br-lan", "guest"}, "ipv6": true, "dnsUpstream": "::1"}, true},
		{"bypass", map[string]any{"enabled": true, "interfaces": []string{"br-lan"}, "bypass": []string{"192.0.2.3/24", "2001:db8::1/32"}}, true},
		{"missing-device", map[string]any{"enabled": true}, false},
		{"loopback", map[string]any{"enabled": true, "interfaces": []string{"lo"}}, false},
		{"wan", map[string]any{"enabled": true, "interfaces": []string{"eth0"}}, false},
		{"duplicate-device", map[string]any{"enabled": true, "interfaces": []string{"br-lan", "br-lan"}}, false},
		{"invalid-device", map[string]any{"enabled": true, "interfaces": []string{"br-lan\";flush ruleset"}}, false},
		{"long-device", map[string]any{"enabled": true, "interfaces": []string{strings.Repeat("a", 16)}}, false},
		{"too-many-devices", map[string]any{"enabled": true, "interfaces": strings.Fields(strings.Repeat("lan ", 17))}, false},
		{"dns-same-port", map[string]any{"enabled": true, "interfaces": []string{"br-lan"}, "port": 1053}, false},
		{"socks-same-port", map[string]any{"enabled": true, "interfaces": []string{"br-lan"}, "port": 1080}, false},
		{"reserved-api", map[string]any{"enabled": true, "interfaces": []string{"br-lan"}, "port": 61080}, false},
		{"reserved-probe", map[string]any{"enabled": true, "interfaces": []string{"br-lan"}, "dnsPort": 61081}, false},
		{"privileged-port", map[string]any{"enabled": true, "interfaces": []string{"br-lan"}, "port": 53}, false},
		{"overflow-port", map[string]any{"enabled": true, "interfaces": []string{"br-lan"}, "port": 65536}, false},
		{"negative-port", map[string]any{"enabled": true, "interfaces": []string{"br-lan"}, "dnsPort": -1}, false},
		{"upstream-domain", map[string]any{"enabled": true, "interfaces": []string{"br-lan"}, "dnsUpstream": "dns.example"}, false},
		{"upstream-port", map[string]any{"enabled": true, "interfaces": []string{"br-lan"}, "dnsUpstream": "1.1.1.1:53"}, false},
		{"upstream-multicast", map[string]any{"enabled": true, "interfaces": []string{"br-lan"}, "dnsUpstream": "224.0.0.1"}, false},
		{"upstream-unspecified", map[string]any{"enabled": true, "interfaces": []string{"br-lan"}, "dnsUpstream": "0.0.0.0"}, false},
		{"upstream-fake", map[string]any{"enabled": true, "interfaces": []string{"br-lan"}, "dnsUpstream": "198.18.0.1"}, false},
		{"upstream-v6-fake", map[string]any{"enabled": true, "interfaces": []string{"br-lan"}, "ipv6": true, "dnsUpstream": "fc00::1"}, false},
		{"v6-upstream-with-v4", map[string]any{"enabled": true, "interfaces": []string{"br-lan"}, "dnsUpstream": "::1"}, false},
		{"bypass-injection", map[string]any{"enabled": true, "interfaces": []string{"br-lan"}, "bypass": []string{"1.1.1.1; flush ruleset"}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(map[string]any{"wanInterface": "eth0", "transparent": tc.value})
			c, err := ReadConfig(bytes.NewReader(raw))
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v: %v", tc.valid, err)
			}
			if err == nil && c.Transparent.Enabled && c.Transparent.Port == 0 {
				t.Fatal("missing defaults")
			}
		})
	}
	for _, interval := range []int{-1, 0, 1, 6, 168, 169} {
		t.Run(fmt.Sprintf("interval-%d", interval), func(t *testing.T) {
			_, err := ReadConfig(strings.NewReader(fmt.Sprintf(`{"updateIntervalHours":%d}`, interval)))
			if (err == nil) != (interval >= 0 && interval <= 168) {
				t.Fatal(err)
			}
		})
	}
	for _, raw := range []string{"null", "[]", "true", `{"socksPort":1.5}`, `{"unknown":true}`, `{} {}`, strings.Repeat(" ", maxSubscription+1)} {
		if _, err := ReadConfig(strings.NewReader(raw)); err == nil {
			t.Fatal("accepted invalid object")
		}
	}
}

func TestProductOrderedRulesAndZapretIsolation(t *testing.T) {
	c := productConfig(t, map[string]any{"wanInterface": "eth0", "zapretArgs": []string{"--filter-tcp=80,443", "--dpi-desync=fake"}, "rules": []any{
		map[string]any{"domains": []string{"private.example.org"}, "ips": []string{"203.0.113.0/24"}, "action": "direct"},
		map[string]any{"domains": []string{"example.org"}, "action": "zapret"},
		map[string]any{"domains": []string{"example.org"}, "action": "block"},
	}})
	a, err := Compile(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	var x struct {
		Outbounds []Node
		Routing   struct {
			DomainStrategy string
			Rules          []struct {
				Domain      []string
				IP          []string
				OutboundTag string
			}
		}
	}
	if err = json.Unmarshal(a.Xray, &x); err != nil {
		t.Fatal(err)
	}
	if x.Routing.DomainStrategy != "IPOnDemand" || len(x.Routing.Rules) != 4 {
		t.Fatal(string(a.Xray))
	}
	want := []string{"direct", "direct", "__nadkop:zapret", "block"}
	for i, r := range x.Routing.Rules {
		if r.OutboundTag != want[i] || len(r.Domain) > 0 && len(r.IP) > 0 {
			t.Fatal("first-match / OR contract violated", string(a.Xray))
		}
	}
	for _, n := range x.Outbounds {
		if n.Protocol == "freedom" {
			var stream struct{ Sockopt struct{ Mark uint32 } }
			json.Unmarshal(n.StreamSettings, &stream)
			expected := uint32(BypassZapretMark)
			if n.Tag == "__nadkop:zapret" {
				expected = ZapretMark
			}
			if stream.Sockopt.Mark != expected {
				t.Fatal(n.Tag, stream)
			}
		}
	}
	if !strings.Contains(string(a.NFT), "meta mark & 0x60000000 == 0") {
		t.Fatal("Zapret can capture bypass/recursive packets")
	}
}

func TestProductTransparentDNSAndFirewallContract(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		t.Run(fmt.Sprint(v6), func(t *testing.T) {
			c := productConfig(t, map[string]any{"transparent": map[string]any{"enabled": true, "interfaces": []string{"br-lan", "guest"}, "ipv6": v6, "bypass": []string{"203.0.113.0/24"}}, "default": "block"})
			a, err := Compile(c, nil)
			if err != nil {
				t.Fatal(err)
			}
			var x map[string]any
			if err = json.Unmarshal(a.Xray, &x); err != nil {
				t.Fatal(err)
			}
			if len(x["inbounds"].([]any)) != 3 {
				t.Fatal("missing listeners")
			}
			routing := x["routing"].(map[string]any)["rules"].([]any)
			if routing[0].(map[string]any)["outboundTag"] != "__nadkop:dns" || routing[1].(map[string]any)["outboundTag"] != "direct" {
				t.Fatal("DNS is subject to ordinary default block")
			}
			if len(x["fakedns"].([]any)) != map[bool]int{false: 1, true: 2}[v6] {
				t.Fatal("wrong fake pools")
			}
			nft := string(a.NFT)
			setV4 := strings.Index(nft, "set bypass_v4 {")
			dns := strings.Index(nft, "th dport 53 tproxy")
			local := strings.Index(nft, "fib daddr type local return")
			fake := strings.Index(nft, "ip daddr 198.18.0.0/15")
			bypass := strings.Index(nft, "ip daddr { 0.0.0.0/8")
			custom := strings.Index(nft, "ip daddr @bypass_v4 return")
			dotReturn := strings.Index(nft, `meta l4proto { tcp, udp } th dport 853 counter return comment "nadkop:dot_return"`)
			catchAllTCP := strings.Index(nft, `meta l4proto tcp tproxy to :12345 meta mark set meta mark | 0x10000 counter accept comment "nadkop:tproxy_tcp"`)
			catchAllUDP := strings.Index(nft, `meta l4proto udp tproxy to :12345 meta mark set meta mark | 0x10000 counter accept comment "nadkop:tproxy_udp"`)
			if setV4 < 0 || dns < 0 || local < dns || fake < local || bypass < fake || custom < bypass || dotReturn < custom || catchAllTCP < dotReturn || catchAllUDP < catchAllTCP {
				t.Fatal("DNS/FakeDNS/bypass/DoT order", nft)
			}
			if !strings.Contains(nft, `th dport 53 tproxy to :1053 meta mark set meta mark | 0x10000 counter accept comment "nadkop:dns_intercept"`) {
				t.Fatalf("missing dns_intercept counter/comment:\n%s", nft)
			}
			if strings.Contains(nft, "set bypass_v6") || strings.Contains(nft, "@bypass_v6") {
				t.Fatalf("empty bypass_v6 set should be omitted:\n%s", nft)
			}
			if !strings.Contains(nft, "elements = { 203.0.113.0/24 }") {
				t.Fatalf("bypass_v4 set missing element:\n%s", nft)
			}
			if !strings.Contains(nft, `iifname != { "br-lan", "guest" } return`) || !strings.Contains(nft, "input_guard") || strings.Contains(nft, "hook output") {
				t.Fatal("LAN isolation violated", nft)
			}
			for _, want := range []string{
				"chain forward_guard {",
				"type filter hook forward priority -10; policy accept;",
				`meta mark & 0x10000 == 0x10000 counter drop comment "nadkop:forward_guard"`,
				`iifname { "br-lan", "guest" } ip daddr 198.18.0.0/15 counter drop comment "nadkop:forward_guard"`,
				`iifname { "br-lan", "guest" } ip6 daddr fc00::/18 counter drop comment "nadkop:forward_guard"`,
				`iifname { "br-lan", "guest" } meta l4proto tcp th dport 853 counter reject with tcp reset comment "nadkop:dot_reject"`,
				`iifname { "br-lan", "guest" } meta l4proto udp th dport 853 counter reject comment "nadkop:dot_reject"`,
			} {
				if !strings.Contains(nft, want) {
					t.Fatalf("missing kill-switch rule %q in:\n%s", want, nft)
				}
			}
			fgStart := strings.Index(nft, "chain forward_guard {")
			fg := nft[fgStart:]
			fgFake6 := strings.Index(fg, "ip6 daddr fc00::/18 counter drop")
			fgPriv4 := strings.Index(fg, "ip daddr { 0.0.0.0/8")
			fgPriv6 := strings.Index(fg, "ip6 daddr { ::/128")
			fgBypass4 := strings.Index(fg, "ip daddr @bypass_v4 return")
			fgRejectTCP := strings.Index(fg, "meta l4proto tcp th dport 853 counter reject with tcp reset")
			fgRejectUDP := strings.Index(fg, "meta l4proto udp th dport 853 counter reject")
			if fgFake6 < 0 || fgPriv4 < fgFake6 || fgPriv6 < fgPriv4 || fgBypass4 < fgPriv6 || fgRejectTCP < fgBypass4 || fgRejectUDP < fgRejectTCP {
				t.Fatalf("forward_guard ordering wrong:\n%s", fg)
			}
			pre := nft[:strings.Index(nft, "chain input_guard {")]
			if strings.Contains(pre, "reject") {
				t.Fatalf("reject must not be used in prerouting:\n%s", pre)
			}
			foundDNSBlock := false
			for _, raw := range x["outbounds"].([]any) {
				ob := raw.(map[string]any)
				if ob["tag"] == "__nadkop:dns" {
					types := ob["settings"].(map[string]any)["blockTypes"].([]any)
					foundDNSBlock = len(types) == 2 && types[0] == float64(64) && types[1] == float64(65)
				}
			}
			if !foundDNSBlock {
				t.Fatalf("DNS outbound does not block SVCB/HTTPS records: %s", a.Xray)
			}
			if strings.Contains(nft, "meta nfproto ipv6 meta l4proto { tcp, udp } drop") == v6 {
				t.Fatal("IPv6 bypass policy")
			}
			if !strings.Contains(string(a.Input), `comment "nadkop-tproxy"`) {
				t.Fatal("fw4 exception absent")
			}
			var plan RuntimeSettings
			if err = json.Unmarshal(a.Runtime, &plan); err != nil || !plan.Transparent.Enabled || plan.Transparent.IPv6 != v6 {
				t.Fatal(plan, err)
			}
			files := a.Files()
			if len(files) != 10 || !bytes.Contains(files["restore.nft"], []byte("flush table inet nadkop")) {
				t.Fatal("incomplete publication")
			}
			for name := range files {
				if filepath.Base(name) != name {
					t.Fatal("unsafe artifact name")
				}
			}
		})
	}
	for _, v6 := range []bool{false, true} {
		t.Run(fmt.Sprintf("direct-default-fakedns-block-%v", v6), func(t *testing.T) {
			c := productConfig(t, map[string]any{"transparent": map[string]any{"enabled": true, "interfaces": []string{"br-lan"}, "ipv6": v6}, "default": "direct"})
			a, err := Compile(c, nil)
			if err != nil {
				t.Fatal(err)
			}
			var x struct {
				Routing struct {
					DomainStrategy string `json:"domainStrategy"`
					Rules          []struct {
						IP          []string `json:"ip"`
						OutboundTag string   `json:"outboundTag"`
					} `json:"rules"`
				} `json:"routing"`
			}
			if err = json.Unmarshal(a.Xray, &x); err != nil {
				t.Fatal(err)
			}
			if x.Routing.DomainStrategy != "AsIs" {
				t.Fatalf("FakeDNS guard should not force IPOnDemand: %s", x.Routing.DomainStrategy)
			}
			last := x.Routing.Rules[len(x.Routing.Rules)-1]
			wantIPs := "198.18.0.0/15"
			if v6 {
				wantIPs = "198.18.0.0/15,fc00::/18"
			}
			if last.OutboundTag != "block" || strings.Join(last.IP, ",") != wantIPs {
				t.Fatalf("missing trailing FakeDNS block rule: %+v", last)
			}
		})
	}
	t.Run("kill-switch-disabled", func(t *testing.T) {
		c := productConfig(t, map[string]any{"transparent": map[string]any{"enabled": true, "interfaces": []string{"br-lan"}, "ipv6": true, "killSwitch": false}, "default": "direct"})
		if c.Transparent.KillSwitchEnabled() {
			t.Fatal("killSwitch=false should disable KillSwitchEnabled")
		}
		roundTrip, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(roundTrip, []byte(`"killSwitch":false`)) {
			t.Fatalf("explicit killSwitch=false lost on marshal: %s", roundTrip)
		}
		a, err := Compile(c, nil)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(a.NFT), "forward_guard") || strings.Contains(string(a.NFT), "th dport 853") {
			t.Fatalf("forward_guard or 853 guard emitted when killSwitch=false:\n%s", a.NFT)
		}
		var x struct {
			Outbounds []map[string]any `json:"outbounds"`
			Routing   struct {
				Rules []struct {
					IP          []string `json:"ip"`
					OutboundTag string   `json:"outboundTag"`
				} `json:"rules"`
			} `json:"routing"`
		}
		if err := json.Unmarshal(a.Xray, &x); err != nil {
			t.Fatal(err)
		}
		for _, ob := range x.Outbounds {
			if ob["tag"] == "__nadkop:dns" {
				if _, exists := ob["settings"].(map[string]any)["blockTypes"]; exists {
					t.Fatalf("blockTypes emitted when killSwitch=false: %s", a.Xray)
				}
			}
		}
		last := x.Routing.Rules[len(x.Routing.Rules)-1]
		if last.OutboundTag == "block" {
			t.Fatalf("trailing FakeDNS block rule emitted when killSwitch=false: %+v", last)
		}
	})
}

func TestProductBypassSetsAndDoTHardening(t *testing.T) {
	cases := []struct {
		name       string
		bypass     []string
		ipv6       bool
		killSwitch bool
		want       []string
		absent     []string
	}{
		{
			name:       "empty-bypass-omits-both-sets",
			ipv6:       true,
			killSwitch: true,
			want: []string{
				`meta l4proto { tcp, udp } th dport 853 counter return comment "nadkop:dot_return"`,
				`iifname { "br-lan" } meta l4proto tcp th dport 853 counter reject with tcp reset comment "nadkop:dot_reject"`,
				`iifname { "br-lan" } meta l4proto udp th dport 853 counter reject comment "nadkop:dot_reject"`,
			},
			absent: []string{"set bypass_v4", "set bypass_v6", "@bypass_v4", "@bypass_v6"},
		},
		{
			name:       "v4-only-bypass",
			bypass:     []string{"1.1.1.1", "203.0.113.5/24"},
			ipv6:       false,
			killSwitch: true,
			want: []string{
				"set bypass_v4 {",
				"flags interval",
				"auto-merge",
				"elements = { 1.1.1.1, 203.0.113.0/24 }",
				"ip daddr @bypass_v4 return",
			},
			absent: []string{"set bypass_v6", "@bypass_v6"},
		},
		{
			name:       "v6-only-bypass",
			bypass:     []string{"2001:db8::1/64"},
			ipv6:       true,
			killSwitch: true,
			want: []string{
				"set bypass_v6 {",
				"type ipv6_addr",
				"elements = { 2001:db8::/64 }",
				"ip6 daddr @bypass_v6 return",
			},
			absent: []string{"set bypass_v4", "@bypass_v4"},
		},
		{
			name:       "dual-stack-bypass-killswitch-off",
			bypass:     []string{"9.9.9.9", "2620:fe::fe"},
			ipv6:       true,
			killSwitch: false,
			want: []string{
				"set bypass_v4 {",
				"set bypass_v6 {",
				"elements = { 9.9.9.9 }",
				"elements = { 2620:fe::fe }",
				"ip daddr @bypass_v4 return",
				"ip6 daddr @bypass_v6 return",
			},
			absent: []string{"forward_guard", "th dport 853"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ks := tc.killSwitch
			c := productConfig(t, map[string]any{
				"transparent": map[string]any{
					"enabled":    true,
					"interfaces": []string{"br-lan"},
					"ipv6":       tc.ipv6,
					"killSwitch": ks,
					"bypass":     tc.bypass,
				},
			})
			a, err := Compile(c, nil)
			if err != nil {
				t.Fatal(err)
			}
			nft := string(a.NFT)
			for _, want := range tc.want {
				if !strings.Contains(nft, want) {
					t.Fatalf("missing %q in:\n%s", want, nft)
				}
			}
			for _, absent := range tc.absent {
				if strings.Contains(nft, absent) {
					t.Fatalf("unexpected %q in:\n%s", absent, nft)
				}
			}
		})
	}
}

func TestProductDNSUpstreamURL(t *testing.T) {
	cases := []struct {
		name  string
		url   string
		ipv6  bool
		valid bool
	}{
		{"empty", "", false, true},
		{"doh-v4-path", "https+local://1.1.1.1/dns-query", false, true},
		{"doh-v4-port-path", "https+local://9.9.9.9:8443/dns-query", false, true},
		{"doh-v4-no-path", "https+local://1.1.1.1", false, true},
		{"dot-v4", "tls+local://1.1.1.1:853", false, true},
		{"dot-v4-default-port", "tls+local://9.9.9.9", false, true},
		{"doh-v6", "https+local://[2606:4700:4700::1111]:443/dns-query", true, true},
		{"dot-v6", "tls+local://[2620:fe::fe]:853", true, true},
		{"doh-loopback", "https+local://127.0.0.1:5053/dns-query", false, true},
		{"doh-v6-disabled", "https+local://[2606:4700:4700::1111]/dns-query", false, false},
		{"dot-v6-disabled", "tls+local://[2620:fe::fe]:853", false, false},
		{"hostname-doh", "https+local://dns.google/dns-query", false, false},
		{"hostname-dot", "tls+local://one.one.one.one:853", false, false},
		{"plain-https", "https://1.1.1.1/dns-query", false, false},
		{"plain-tls", "tls://1.1.1.1:853", false, false},
		{"fakedns-v4", "https+local://198.18.0.1/dns-query", false, false},
		{"fakedns-v6", "tls+local://[fc00::1]:853", true, false},
		{"unspecified-v4", "https+local://0.0.0.0/dns-query", false, false},
		{"multicast-v4", "tls+local://224.0.0.1:853", false, false},
		{"zone-v6", "https+local://[fe80::1%25eth0]/dns-query", true, false},
		{"4in6", "https+local://[::ffff:1.1.1.1]/dns-query", true, false},
		{"dot-with-path", "tls+local://1.1.1.1:853/dns-query", false, false},
		{"query-string", "https+local://1.1.1.1/dns-query?dns=abc", false, false},
		{"fragment", "https+local://1.1.1.1/dns-query#frag", false, false},
		{"userinfo", "https+local://user:pass@1.1.1.1/dns-query", false, false},
		{"trailing-colon", "https+local://1.1.1.1:/dns-query", false, false},
		{"port-zero", "tls+local://1.1.1.1:0", false, false},
		{"port-overflow", "tls+local://1.1.1.1:65536", false, false},
		{"control-char", "https+local://1.1.1.1/\r\n", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(map[string]any{
				"transparent": map[string]any{
					"enabled":        true,
					"interfaces":     []string{"br-lan"},
					"ipv6":           tc.ipv6,
					"dnsUpstream":    "127.0.0.1",
					"dnsUpstreamURL": tc.url,
				},
			})
			_, err := ReadConfig(bytes.NewReader(raw))
			if (err == nil) != tc.valid {
				t.Fatalf("url=%q ipv6=%v valid=%v err=%v", tc.url, tc.ipv6, tc.valid, err)
			}
		})
	}
	t.Run("xray-config-uses-dnsUpstreamURL", func(t *testing.T) {
		c := productConfig(t, map[string]any{
			"transparent": map[string]any{
				"enabled":        true,
				"interfaces":     []string{"br-lan"},
				"dnsUpstream":    "127.0.0.1",
				"dnsUpstreamURL": "https+local://1.1.1.1/dns-query",
			},
			"rules": []Rule{{IPs: []string{"203.0.113.0/24"}, Action: "direct"}},
		})
		a, err := Compile(c, nil)
		if err != nil {
			t.Fatal(err)
		}
		var x struct {
			Inbounds  []map[string]any `json:"inbounds"`
			Outbounds []map[string]any `json:"outbounds"`
			DNS       struct {
				Tag     string `json:"tag"`
				Servers []any  `json:"servers"`
			} `json:"dns"`
		}
		if err := json.Unmarshal(a.Xray, &x); err != nil {
			t.Fatal(err)
		}
		if len(x.DNS.Servers) != 3 {
			t.Fatalf("unexpected dns servers: %#v", x.DNS.Servers)
		}
		localServer := x.DNS.Servers[0].(map[string]any)
		if localServer["address"] != "127.0.0.1" || localServer["skipFallback"] != true || localServer["finalQuery"] != true {
			t.Fatalf("local DNS mapping wrong: %#v", localServer)
		}
		if x.DNS.Servers[1] != "fakedns" || x.DNS.Servers[2] != "https+local://1.1.1.1/dns-query" {
			t.Fatalf("encrypted DNS upstream missing/misplaced: %#v", x.DNS.Servers)
		}
		for _, in := range x.Inbounds {
			if in["tag"] == "__nadkop:dns-in" && in["settings"].(map[string]any)["address"] != "127.0.0.1" {
				t.Fatalf("dokodemo-door should keep dnsUpstream literal IP: %#v", in)
			}
		}
		for _, ob := range x.Outbounds {
			if ob["tag"] == "__nadkop:dns" {
				s := ob["settings"].(map[string]any)
				if s["address"] != "127.0.0.1" || s["nonIPQuery"] != "skip" {
					t.Fatalf("dns outbound should keep dnsUpstream literal IP and nonIPQuery=skip: %#v", s)
				}
			}
		}
		var plan RuntimeSettings
		if err := json.Unmarshal(a.Runtime, &plan); err != nil {
			t.Fatal(err)
		}
		if !plan.HasIPRules {
			t.Fatalf("expected HasIPRules=true in runtime plan: %+v", plan)
		}
		if note := plan.DNSUpstreamNote(); !strings.Contains(note, "fails closed") || !strings.Contains(note, "https+local://1.1.1.1/dns-query") {
			t.Fatalf("unexpected fail-closed note: %q", note)
		}
	})
}

func TestProductPortFilterFollowsStrategy(t *testing.T) {
	for _, tc := range []struct {
		args         []string
		want, absent string
	}{
		{[]string{"--filter-tcp=8080,8443-8445", "--dpi-desync=fake"}, "tcp dport { 8080, 8443-8445 }", "udp dport"},
		{[]string{"--filter-udp=*", "--dpi-desync=fake"}, "meta l4proto udp ct original packets 1-10 counter queue", "tcp dport"},
		{[]string{"--filter-tcp=~443", "--dpi-desync=fake"}, "tcp dport != { 443 }", "udp dport"},
		{[]string{"--dpi-desync=fake"}, "udp dport { 443 }", "never-present"},
	} {
		raw, _ := json.Marshal(map[string]any{"wanInterface": "eth0", "zapretArgs": tc.args, "rules": []Rule{{Domains: []string{"dpi.test"}, Action: "zapret"}}})
		c, err := ReadConfig(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		a, err := Compile(c, nil)
		if err != nil || !bytes.Contains(a.NFT, []byte(tc.want)) || bytes.Contains(a.NFT, []byte(tc.absent)) {
			t.Fatal(string(a.NFT), err)
		}
	}
	for _, arg := range []string{"--filter-tcp=0", "--filter-tcp=65536", "--filter-tcp=443-80", "--filter-tcp=80;drop", "--filter-tcp=", "--filter-udp=1-2-3", "--filter-tcp=080", "--dpi-desync-fwmark=1", "--hostlist=/tmp/x", "--new"} {
		raw, _ := json.Marshal(map[string]any{"wanInterface": "eth0", "rules": []Rule{{Action: "zapret", Domains: []string{"example.test"}}}, "zapretArgs": []string{arg}})
		if _, err := ReadConfig(bytes.NewReader(raw)); err == nil {
			t.Fatal("accepted", arg)
		}
	}
}

func TestProductOutboundMarksPreserveOptionsAndRejectConflicts(t *testing.T) {
	for _, mark := range []uint32{0, 1, 255, 65535} {
		n := Node{StreamSettings: json.RawMessage(fmt.Sprintf(`{"network":"xhttp","sockopt":{"mark":%d,"tcpFastOpen":true},"xhttpSettings":{"extra":{"downloadSettings":{"sockopt":{"mark":%d}}}}}`, mark, mark))}
		got, err := markOutbound(n, BypassZapretMark)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(got.StreamSettings, []byte(`"tcpFastOpen":true`)) {
			t.Fatal("lost provider option")
		}
		if bytes.Count(got.StreamSettings, []byte(fmt.Sprintf(`"mark":%d`, BypassZapretMark|mark))) != 2 {
			t.Fatal("nested mark not preserved", string(got.StreamSettings))
		}
		if !bytes.Contains(n.StreamSettings, []byte(fmt.Sprintf(`"mark":%d`, mark))) {
			t.Fatal("input mutated")
		}
	}
	for _, value := range []string{"65536", "268435456", "536870912", "1073741824", "-1", "1.1", "4294967296", `"1"`} {
		n := Node{StreamSettings: json.RawMessage(`{"sockopt":{"mark":` + value + `}}`)}
		if _, err := markOutbound(n, 0); err == nil {
			t.Fatal("accepted conflicting socket mark", value)
		}
	}
}

func TestProductOutboundMarksXHTTPDownloadSettingsWithoutSockopt(t *testing.T) {
	type sockoptView struct {
		Mark           uint32 `json:"mark"`
		DomainStrategy string `json:"domainStrategy"`
		DialerProxy    string `json:"dialerProxy"`
	}
	type downloadView struct {
		Address       string      `json:"address"`
		Port          int         `json:"port"`
		Sockopt       sockoptView `json:"sockopt"`
		XHTTPSettings struct {
			Extra struct {
				DownloadSettings struct {
					Address string      `json:"address"`
					Port    int         `json:"port"`
					Sockopt sockoptView `json:"sockopt"`
				} `json:"downloadSettings"`
			} `json:"extra"`
		} `json:"xhttpSettings"`
	}
	type streamView struct {
		Sockopt       sockoptView `json:"sockopt"`
		XHTTPSettings struct {
			DownloadSettings downloadView `json:"downloadSettings"`
			Extra            struct {
				DownloadSettings downloadView `json:"downloadSettings"`
			} `json:"extra"`
		} `json:"xhttpSettings"`
	}

	assertSingleSockoptKey := func(t *testing.T, m map[string]any, wantKey string) map[string]any {
		t.Helper()
		var keys []string
		for k := range m {
			if strings.EqualFold(k, "sockopt") {
				keys = append(keys, k)
			}
		}
		if len(keys) != 1 || keys[0] != wantKey {
			t.Fatalf("expected single sockopt key %q, got %v in %v", wantKey, keys, m)
		}
		so, ok := m[wantKey].(map[string]any)
		if !ok {
			t.Fatalf("expected %q to be object, got %T", wantKey, m[wantKey])
		}
		return so
	}

	for _, tc := range []struct {
		name               string
		stream             string
		mark               uint32
		wantTopMark        uint32
		wantDLMark         uint32
		wantInnerDLMark    uint32
		wantDirectXHTTP    bool
		wantDomainStrategy string
		wantDialerProxy    string
		wantCount          int
		wantDLKey          string
		wantDLSockoptKey   string
		wantTopSockoptKey  string
	}{
		{
			name:              "missing-sockopt",
			stream:            `{"network":"xhttp","xhttpSettings":{"extra":{"downloadSettings":{"address":"example.test","port":443,"network":"xhttp"}}}}`,
			mark:              BypassZapretMark,
			wantTopMark:       BypassZapretMark,
			wantDLMark:        BypassZapretMark,
			wantCount:         2,
			wantDLKey:         "downloadSettings",
			wantDLSockoptKey:  "sockopt",
			wantTopSockoptKey: "sockopt",
		},
		{
			name:              "null-sockopt",
			stream:            `{"network":"xhttp","xhttpSettings":{"extra":{"downloadSettings":{"address":"example.test","port":443,"sockopt":null}}}}`,
			mark:              BypassZapretMark,
			wantTopMark:       BypassZapretMark,
			wantDLMark:        BypassZapretMark,
			wantCount:         2,
			wantDLKey:         "downloadSettings",
			wantDLSockoptKey:  "sockopt",
			wantTopSockoptKey: "sockopt",
		},
		{
			name:              "nested-downloadSettings",
			stream:            `{"network":"xhttp","xhttpSettings":{"extra":{"downloadSettings":{"address":"example.test","port":443,"xhttpSettings":{"extra":{"downloadSettings":{"address":"dl.example.test","port":443}}}}}}}`,
			mark:              BypassZapretMark,
			wantTopMark:       BypassZapretMark,
			wantDLMark:        BypassZapretMark,
			wantInnerDLMark:   BypassZapretMark,
			wantCount:         3,
			wantDLKey:         "downloadSettings",
			wantDLSockoptKey:  "sockopt",
			wantTopSockoptKey: "sockopt",
		},
		{
			name:               "existing-sockopt-fields",
			stream:             `{"network":"xhttp","xhttpSettings":{"extra":{"downloadSettings":{"address":"example.test","port":443,"sockopt":{"domainStrategy":"UseIP","dialerProxy":"hop"}}}}}`,
			mark:               BypassZapretMark,
			wantTopMark:        BypassZapretMark,
			wantDLMark:         BypassZapretMark,
			wantDomainStrategy: "UseIP",
			wantDialerProxy:    "hop",
			wantCount:          2,
			wantDLKey:          "downloadSettings",
			wantDLSockoptKey:   "sockopt",
			wantTopSockoptKey:  "sockopt",
		},
		{
			name:               "existing-sockopt-with-mark",
			stream:             `{"network":"xhttp","xhttpSettings":{"extra":{"downloadSettings":{"address":"example.test","port":443,"sockopt":{"domainStrategy":"UseIP","dialerProxy":"hop","mark":7}}}}}`,
			mark:               BypassZapretMark,
			wantTopMark:        BypassZapretMark,
			wantDLMark:         BypassZapretMark | 7,
			wantDomainStrategy: "UseIP",
			wantDialerProxy:    "hop",
			wantDLKey:          "downloadSettings",
			wantDLSockoptKey:   "sockopt",
			wantTopSockoptKey:  "sockopt",
		},
		{
			name:              "xhttpSettings-downloadSettings-without-extra",
			stream:            `{"network":"xhttp","xhttpSettings":{"downloadSettings":{"address":"example.test","port":443,"network":"xhttp"}}}`,
			mark:              BypassZapretMark,
			wantTopMark:       BypassZapretMark,
			wantDLMark:        BypassZapretMark,
			wantDirectXHTTP:   true,
			wantCount:         2,
			wantDLKey:         "downloadSettings",
			wantDLSockoptKey:  "sockopt",
			wantTopSockoptKey: "sockopt",
		},
		{
			name:              "zero-mark-missing-sockopt",
			stream:            `{"network":"xhttp","xhttpSettings":{"extra":{"downloadSettings":{"address":"example.test","port":443,"network":"xhttp"}}}}`,
			mark:              0,
			wantTopMark:       0,
			wantDLMark:        0,
			wantCount:         2,
			wantDLKey:         "downloadSettings",
			wantDLSockoptKey:  "sockopt",
			wantTopSockoptKey: "sockopt",
		},
		{
			name:               "zero-mark-existing-sockopt",
			stream:             `{"network":"xhttp","xhttpSettings":{"extra":{"downloadSettings":{"address":"example.test","port":443,"sockopt":{"domainStrategy":"UseIP"}}}}}`,
			mark:               0,
			wantTopMark:        0,
			wantDLMark:         0,
			wantDomainStrategy: "UseIP",
			wantCount:          2,
			wantDLKey:          "downloadSettings",
			wantDLSockoptKey:   "sockopt",
			wantTopSockoptKey:  "sockopt",
		},
		{
			name:              "capitalized-DownloadSettings-without-sockopt",
			stream:            `{"network":"xhttp","xhttpSettings":{"extra":{"DownloadSettings":{"address":"example.test","port":443,"network":"xhttp"}}}}`,
			mark:              BypassZapretMark,
			wantTopMark:       BypassZapretMark,
			wantDLMark:        BypassZapretMark,
			wantCount:         2,
			wantDLKey:         "DownloadSettings",
			wantDLSockoptKey:  "sockopt",
			wantTopSockoptKey: "sockopt",
		},
		{
			name:               "capitalized-Sockopt-no-duplicate",
			stream:             `{"network":"xhttp","xhttpSettings":{"extra":{"downloadSettings":{"address":"example.test","port":443,"Sockopt":{"domainStrategy":"UseIP"}}}}}`,
			mark:               BypassZapretMark,
			wantTopMark:        BypassZapretMark,
			wantDLMark:         BypassZapretMark,
			wantDomainStrategy: "UseIP",
			wantCount:          2,
			wantDLKey:          "downloadSettings",
			wantDLSockoptKey:   "Sockopt",
			wantTopSockoptKey:  "sockopt",
		},
		{
			name:              "capitalized-Sockopt-null-no-duplicate",
			stream:            `{"network":"xhttp","xhttpSettings":{"extra":{"downloadSettings":{"address":"example.test","port":443,"Sockopt":null}}}}`,
			mark:              BypassZapretMark,
			wantTopMark:       BypassZapretMark,
			wantDLMark:        BypassZapretMark,
			wantCount:         2,
			wantDLKey:         "downloadSettings",
			wantDLSockoptKey:  "Sockopt",
			wantTopSockoptKey: "sockopt",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := []byte(tc.stream)
			n := Node{StreamSettings: json.RawMessage(append([]byte(nil), original...))}
			got, err := markOutbound(n, tc.mark)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(n.StreamSettings, original) {
				t.Fatal("input mutated")
			}
			if tc.wantCount > 0 && bytes.Count(got.StreamSettings, []byte(fmt.Sprintf(`"mark":%d`, tc.mark))) != tc.wantCount {
				t.Fatalf("expected %d marks of %d, got %s", tc.wantCount, tc.mark, string(got.StreamSettings))
			}

			var raw map[string]any
			if err := json.Unmarshal(got.StreamSettings, &raw); err != nil {
				t.Fatal(err)
			}
			assertSingleSockoptKey(t, raw, tc.wantTopSockoptKey)
			rawXHTTP := raw["xhttpSettings"].(map[string]any)
			var rawDL map[string]any
			if tc.wantDirectXHTTP {
				rawDL = rawXHTTP[tc.wantDLKey].(map[string]any)
			} else {
				rawDL = rawXHTTP["extra"].(map[string]any)[tc.wantDLKey].(map[string]any)
			}
			rawDLSO := assertSingleSockoptKey(t, rawDL, tc.wantDLSockoptKey)
			if rawMark, ok := rawDLSO["mark"].(float64); !ok || uint32(rawMark) != tc.wantDLMark {
				t.Fatalf("raw %s.mark = %v, want %d", tc.wantDLSockoptKey, rawDLSO["mark"], tc.wantDLMark)
			}

			var decoded streamView
			if err := json.Unmarshal(got.StreamSettings, &decoded); err != nil {
				t.Fatal(err)
			}
			dl := decoded.XHTTPSettings.Extra.DownloadSettings
			if tc.wantDirectXHTTP {
				dl = decoded.XHTTPSettings.DownloadSettings
			}
			if dl.Address != "example.test" || dl.Port != 443 {
				t.Fatalf("downloadSettings options lost: %+v", dl)
			}
			if decoded.Sockopt.Mark != tc.wantTopMark || dl.Sockopt.Mark != tc.wantDLMark {
				t.Fatalf("unexpected marks: top=%d (want %d) download=%d (want %d)", decoded.Sockopt.Mark, tc.wantTopMark, dl.Sockopt.Mark, tc.wantDLMark)
			}
			if tc.wantDomainStrategy != "" && dl.Sockopt.DomainStrategy != tc.wantDomainStrategy {
				t.Fatalf("domainStrategy = %q, want %q", dl.Sockopt.DomainStrategy, tc.wantDomainStrategy)
			}
			if tc.wantDialerProxy != "" && dl.Sockopt.DialerProxy != tc.wantDialerProxy {
				t.Fatalf("dialerProxy = %q, want %q", dl.Sockopt.DialerProxy, tc.wantDialerProxy)
			}
			if tc.wantInnerDLMark != 0 {
				inner := dl.XHTTPSettings.Extra.DownloadSettings
				if inner.Address != "dl.example.test" || inner.Port != 443 || inner.Sockopt.Mark != tc.wantInnerDLMark {
					t.Fatalf("unexpected inner downloadSettings: %+v", inner)
				}
			}
		})
	}

	for _, tc := range []struct {
		name   string
		stream string
		mark   uint32
	}{
		{
			name:   "zero-mark-conflict-in-downloadSettings",
			stream: `{"network":"xhttp","xhttpSettings":{"extra":{"downloadSettings":{"address":"example.test","port":443,"sockopt":{"mark":268435456}}}}}`,
			mark:   0,
		},
		{
			name:   "capitalized-Sockopt-conflict-in-downloadSettings",
			stream: `{"network":"xhttp","xhttpSettings":{"extra":{"downloadSettings":{"address":"example.test","port":443,"Sockopt":{"mark":268435456}}}}}`,
			mark:   BypassZapretMark,
		},
		{
			name:   "capitalized-Sockopt-conflict-top-level",
			stream: `{"network":"xhttp","Sockopt":{"mark":268435456}}`,
			mark:   BypassZapretMark,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := []byte(tc.stream)
			n := Node{StreamSettings: json.RawMessage(append([]byte(nil), original...))}
			if _, err := markOutbound(n, tc.mark); err == nil {
				t.Fatalf("expected mark conflict error for %s", tc.stream)
			}
			if !bytes.Equal(n.StreamSettings, original) {
				t.Fatal("input mutated")
			}
		})
	}

	c := productConfig(t, map[string]any{
		"wanInterface": "eth0",
		"zapretArgs":   []string{"--filter-tcp=443", "--dpi-desync=fake"},
		"rules": []Rule{
			{Domains: []string{"dpi.test"}, Action: "zapret"},
			{Domains: []string{"proxy.test"}, Action: "proxy", Node: "xhttp-node"},
		},
	})
	node := Node{
		Tag:            "xhttp-node",
		Protocol:       "vless",
		Settings:       json.RawMessage(`{"vnext":[{"address":"example.test","port":443,"users":[{"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}]}]}`),
		StreamSettings: json.RawMessage(`{"network":"xhttp","xhttpSettings":{"extra":{"downloadSettings":{"address":"example.test","port":443,"network":"xhttp"}}}}`),
	}
	a, err := Compile(c, []Node{node})
	if err != nil {
		t.Fatal(err)
	}
	var x struct {
		Outbounds []Node `json:"outbounds"`
	}
	if err := json.Unmarshal(a.Xray, &x); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ob := range x.Outbounds {
		if ob.Tag != "xhttp-node" {
			continue
		}
		found = true
		var stream streamView
		if err := json.Unmarshal(ob.StreamSettings, &stream); err != nil {
			t.Fatal(err)
		}
		if stream.Sockopt.Mark != BypassZapretMark || stream.XHTTPSettings.Extra.DownloadSettings.Sockopt.Mark != BypassZapretMark {
			t.Fatalf("compiled XHTTP outbound missing BypassZapretMark: %s", string(ob.StreamSettings))
		}
	}
	if !found {
		t.Fatal("compiled xhttp-node outbound not found")
	}
}

func TestProductHeaderAndURLBoundary(t *testing.T) {
	for _, headers := range []map[string]string{{"Bad Name": "x"}, {"User-Agent": "bad\r\nInjected:1"}, {"Host": "other.test"}, {"Authorization": "bad\x00secret"}, {"Content-Length": "1"}, {"x": "bad\x7f"}} {
		raw, _ := json.Marshal(map[string]any{"sources": []Source{{Name: "p", URL: "https://example.test/sub", Headers: headers}}})
		if _, err := ReadConfig(bytes.NewReader(raw)); err == nil {
			t.Fatal("invalid headers accepted")
		}
	}
	for _, u := range []string{"http://example.test", "https://user:secret@example.test", "https://example.test/#secret", "https://example.test/\nsecret"} {
		raw, _ := json.Marshal(map[string]any{"sources": []Source{{Name: "p", URL: u}}})
		if _, err := ReadConfig(bytes.NewReader(raw)); err == nil {
			t.Fatal("invalid URL accepted")
		}
	}
}

func TestProductConcurrentGeoUpdatesPublishCompletePairs(t *testing.T) {
	fixture := geoFixture(t)
	site, err := os.ReadFile(filepath.Join(fixture, "current", "geosite.dat"))
	if err != nil {
		t.Fatal(err)
	}
	ip, err := os.ReadFile(filepath.Join(fixture, "current", "geoip.dat"))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	var wg sync.WaitGroup
	failures := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); failures <- InstallGeoFiles(root, site, ip) }()
	}
	wg.Wait()
	close(failures)
	for err := range failures {
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := OpenGeoDatabase(root); err != nil {
		t.Fatal(err)
	}
	dirs, _ := filepath.Glob(filepath.Join(root, "generation.*"))
	if len(dirs) != 2 {
		t.Fatal("generation retention", len(dirs))
	}
}

func FuzzProductConfigBoundary(f *testing.F) {
	for _, raw := range []string{`{}`, `null`, `{"transparent":{"enabled":true,"interfaces":["br-lan"],"ipv6":true}}`, `{"rules":[{"action":"block","domains":["example.org"]}]}`} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 8192 {
			return
		}
		c, err := ReadConfig(strings.NewReader(raw))
		if err == nil {
			data, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ReadConfig(bytes.NewReader(data)); err != nil {
				t.Fatalf("valid config cannot round-trip: %v", err)
			}
		}
	})
}

func FuzzProductSubscriptionBoundary(f *testing.F) {
	for _, raw := range []string{`[]`, `[{"protocol":"freedom","settings":{}}]`, `vless://id@proxy.test:443?security=tls&type=tcp#name`, `{"outbounds":[]}`, "not-base64"} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 8192 {
			return
		}
		nodes, err := ParseSubscription("fuzz", []byte(raw))
		if err != nil {
			return
		}
		for _, node := range nodes {
			if node.Tag == "" || !strings.HasPrefix(node.Tag, "fuzz/") {
				t.Fatal("unscoped outbound")
			}
			if _, err := json.Marshal(node); err != nil {
				t.Fatal(err)
			}
		}
	})
}
