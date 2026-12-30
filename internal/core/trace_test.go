package core

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestTraceNormalizationAndValidation(t *testing.T) {
	cfg := Config{
		Default: "direct",
		Rules: []Rule{
			{Name: "web", Domains: []string{"example.com"}, Ports: []string{"8443"}, Action: "direct"},
			{Name: "v6", IPs: []string{"2001:db8::/32"}, Network: "udp", Ports: []string{"50000-65535"}, Action: "block"},
			{Name: "v4", IPs: []string{"1.2.3.0/24"}, Action: "block"},
		},
	}

	cases := []struct {
		name     string
		req      TraceRequest
		wantTgt  string
		wantKind string
		wantNet  string
		wantPort int
		wantAct  string
		wantIdx  int
		wantErr  bool
	}{
		{
			name:     "https-url-with-port-and-path",
			req:      TraceRequest{Target: "https://Sub.Example.COM:8443/api/v1?x=1#frag"},
			wantTgt:  "sub.example.com",
			wantKind: "domain",
			wantNet:  "tcp",
			wantPort: 8443,
			wantAct:  "direct",
			wantIdx:  0,
		},
		{
			name:     "http-url-defaults-port-80",
			req:      TraceRequest{Target: "http://other.test/hello"},
			wantTgt:  "other.test",
			wantKind: "domain",
			wantNet:  "tcp",
			wantPort: 80,
			wantAct:  "direct",
			wantIdx:  -1,
		},
		{
			name:     "protocol-relative-url",
			req:      TraceRequest{Target: "//api.example.com:8443/"},
			wantTgt:  "api.example.com",
			wantKind: "domain",
			wantNet:  "tcp",
			wantPort: 8443,
			wantAct:  "direct",
			wantIdx:  0,
		},
		{
			name:     "bare-domain-defaults-443",
			req:      TraceRequest{Target: "foo.bar.org."},
			wantTgt:  "foo.bar.org",
			wantKind: "domain",
			wantNet:  "tcp",
			wantPort: 443,
			wantAct:  "direct",
			wantIdx:  -1,
		},
		{
			name:     "ipv6-bracketed-with-port",
			req:      TraceRequest{Target: "[2001:db8::42]:50010", Network: "udp"},
			wantTgt:  "2001:db8::42",
			wantKind: "ip",
			wantNet:  "udp",
			wantPort: 50010,
			wantAct:  "block",
			wantIdx:  1,
		},
		{
			name:     "bare-ipv4-without-port",
			req:      TraceRequest{Target: "1.2.3.4", Network: "udp"},
			wantTgt:  "1.2.3.4",
			wantKind: "ip",
			wantNet:  "udp",
			wantPort: 0,
			wantAct:  "block",
			wantIdx:  2,
		},
		{name: "empty-target", req: TraceRequest{Target: "   "}, wantErr: true},
		{name: "bad-network", req: TraceRequest{Target: "example.com", Network: "icmp"}, wantErr: true},
		{name: "bad-port", req: TraceRequest{Target: "example.com", Port: 70000}, wantErr: true},
		{name: "bad-protocol", req: TraceRequest{Target: "example.com", Protocol: "ssh"}, wantErr: true},
		{name: "whitespace-target", req: TraceRequest{Target: "foo bar.com"}, wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Trace(cfg, nil, tc.req)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %+v", res)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if res.Target != tc.wantTgt || res.TargetKind != tc.wantKind || res.Network != tc.wantNet || res.Port != tc.wantPort || res.Action != tc.wantAct || res.RuleIndex != tc.wantIdx {
				t.Fatalf("got %+v, want target=%s kind=%s net=%s port=%d act=%s idx=%d",
					res, tc.wantTgt, tc.wantKind, tc.wantNet, tc.wantPort, tc.wantAct, tc.wantIdx)
			}
		})
	}
}

func TestMatchCompiledDomainPrefixes(t *testing.T) {
	cases := []struct {
		entry string
		host  string
		want  bool
	}{
		{"full:exact.example.com", "exact.example.com", true},
		{"full:exact.example.com", "sub.exact.example.com", false},
		{"domain:example.com", "example.com", true},
		{"domain:example.com", "a.b.example.com", true},
		{"domain:example.com", "notexample.com", false},
		{"keyword:analytics", "my-analytics.example.net", true},
		{"keyword:analytics", "example.net", false},
		{"regexp:^cdn[0-9]+\\.example\\.org$", "cdn42.example.org", true},
		{"regexp:^cdn[0-9]+\\.example\\.org$", "cdn.example.org", false},
		{"plainpart", "sub.plainpart.net", true},
		{"plainpart", "other.net", false},
	}
	for _, tc := range cases {
		if got := matchCompiledDomain(tc.entry, tc.host); got != tc.want {
			t.Errorf("matchCompiledDomain(%q, %q) = %v, want %v", tc.entry, tc.host, got, tc.want)
		}
	}
}

func TestTraceHoistingAndExactXrayRuleIndex(t *testing.T) {
	node := Node{Tag: "sub/eu-1", Protocol: "freedom"}
	cfg := Config{
		Default: "direct",
		Transparent: TransparentSettings{
			Enabled:           true,
			Interfaces:        []string{"br-lan"},
			Port:              12345,
			DNSPort:           1053,
			DNSUpstream:       "127.0.0.1",
			BlockEncryptedDNS: true,
		},
		Rules: []Rule{
			{Name: "Early IP direct", IPs: []string{"203.0.113.0/24"}, Action: "direct"},
			{Name: "Later VPN domain", Domains: []string{"app.example"}, Action: "proxy", Node: "sub/eu-1"},
		},
	}

	art, err := Compile(cfg, []Node{node})
	if err != nil {
		t.Fatal(err)
	}
	var compiled struct {
		Routing struct {
			DomainStrategy string           `json:"domainStrategy"`
			Rules          []map[string]any `json:"rules"`
		} `json:"routing"`
	}
	if err := json.Unmarshal(art.Xray, &compiled); err != nil {
		t.Fatal(err)
	}

	// Hoisted proxy domain rule wins ahead of earlier IP rule.
	res, err := Trace(cfg, []Node{node}, TraceRequest{Target: "api.app.example", Network: "tcp", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Matched || !res.Hoisted || res.RuleIndex != 1 || res.Action != "proxy" || res.OutboundTag != "sub/eu-1" {
		t.Fatalf("expected hoisted proxy match, got %+v", res)
	}
	if res.RoutingMode != "IPOnDemand" {
		t.Fatalf("expected IPOnDemand, got %s", res.RoutingMode)
	}
	if res.XrayRuleIndex < 0 || res.XrayRuleIndex >= len(compiled.Routing.Rules) {
		t.Fatalf("invalid xrayRuleIndex %d (len=%d)", res.XrayRuleIndex, len(compiled.Routing.Rules))
	}
	if got := compiled.Routing.Rules[res.XrayRuleIndex]["outboundTag"]; got != "sub/eu-1" {
		t.Fatalf("compiled rule[%d] outboundTag=%v, want sub/eu-1", res.XrayRuleIndex, got)
	}

	// blockEncryptedDNS domain rule wins ahead of user rules.
	doh, err := Trace(cfg, []Node{node}, TraceRequest{Target: "dns.google", Network: "tcp", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	if !doh.Matched || doh.Action != "block" || !strings.HasPrefix(doh.Reason, "blockEncryptedDNS") || doh.RuleIndex != -1 {
		t.Fatalf("expected blockEncryptedDNS match, got %+v", doh)
	}
	if got := compiled.Routing.Rules[doh.XrayRuleIndex]["outboundTag"]; got != "block" {
		t.Fatalf("compiled rule[%d] outboundTag=%v, want block", doh.XrayRuleIndex, got)
	}

	// blockEncryptedDNS IP rule wins after user rules.
	dohIP, err := Trace(cfg, []Node{node}, TraceRequest{Target: "8.8.8.8", Network: "tcp", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	if !dohIP.Matched || dohIP.Action != "block" || !strings.HasPrefix(dohIP.Reason, "blockEncryptedDNS") {
		t.Fatalf("expected blockEncryptedDNS IP match, got %+v", dohIP)
	}
	if got := compiled.Routing.Rules[dohIP.XrayRuleIndex]["outboundTag"]; got != "block" {
		t.Fatalf("compiled rule[%d] outboundTag=%v, want block", dohIP.XrayRuleIndex, got)
	}

	// Kill-switch FakeDNS block catches FakeDNS pool IP.
	fake, err := Trace(cfg, []Node{node}, TraceRequest{Target: "198.18.0.5", Network: "tcp", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	if !fake.Matched || fake.Action != "block" || !strings.HasPrefix(fake.Reason, "killSwitch FakeDNS") {
		t.Fatalf("expected killSwitch FakeDNS match, got %+v", fake)
	}
}

func TestTraceGeodataAndRemoteLists(t *testing.T) {
	dir := t.TempDir()
	geoDir := filepath.Join(dir, "geodata")
	listsDir := filepath.Join(dir, "lists")

	d1 := append(pbInt(1, 2), pbString(2, []byte("geo-example.org"))...)
	d2 := append(pbInt(1, 3), pbString(2, []byte("exact.geo.test"))...)
	d3 := append(pbInt(1, 1), pbString(2, []byte(`^re[0-9]+\.geo\.test$`))...)
	siteEntry := append(pbString(1, []byte("CUSTOMSITE")), pbString(2, d1)...)
	siteEntry = append(siteEntry, pbString(2, d2)...)
	siteEntry = append(siteEntry, pbString(2, d3)...)
	site := pbString(1, siteEntry)

	cidr := append(pbString(1, []byte{198, 51, 100, 0}), pbInt(2, 24)...)
	ipEntry := append(pbString(1, []byte("CUSTOMIP")), pbString(2, cidr)...)
	ip := pbString(1, ipEntry)
	if err := InstallGeoFiles(geoDir, site, ip); err != nil {
		t.Fatal(err)
	}
	domList := RuleList{Name: "my-domains", URL: "https://example.com/d.txt", Kind: "domains"}
	if _, _, err := InstallRuleListFile(listsDir, domList, []byte("listed.example\nfull:only.listed.org\n")); err != nil {
		t.Fatal(err)
	}
	ipList := RuleList{Name: "my-ips", URL: "https://example.com/i.txt", Kind: "ips"}
	if _, _, err := InstallRuleListFile(listsDir, ipList, []byte("203.0.113.128/25\n")); err != nil {
		t.Fatal(err)
	}

	node := Node{Tag: "sub/vpn", Protocol: "freedom"}
	cfg := Config{
		Default: "direct",
		Lists:   []RuleList{domList, ipList},
		Rules: []Rule{
			{Name: "GeoSet", Sets: []string{"geosite:customsite", "geoip:customip"}, Action: "proxy", Node: "sub/vpn"},
			{Name: "RemoteDomains", Lists: []string{"my-domains"}, Action: "block"},
			{Name: "RemoteIPs", Lists: []string{"my-ips"}, Action: "direct"},
		},
	}

	cases := []struct {
		target     string
		wantAction string
		wantReason string
	}{
		{"sub.geo-example.org", "proxy", "set geosite:customsite (domain:geo-example.org)"},
		{"exact.geo.test", "proxy", "set geosite:customsite (full:exact.geo.test)"},
		{"re7.geo.test", "proxy", `set geosite:customsite (regexp:^re[0-9]+\.geo\.test$)`},
		{"198.51.100.42", "proxy", "set geoip:customip (198.51.100.0/24)"},
		{"a.listed.example", "block", "list my-domains (domain:listed.example)"},
		{"only.listed.org", "block", "list my-domains (full:only.listed.org)"},
		{"203.0.113.200", "direct", "list my-ips (203.0.113.128/25)"},
	}

	for _, tc := range cases {
		res, err := TraceWithAssets(cfg, []Node{node}, nil, geoDir, listsDir, TraceRequest{Target: tc.target})
		if err != nil {
			t.Fatalf("%s: %v", tc.target, err)
		}
		if res.Action != tc.wantAction || res.Reason != tc.wantReason {
			t.Errorf("%s: got action=%q reason=%q, want action=%q reason=%q", tc.target, res.Action, res.Reason, tc.wantAction, tc.wantReason)
		}
	}
}

func TestTraceZapretNFQWSProfiles(t *testing.T) {
	cfg := Config{
		Default:      "direct",
		WANInterface: "eth0",
		ZapretArgs:   []string{"--filter-tcp=80,443", "--dpi-desync=fake,multidisorder"},
		Rules: []Rule{
			{Name: "Voice UDP L7", Network: "udp", Ports: []string{"50000-50100"}, ZapretL7: []string{"discord"}, Action: "zapret"},
			{Name: "Web hosts", Domains: []string{"dpi.example"}, Action: "zapret"},
			{Name: "Raw IP", IPs: []string{"192.0.2.0/24"}, Action: "zapret"},
			{Name: "Fallback UDP L4", Network: "udp", Ports: []string{"19294-19344"}, Action: "zapret"},
		},
	}

	// 1. L7 profile matches when protocol hint is supplied.
	l7Hit, err := Trace(cfg, nil, TraceRequest{Target: "198.51.100.1", Network: "udp", Port: 50010, Protocol: "discord"})
	if err != nil {
		t.Fatal(err)
	}
	if l7Hit.Action != "zapret" || l7Hit.NFQWSProfile == nil || !l7Hit.NFQWSProfile.Matched || l7Hit.NFQWSProfile.Kind != "l7" || l7Hit.NFQWSProfile.Warning != "" {
		t.Fatalf("expected L7 nfqws match without warning, got %+v", l7Hit)
	}

	// 2. Without protocol hint, L7 profile is NOT falsely claimed; clear warning returned.
	l7Miss, err := Trace(cfg, nil, TraceRequest{Target: "198.51.100.1", Network: "udp", Port: 50010})
	if err != nil {
		t.Fatal(err)
	}
	if l7Miss.NFQWSProfile == nil || l7Miss.NFQWSProfile.Matched || !strings.Contains(l7Miss.NFQWSProfile.Warning, "No nfqws profile matches") {
		t.Fatalf("expected warning when no nfqws profile matches without L7 hint, got %+v", l7Miss)
	}

	// 3. Domain hits --hostlist profile on TCP 443.
	hostTCP, err := Trace(cfg, nil, TraceRequest{Target: "www.dpi.example", Network: "tcp", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	if hostTCP.NFQWSProfile == nil || !hostTCP.NFQWSProfile.Matched || hostTCP.NFQWSProfile.Kind != "hostlist" || hostTCP.NFQWSProfile.Warning != "" {
		t.Fatalf("expected hostlist match on TCP 443, got %+v", hostTCP)
	}

	// 4. Same domain on UDP 443 matches Zapret Xray rule, but NO nfqws profile (zapretArgs is TCP-only).
	hostUDP, err := Trace(cfg, nil, TraceRequest{Target: "www.dpi.example", Network: "udp", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	if hostUDP.Action != "zapret" || hostUDP.NFQWSProfile == nil || hostUDP.NFQWSProfile.Matched || hostUDP.NFQWSProfile.Warning == "" {
		t.Fatalf("expected nfqws mismatch warning on UDP 443, got %+v", hostUDP)
	}

	// 5. Raw IP hits --ipset profile on TCP 443.
	ipHit, err := Trace(cfg, nil, TraceRequest{Target: "192.0.2.5", Network: "tcp", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	if ipHit.NFQWSProfile == nil || !ipHit.NFQWSProfile.Matched || ipHit.NFQWSProfile.Kind != "ipset" || ipHit.NFQWSProfile.Warning != "" {
		t.Fatalf("expected ipset match on TCP 443, got %+v", ipHit)
	}

	// 6. Pure L4 UDP range hits L4 profile.
	l4Hit, err := Trace(cfg, nil, TraceRequest{Target: "198.51.100.9", Network: "udp", Port: 19300})
	if err != nil {
		t.Fatal(err)
	}
	if l4Hit.NFQWSProfile == nil || !l4Hit.NFQWSProfile.Matched || l4Hit.NFQWSProfile.Kind != "l4" || l4Hit.NFQWSProfile.Warning != "" {
		t.Fatalf("expected L4 profile match on UDP 19300, got %+v", l4Hit)
	}
}

func TestTraceNotesAndBarrierCaveat(t *testing.T) {
	node := Node{Tag: "sub/vpn", Protocol: "freedom"}
	cfg := Config{
		Default: "direct",
		Transparent: TransparentSettings{
			Enabled:           true,
			Interfaces:        []string{"br-lan"},
			Port:              12345,
			DNSPort:           1053,
			DNSUpstream:       "127.0.0.1",
			BlockEncryptedDNS: false,
		},
		Rules: []Rule{
			{Name: "IP direct", IPs: []string{"203.0.113.0/24"}, Action: "direct"},
			{Name: "L4 barrier", Network: "udp", Ports: []string{"123"}, Action: "direct"},
			{Name: "Proxy after barrier", Domains: []string{"blocked.example"}, Action: "proxy", Node: "sub/vpn"},
		},
	}

	res, err := Trace(cfg, []Node{node}, TraceRequest{Target: "blocked.example", Network: "tcp", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	if res.Hoisted {
		t.Fatalf("rule must not hoist across pure-L4 barrier, got %+v", res)
	}
	notes := strings.Join(res.Notes, "\n")
	if !strings.Contains(notes, "blockEncryptedDNS is off") {
		t.Fatalf("expected DoH bypass note, got: %s", notes)
	}
	if !strings.Contains(notes, "Under IPOnDemand, earlier IP rule(s) (1)") {
		t.Fatalf("expected IPOnDemand earlier IP rule note, got: %s", notes)
	}

	ipRes, err := Trace(cfg, []Node{node}, TraceRequest{Target: "198.51.100.1", Network: "tcp", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	ipNotes := strings.Join(ipRes.Notes, "\n")
	if !strings.Contains(ipNotes, "IP and L4 rules only") {
		t.Fatalf("expected IP-only matching note, got: %s", ipNotes)
	}
}

func TestTraceZapretL7TrailingFallbackAndScopedHostlist(t *testing.T) {
	node := Node{Tag: "sub/vpn", Protocol: "freedom"}
	cfg := Config{
		Default:      "direct",
		WANInterface: "eth0",
		ZapretArgs:   []string{"--filter-tcp=80,443", "--dpi-desync=multidisorder"},
		Transparent: TransparentSettings{
			Enabled:           true,
			Interfaces:        []string{"br-lan"},
			Port:              12345,
			DNSPort:           1053,
			DNSUpstream:       "127.0.0.1",
			BlockEncryptedDNS: true,
		},
		Rules: []Rule{
			{
				Name:     "Discord + QUIC",
				Domains:  []string{"discord.com"},
				ZapretL7: []string{"quic", "discord", "stun"},
				Action:   "zapret",
			},
			{
				Name:    "VPN",
				Domains: []string{"vpn.example"},
				Action:  "proxy",
				Node:    "sub/vpn",
			},
		},
	}

	// 1. Later VPN rule on UDP is NOT hijacked by earlier domainless Zapret L7 rule.
	vpnRes, err := Trace(cfg, []Node{node}, TraceRequest{Target: "vpn.example", Network: "udp", Port: 443, Protocol: "quic"})
	if err != nil {
		t.Fatal(err)
	}
	if vpnRes.Action != "proxy" || vpnRes.RuleIndex != 1 || vpnRes.OutboundTag != "sub/vpn" {
		t.Fatalf("expected VPN rule to win for vpn.example UDP, got %+v", vpnRes)
	}

	// 2. Unmatched raw UDP IP hits trailing Zapret L7 fallback and matches the discord/stun nfqws profile.
	voiceRes, err := Trace(cfg, []Node{node}, TraceRequest{Target: "198.51.100.20", Network: "udp", Port: 50005, Protocol: "discord"})
	if err != nil {
		t.Fatal(err)
	}
	if !voiceRes.Matched || voiceRes.Action != "zapret" || !strings.HasPrefix(voiceRes.Reason, "zapret L7 fallback") {
		t.Fatalf("expected trailing zapret L7 fallback match, got %+v", voiceRes)
	}
	if voiceRes.NFQWSProfile == nil || !voiceRes.NFQWSProfile.Matched || voiceRes.NFQWSProfile.Kind != "l7" || voiceRes.NFQWSProfile.Warning != "" {
		t.Fatalf("expected discord L7 nfqws profile match without warning, got %+v", voiceRes.NFQWSProfile)
	}

	// 3. Domain-bearing QUIC L7 profile is scoped with --hostlist: discord.com matches it, unrelated domain does NOT.
	discordQuic, err := Trace(cfg, []Node{node}, TraceRequest{Target: "media.discord.com", Network: "udp", Port: 443, Protocol: "quic"})
	if err != nil {
		t.Fatal(err)
	}
	if discordQuic.Action != "zapret" || discordQuic.RuleIndex != 0 || discordQuic.NFQWSProfile == nil || !discordQuic.NFQWSProfile.Matched || !strings.Contains(discordQuic.NFQWSProfile.Summary, "hostlist") {
		t.Fatalf("expected hostlist-scoped QUIC L7 match for discord.com, got %+v", discordQuic)
	}

	otherQuic, err := Trace(cfg, []Node{node}, TraceRequest{Target: "other.example", Network: "udp", Port: 443, Protocol: "quic"})
	if err != nil {
		t.Fatal(err)
	}
	if otherQuic.Action != "zapret" || !strings.HasPrefix(otherQuic.Reason, "zapret L7 fallback") {
		t.Fatalf("expected trailing fallback for other.example UDP, got %+v", otherQuic)
	}
	if otherQuic.NFQWSProfile == nil || otherQuic.NFQWSProfile.Matched {
		t.Fatalf("expected unrelated domain NOT to match hostlist-scoped QUIC profile, got %+v", otherQuic.NFQWSProfile)
	}

	// 4. Unrelated TCP traffic still falls through to default direct (trailing fallback is UDP-only).
	otherTCP, err := Trace(cfg, []Node{node}, TraceRequest{Target: "other.example", Network: "tcp", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	if otherTCP.Matched || otherTCP.Action != "direct" || otherTCP.Reason != "default" {
		t.Fatalf("expected default direct for unrelated TCP, got %+v", otherTCP)
	}
}

func TestTraceUnexpandedSetsDoNotBecomePureL4Wildcard(t *testing.T) {
	missingGeo := filepath.Join(t.TempDir(), "missing-geodata")
	missingLists := filepath.Join(t.TempDir(), "missing-lists")
	node := Node{Tag: "sub/vpn", Protocol: "freedom"}

	t.Run("proxy-block-direct-zapret-with-ports-and-network", func(t *testing.T) {
		cfg := Config{
			Default:      "direct",
			WANInterface: "eth0",
			ZapretArgs:   []string{"--filter-tcp=80,443", "--dpi-desync=multidisorder"},
			Rules: []Rule{
				{Name: "GeoProxy", Sets: []string{"geosite:example"}, Ports: []string{"443"}, Action: "proxy", Node: "sub/vpn"},
				{Name: "GeoBlock", Sets: []string{"geoip:blocked"}, Network: "udp", Ports: []string{"5353"}, Action: "block"},
				{Name: "GeoZapret", Sets: []string{"geosite:dpi"}, Ports: []string{"8443"}, Action: "zapret"},
				{Name: "GeoZapretTLS", Sets: []string{"geosite:tls"}, Ports: []string{"9443"}, ZapretL7: []string{"tls"}, Action: "zapret"},
				{Name: "GeoIPZapretDiscord", Sets: []string{"geoip:discord"}, Ports: []string{"50000-50100"}, ZapretL7: []string{"discord"}, Action: "zapret"},
				{Name: "MixedZapretDiscord", Sets: []string{"mixed:voice"}, Ports: []string{"50200-50300"}, ZapretL7: []string{"discord"}, Action: "zapret"},
				{Name: "MissingIPListZapret", Lists: []string{"missing_ips"}, Ports: []string{"50400-50500"}, ZapretL7: []string{"discord"}, Action: "zapret"},
			},
			Lists: []RuleList{
				{Name: "missing_ips", URL: "https://example.com/ips.txt", Kind: "ips"},
			},
		}

		reqs := []TraceRequest{
			{Target: "unrelated.example", Network: "tcp", Port: 443},
			{Target: "198.51.100.10", Network: "udp", Port: 5353},
			{Target: "unrelated.example", Network: "tcp", Port: 8443},
			{Target: "unrelated.example", Network: "tcp", Port: 9443, Protocol: "tls"},
			{Target: "198.51.100.20", Network: "udp", Port: 50010, Protocol: "discord"},
			{Target: "198.51.100.21", Network: "udp", Port: 50210, Protocol: "discord"},
			{Target: "198.51.100.22", Network: "udp", Port: 50410, Protocol: "discord"},
		}
		for _, req := range reqs {
			res, err := TraceWithAssets(cfg, []Node{node}, nil, missingGeo, missingLists, req)
			if err != nil {
				t.Fatalf("%+v: unexpected error: %v", req, err)
			}
			if res.Matched || res.Action != "direct" || res.Reason != "default" {
				t.Fatalf("%+v: unexpanded set/list matched unrelated traffic as %+v", req, res)
			}
			notes := strings.Join(res.Notes, "\n")
			if !strings.Contains(notes, "Geodatabase is not loaded") {
				t.Fatalf("%+v: expected missing geodatabase note, got %q", req, notes)
			}
		}

		plan, err := compileRoutingPlan(cfg, missingGeo, missingLists, func(r Rule, _ int) (string, string, string, error) {
			if r.Action == "zapret" {
				return "outboundTag", "__nadkop:zapret", "", nil
			}
			if r.Action == "proxy" {
				return "outboundTag", r.Node, "", nil
			}
			return "outboundTag", r.Action, "", nil
		}, true)
		if err != nil {
			t.Fatalf("compileRoutingPlan failed: %v", err)
		}
		if len(plan.rules) != 0 || len(plan.trailingRules) != 0 {
			t.Fatalf("expected no compiled inline or trailing rules for unexpanded assets, got rules=%v trailing=%v", plan.rules, plan.trailingRules)
		}
		if plan.zapretEnabled || len(plan.profilePorts) != 0 {
			t.Fatalf("expected no nfqws profiles or profilePorts for unexpanded assets, got zapretEnabled=%v profilePorts=%v args=%v", plan.zapretEnabled, plan.profilePorts, plan.nfqwsArgs)
		}
	})

	t.Run("unexpanded-set-does-not-create-l4-barrier", func(t *testing.T) {
		cfg := Config{
			Default:      "direct",
			WANInterface: "eth0",
			Rules: []Rule{
				{Name: "EarlyIP", IPs: []string{"203.0.113.0/24"}, Action: "direct"},
				{Name: "UnexpandedGeoSet", Sets: []string{"geoip:ru"}, Network: "tcp", Ports: []string{"443"}, Action: "direct"},
				{Name: "UnexpandedGeoZapretTLS", Sets: []string{"geosite:tls"}, Ports: []string{"443"}, ZapretL7: []string{"tls"}, Action: "zapret"},
				{Name: "LaterVPN", Domains: []string{"vpn.example"}, Action: "proxy", Node: "sub/vpn"},
			},
		}

		res, err := TraceWithAssets(cfg, []Node{node}, nil, missingGeo, missingLists, TraceRequest{Target: "vpn.example", Network: "tcp", Port: 443})
		if err != nil {
			t.Fatal(err)
		}
		if !res.Matched || !res.Hoisted || res.Action != "proxy" || res.RuleIndex != 3 || res.OutboundTag != "sub/vpn" {
			t.Fatalf("expected later proxy domain rule to hoist past unexpanded set rules, got %+v", res)
		}
	})

	t.Run("geosite-with-domainless-l7-is-not-pure-l4-barrier", func(t *testing.T) {
		cfg := Config{
			Default:      "direct",
			WANInterface: "eth0",
			Rules: []Rule{
				{Name: "EarlyIP", IPs: []string{"203.0.113.0/24"}, Action: "direct"},
				{Name: "GeoSiteDiscord", Sets: []string{"geosite:discord"}, Ports: []string{"50000-50100"}, ZapretL7: []string{"discord"}, Action: "zapret"},
				{Name: "LaterVPN", Domains: []string{"vpn.example"}, Action: "proxy", Node: "sub/vpn"},
			},
		}

		vpnRes, err := TraceWithAssets(cfg, []Node{node}, nil, missingGeo, missingLists, TraceRequest{Target: "vpn.example", Network: "udp", Port: 50010, Protocol: "discord"})
		if err != nil {
			t.Fatal(err)
		}
		if !vpnRes.Matched || !vpnRes.Hoisted || vpnRes.Action != "proxy" || vpnRes.RuleIndex != 2 {
			t.Fatalf("expected later VPN rule to hoist and not be hijacked as pure-L4, got %+v", vpnRes)
		}

		voiceRes, err := TraceWithAssets(cfg, []Node{node}, nil, missingGeo, missingLists, TraceRequest{Target: "198.51.100.30", Network: "udp", Port: 50010, Protocol: "discord"})
		if err != nil {
			t.Fatal(err)
		}
		if voiceRes.Action != "zapret" || !strings.HasPrefix(voiceRes.Reason, "zapret L7 fallback") {
			t.Fatalf("expected domain-only geosite + domainless L7 to still use trailing fallback (not pure-L4), got %+v", voiceRes)
		}
	})

	resolve := func(r Rule, _ int) (string, string, string, error) {
		if r.Action == "zapret" {
			return "outboundTag", "__nadkop:zapret", "", nil
		}
		if r.Action == "proxy" {
			return "outboundTag", r.Node, "", nil
		}
		return "outboundTag", r.Action, "", nil
	}

	t.Run("unknown-and-untyped-lists-do-not-leak-trailing-udp-wildcard", func(t *testing.T) {
		cfg := Config{
			Default:      "direct",
			WANInterface: "eth0",
			Rules: []Rule{
				{Name: "UnknownListZapret", Lists: []string{"unknown_list"}, Ports: []string{"50400-50500"}, ZapretL7: []string{"discord"}, Action: "zapret"},
				{Name: "UntypedListZapret", Lists: []string{"untyped_list"}, Ports: []string{"50600-50700"}, ZapretL7: []string{"discord"}, Action: "zapret"},
			},
			Lists: []RuleList{
				{Name: "untyped_list", URL: "https://example.com/list.txt", Kind: ""},
			},
		}

		plan, err := compileRoutingPlan(cfg, missingGeo, missingLists, resolve, true)
		if err != nil {
			t.Fatalf("compileRoutingPlan failed: %v", err)
		}
		if len(plan.rules) != 0 || len(plan.trailingRules) != 0 {
			t.Fatalf("expected no inline or trailing rules for unknown/untyped lists, got rules=%v trailing=%v", plan.rules, plan.trailingRules)
		}
		if plan.zapretEnabled || len(plan.profilePorts) != 0 {
			t.Fatalf("expected no nfqws profiles or profilePorts for unknown/untyped lists, got zapretEnabled=%v profilePorts=%v args=%v", plan.zapretEnabled, plan.profilePorts, plan.nfqwsArgs)
		}

		for _, port := range []int{50450, 50650} {
			res, err := TraceWithAssets(cfg, []Node{node}, nil, missingGeo, missingLists, TraceRequest{Target: "198.51.100.40", Network: "udp", Port: port, Protocol: "discord"})
			if err != nil {
				t.Fatalf("port %d: unexpected error: %v", port, err)
			}
			if res.Matched || res.Action != "direct" || res.Reason != "default" {
				t.Fatalf("port %d: unknown/untyped list matched unrelated traffic as %+v", port, res)
			}
		}
	})

	t.Run("invalid-unknown-blank-sets-do-not-leak-trailing-udp-wildcard", func(t *testing.T) {
		cfg := Config{
			Default:      "direct",
			WANInterface: "eth0",
			Rules: []Rule{
				{Name: "BogusSetZapret", Sets: []string{"bogus:foo"}, Ports: []string{"50400-50500"}, ZapretL7: []string{"discord"}, Action: "zapret"},
				{Name: "BlankSetZapret", Sets: []string{"  "}, Ports: []string{"50600-50700"}, ZapretL7: []string{"discord"}, Action: "zapret"},
			},
		}

		plan, err := compileRoutingPlan(cfg, missingGeo, missingLists, resolve, true)
		if err != nil {
			t.Fatalf("compileRoutingPlan failed: %v", err)
		}
		if len(plan.rules) != 0 || len(plan.trailingRules) != 0 {
			t.Fatalf("expected no inline or trailing rules for bogus/blank sets, got rules=%v trailing=%v", plan.rules, plan.trailingRules)
		}
		if plan.zapretEnabled || len(plan.profilePorts) != 0 {
			t.Fatalf("expected no nfqws profiles or profilePorts for bogus/blank sets, got zapretEnabled=%v profilePorts=%v args=%v", plan.zapretEnabled, plan.profilePorts, plan.nfqwsArgs)
		}

		for _, port := range []int{50450, 50650} {
			res, err := TraceWithAssets(cfg, []Node{node}, nil, missingGeo, missingLists, TraceRequest{Target: "198.51.100.41", Network: "udp", Port: port, Protocol: "discord"})
			if err != nil {
				t.Fatalf("port %d: unexpected error: %v", port, err)
			}
			if res.Matched || res.Action != "direct" || res.Reason != "default" {
				t.Fatalf("port %d: bogus/blank set matched unrelated traffic as %+v", port, res)
			}
		}
	})

	t.Run("geosite-mixed-l7-omits-unscoped-domain-bearing-profiles", func(t *testing.T) {
		cfg := Config{
			Default:      "direct",
			WANInterface: "eth0",
			Rules: []Rule{
				{Name: "GeoSiteMixed", Sets: []string{"geosite:discord"}, Ports: []string{"443"}, ZapretL7: []string{"tls", "quic", "discord"}, Action: "zapret"},
			},
		}

		plan, err := compileRoutingPlan(cfg, missingGeo, missingLists, resolve, true)
		if err != nil {
			t.Fatalf("compileRoutingPlan failed: %v", err)
		}
		joinedArgs := strings.Join(plan.nfqwsArgs, " ")
		if strings.Contains(joinedArgs, "tls") || strings.Contains(joinedArgs, "quic") {
			t.Fatalf("expected no unscoped tls/quic L7 profiles in nfqwsArgs, got %v", plan.nfqwsArgs)
		}
		if !strings.Contains(joinedArgs, "--filter-udp=443 --filter-l7=discord") {
			t.Fatalf("expected UDP discord profile in nfqwsArgs, got %v", plan.nfqwsArgs)
		}
		if len(plan.profilePorts["tcp"]) != 0 {
			t.Fatalf("expected empty profilePorts[tcp], got %v", plan.profilePorts["tcp"])
		}
		if len(plan.profilePorts["udp"]) != 1 || plan.profilePorts["udp"][0] != "443" {
			t.Fatalf("expected profilePorts[udp]=[443], got %v", plan.profilePorts["udp"])
		}
	})

	t.Run("compileRoutingPlan-respects-inactive-conditions-for-pure-l4", func(t *testing.T) {
		transportOn := true
		cfg := Config{
			Default:      "direct",
			WANInterface: "eth0",
			Rules: []Rule{
				{
					Name:       "StaleSetsInactive",
					Sets:       []string{"geosite:missing"},
					Network:    "udp",
					Ports:      []string{"5353"},
					Action:     "block",
					Conditions: &RuleConditions{Sets: false, Transport: &transportOn},
				},
			},
		}

		plan, err := compileRoutingPlan(cfg, missingGeo, missingLists, resolve, false)
		if err != nil {
			t.Fatalf("compileRoutingPlan failed: %v", err)
		}
		if len(plan.rules) != 1 || len(plan.ruleMeta) != 1 || plan.ruleMeta[0].kind != "l4" {
			t.Fatalf("expected single pure-L4 compiled rule when Conditions.Sets is false, got rules=%v meta=%+v", plan.rules, plan.ruleMeta)
		}
		if plan.ruleMeta[0].network != "udp" || plan.ruleMeta[0].port != "5353" {
			t.Fatalf("expected udp/5353 pure-L4 metadata, got %+v", plan.ruleMeta[0])
		}
	})
}
