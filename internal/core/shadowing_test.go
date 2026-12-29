package core

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func shadowingGeoFixture(t *testing.T) *GeoDatabase {
	t.Helper()
	root := t.TempDir()
	pbDomain := func(typ uint64, val string, attrs ...string) []byte {
		b := append(pbInt(1, typ), pbString(2, []byte(val))...)
		for _, a := range attrs {
			b = append(b, pbString(3, pbString(1, []byte(a)))...)
		}
		return pbString(2, b)
	}
	pbEntry := func(code string, domains ...[]byte) []byte {
		e := pbString(1, []byte(code))
		for _, d := range domains {
			e = append(e, d...)
		}
		return pbString(1, e)
	}

	google := pbEntry("GOOGLE",
		pbDomain(2, "google.com"),
		pbDomain(2, "youtube.com"),
		pbDomain(2, "googlevideo.com"),
		pbDomain(2, "ytimg.com"),
		pbDomain(2, "ads.youtube.com", "ads"),
	)
	youtube := pbEntry("YOUTUBE",
		pbDomain(2, "youtube.com"),
		pbDomain(2, "googlevideo.com"),
		pbDomain(2, "ytimg.com"),
		pbDomain(2, "ads.youtube.com", "ads"),
	)
	site := append(google, youtube...)
	cidr := append(pbString(1, []byte{198, 51, 100, 0}), pbInt(2, 24)...)
	ip := pbString(1, append(pbString(1, []byte("TEST")), pbString(2, cidr)...))
	if err := InstallGeoFiles(root, site, ip); err != nil {
		t.Fatal(err)
	}
	db, err := OpenGeoDatabase(root)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func TestShadowingNarrowerAboveBroaderEmitsNothing(t *testing.T) {
	db := shadowingGeoFixture(t)
	cfg := Config{Rules: []Rule{
		{Sets: []string{"geosite:youtube@ads"}, Action: "block"},
		{Sets: []string{"geosite:youtube"}, Action: "proxy", Node: "p/a"},
		{Domains: []string{"sub.example.com"}, Action: "direct"},
		{Domains: []string{"example.com"}, Action: "proxy", Node: "p/b"},
		{IPs: []string{"10.1.0.0/16"}, Action: "direct"},
		{IPs: []string{"10.0.0.0/8"}, Action: "block"},
		{IPs: []string{"2001:db8:1::/48"}, Action: "direct"},
		{IPs: []string{"2001:db8::/32"}, Action: "block"},
	}}
	if got := AnalyzeRuleShadowingWithDB(cfg, db); len(got) != 0 {
		t.Fatalf("expected no findings for narrower-above-broader exceptions, got %+v", got)
	}
}

func TestShadowingBroaderDomainAboveSubdomainWarns(t *testing.T) {
	cfg := Config{Rules: []Rule{
		{Domains: []string{"domain:example.com"}, Action: "direct"},
		{Domains: []string{"sub.example.com"}, Action: "proxy", Node: "p/a"},
		{Domains: []string{"a.b.example.com"}, Action: "block"},
		{Domains: []string{"notexample.com"}, Action: "block"},
	}}
	got := AnalyzeRuleShadowingWithDB(cfg, nil)
	if len(got) != 2 {
		t.Fatalf("expected 2 findings, got %+v", got)
	}
	for idx, wantRule := range []int{1, 2} {
		f := got[idx]
		if f.Severity != "warning" || f.RuleIndex != wantRule || f.ShadowedBy != 0 || f.OverlapPct != 100 {
			t.Fatalf("unexpected finding %d: %+v", idx, f)
		}
	}
}

func TestShadowingFullDomainSemantics(t *testing.T) {
	// full:example.com above subdomains and domain:example.com emits nothing.
	noShadow := Config{Rules: []Rule{
		{Domains: []string{"full:example.com"}, Action: "direct"},
		{Domains: []string{"sub.example.com"}, Action: "proxy", Node: "p/a"},
		{Domains: []string{"full:other.example.com"}, Action: "block"},
		{Domains: []string{"domain:example.com"}, Action: "block"},
	}}
	if got := AnalyzeRuleShadowingWithDB(noShadow, nil); len(got) != 0 {
		t.Fatalf("expected full: not to shadow subdomains or domain:, got %+v", got)
	}

	// full:example.com above exact full:example.com with different action warns.
	exactShadow := Config{Rules: []Rule{
		{Domains: []string{"full:example.com"}, Action: "direct"},
		{Domains: []string{"full:example.com"}, Action: "proxy", Node: "p/b"},
	}}
	got := AnalyzeRuleShadowingWithDB(exactShadow, nil)
	if len(got) != 1 || got[0].Severity != "warning" || got[0].RuleIndex != 1 || got[0].ShadowedBy != 0 || got[0].OverlapPct != 100 {
		t.Fatalf("expected exact full: vs full: warning, got %+v", got)
	}
}

func TestShadowingGeositeGoogleAboveYoutubeDifferentNode(t *testing.T) {
	db := shadowingGeoFixture(t)
	cfg := Config{Rules: []Rule{
		{Sets: []string{"geosite:google"}, Action: "proxy", NodeRef: "srv_11111111111111111111111111111111"},
		{Sets: []string{"geosite:youtube"}, Action: "proxy", NodeRefs: []string{"srv_22222222222222222222222222222222", "srv_33333333333333333333333333333333"}},
	}}
	got := AnalyzeRuleShadowingWithDB(cfg, db)
	if len(got) != 1 {
		t.Fatalf("expected 1 finding, got %+v", got)
	}
	f := got[0]
	if f.Severity != "warning" || f.RuleIndex != 1 || f.ShadowedBy != 0 || f.OverlapPct != 100 {
		t.Fatalf("unexpected finding: %+v", f)
	}
	if strings.Contains(f.Message, "srv_") {
		t.Fatalf("finding leaked server reference: %s", f.Message)
	}
}

func TestShadowingOverlapThreshold(t *testing.T) {
	// 4 out of 5 covered = 80% -> warning
	atThreshold := Config{Rules: []Rule{
		{Domains: []string{"a.test", "b.test", "c.test", "d.test"}, Action: "direct"},
		{Domains: []string{"a.test", "b.test", "c.test", "d.test", "e.test"}, Action: "block"},
	}}
	got := AnalyzeRuleShadowingWithDB(atThreshold, nil)
	if len(got) != 1 || got[0].Severity != "warning" || got[0].OverlapPct != 80 {
		t.Fatalf("expected 80%% warning, got %+v", got)
	}

	// 4 out of 6 covered = 66% -> no warning
	belowThreshold := Config{Rules: []Rule{
		{Domains: []string{"a.test", "b.test", "c.test", "d.test"}, Action: "direct"},
		{Domains: []string{"a.test", "b.test", "c.test", "d.test", "e.test", "f.test"}, Action: "block"},
	}}
	if got := AnalyzeRuleShadowingWithDB(belowThreshold, nil); len(got) != 0 {
		t.Fatalf("expected no finding below 80%% overlap, got %+v", got)
	}

	// Duplicate broader entries must not double-count a single covered target.
	noDoubleCount := Config{Rules: []Rule{
		{Domains: []string{"google.com", "sub.google.com"}, Action: "direct"},
		{Domains: []string{"a.sub.google.com", "other.example"}, Action: "block"},
	}}
	if got := AnalyzeRuleShadowingWithDB(noDoubleCount, nil); len(got) != 0 {
		t.Fatalf("expected no finding after deduped overlap (50%%), got %+v", got)
	}
}

func TestShadowingSameActionAndNodeEmitsInfo(t *testing.T) {
	cfg := Config{Rules: []Rule{
		{Domains: []string{"example.com"}, Action: "proxy", NodeRef: "srv_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{Domains: []string{"sub.example.com"}, Action: "proxy", NodeRef: "srv_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{Domains: []string{"direct.test"}, Action: "direct"},
		{Domains: []string{"sub.direct.test"}, Action: "direct"},
		{Domains: []string{"pool.test"}, Action: "proxy", NodeRefs: []string{"srv_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "srv_cccccccccccccccccccccccccccccccc"}, Selection: &SelectionSettings{Mode: "url", URL: "https://secret.example/check?token=xyz"}},
		{Domains: []string{"sub.pool.test"}, Action: "proxy", NodeRefs: []string{"srv_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "srv_cccccccccccccccccccccccccccccccc"}, Selection: &SelectionSettings{Mode: "url", URL: "https://secret.example/check?token=xyz"}},
	}}
	got := AnalyzeRuleShadowingWithDB(cfg, nil)
	if len(got) != 3 {
		t.Fatalf("expected 3 info findings, got %+v", got)
	}
	for _, f := range got {
		if f.Severity != "info" {
			t.Fatalf("expected info severity, got %+v", f)
		}
		if strings.Contains(f.Message, "secret.example") || strings.Contains(f.Message, "token=") || strings.Contains(f.Message, "srv_") {
			t.Fatalf("finding leaked sensitive detail: %s", f.Message)
		}
	}

	// Same pool with different probe URL -> warning, still no URL leaked.
	diffURL := Config{Rules: []Rule{
		{Domains: []string{"pool.test"}, Action: "proxy", NodeRefs: []string{"srv_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "srv_cccccccccccccccccccccccccccccccc"}, Selection: &SelectionSettings{Mode: "url", URL: "https://one.example/secret-token"}},
		{Domains: []string{"sub.pool.test"}, Action: "proxy", NodeRefs: []string{"srv_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "srv_cccccccccccccccccccccccccccccccc"}, Selection: &SelectionSettings{Mode: "url", URL: "https://two.example/other-token"}},
	}}
	got = AnalyzeRuleShadowingWithDB(diffURL, nil)
	if len(got) != 1 || got[0].Severity != "warning" {
		t.Fatalf("expected warning for differing pool selection URL, got %+v", got)
	}
	if strings.Contains(got[0].Message, "http") || strings.Contains(got[0].Message, "token") {
		t.Fatalf("finding leaked probe URL: %s", got[0].Message)
	}
}

func TestShadowingIPv4AndIPv6CIDRContainment(t *testing.T) {
	cfg := Config{Rules: []Rule{
		{IPs: []string{"10.0.0.0/8"}, Action: "direct"},
		{IPs: []string{"10.1.0.0/16"}, Action: "block"},
		{IPs: []string{"10.2.3.4"}, Action: "proxy", Node: "p/a"},
		{IPs: []string{"2001:db8::/32"}, Action: "direct"},
		{IPs: []string{"2001:db8:abcd::/48"}, Action: "block"},
		{IPs: []string{"2001:db8::1"}, Action: "proxy", Node: "p/a"},
		{IPs: []string{"0.0.0.0/0"}, Action: "direct"},
		{IPs: []string{"2001:db9::/32"}, Action: "block"},
	}}
	got := AnalyzeRuleShadowingWithDB(cfg, nil)
	if len(got) != 4 {
		t.Fatalf("expected 4 CIDR shadowing findings, got %+v", got)
	}
	want := [][2]int{{1, 0}, {2, 0}, {4, 3}, {5, 3}}
	for i, w := range want {
		if got[i].RuleIndex != w[0] || got[i].ShadowedBy != w[1] || got[i].Severity != "warning" || got[i].OverlapPct != 100 {
			t.Fatalf("finding %d mismatch: got %+v, want rule %d shadowedBy %d", i, got[i], w[0], w[1])
		}
	}
}

func TestShadowingMissingGeodataHandledGracefully(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	cfg := Config{Rules: []Rule{
		{Sets: []string{"geosite:google"}, Action: "direct"},
		{Sets: []string{"geosite:youtube"}, Action: "block"},
		{Domains: []string{"example.com"}, Action: "direct"},
		{Domains: []string{"sub.example.com"}, Action: "block"},
		{Domains: []string{"other.example.com"}, Sets: []string{"geosite:missing"}, Action: "block"},
	}}
	got := AnalyzeRuleShadowing(cfg, missing)
	if len(got) != 1 || got[0].RuleIndex != 3 || got[0].ShadowedBy != 2 || got[0].Severity != "warning" {
		t.Fatalf("expected only domain-only finding when geodata is missing, got %+v", got)
	}
}

func TestTransportCoversAndShadowingSuppression(t *testing.T) {
	cases := []struct {
		name string
		a, b RuleTransport
		want bool
	}{
		{"empty-covers-empty", RuleTransport{}, RuleTransport{}, true},
		{"empty-covers-specific", RuleTransport{}, RuleTransport{Network: "tcp", Ports: "443"}, true},
		{"tcp-does-not-cover-empty", RuleTransport{Network: "tcp"}, RuleTransport{}, false},
		{"udp-does-not-cover-tcp", RuleTransport{Network: "udp"}, RuleTransport{Network: "tcp"}, false},
		{"tcp-udp-covers-tcp", RuleTransport{Network: "tcp,udp"}, RuleTransport{Network: "tcp"}, true},
		{"tcp-udp-covers-empty-net", RuleTransport{Network: "udp,tcp"}, RuleTransport{}, true},
		{"tcp-udp-does-not-cover-icmp", RuleTransport{Network: "tcp,udp"}, RuleTransport{Network: "icmp"}, false},
		{"port-range-contains-subrange", RuleTransport{Ports: "1000-2000"}, RuleTransport{Ports: "1200-1500"}, true},
		{"port-range-does-not-contain-outside", RuleTransport{Ports: "1000-2000"}, RuleTransport{Ports: "999-1500"}, false},
		{"merged-adjacent-ranges", RuleTransport{Ports: "100-200,201-300"}, RuleTransport{Ports: "150-250"}, true},
		{"full-port-range-covers-empty", RuleTransport{Ports: "1-65535"}, RuleTransport{}, true},
		{"port-list-contains-single", RuleTransport{Ports: "80,443"}, RuleTransport{Ports: "443"}, true},
		{"port-list-missing-member", RuleTransport{Ports: "80,443"}, RuleTransport{Ports: "80,8080"}, false},
		{"invalid-port-a-false", RuleTransport{Ports: "bad"}, RuleTransport{Ports: "443"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := TransportCovers(tc.a, tc.b); got != tc.want {
				t.Fatalf("TransportCovers(%+v, %+v) = %v, want %v", tc.a, tc.b, got, tc.want)
			}
		})
	}

	// Analyzer suppresses warning when earlier rule's transport does not cover later rule's transport.
	cfg := Config{Rules: []Rule{
		{Domains: []string{"example.com"}, Action: "direct"},
		{Domains: []string{"sub.example.com"}, Action: "block"},
	}}
	if got := analyzeRuleShadowingWithTransports(cfg, nil, []RuleTransport{{Network: "udp", Ports: "443"}, {Network: "tcp", Ports: "443"}}); len(got) != 0 {
		t.Fatalf("expected non-overlapping transport to suppress shadowing, got %+v", got)
	}
	if got := analyzeRuleShadowingWithTransports(cfg, nil, []RuleTransport{{Network: "", Ports: "1000-2000"}, {Network: "tcp", Ports: "1200-1400"}}); len(got) != 1 {
		t.Fatalf("expected covering transport to emit shadowing, got %+v", got)
	}

	// Verify PR #17 Rule.Network / Rule.Ports fields are wired through AnalyzeRuleShadowingWithDB.
	l4NonOverlap := Config{Rules: []Rule{
		{Domains: []string{"example.com"}, Network: "udp", Ports: []string{"443"}, Action: "direct"},
		{Domains: []string{"sub.example.com"}, Network: "tcp", Ports: []string{"443"}, Action: "block"},
	}}
	if got := AnalyzeRuleShadowingWithDB(l4NonOverlap, nil); len(got) != 0 {
		t.Fatalf("expected non-overlapping Rule.Network/Ports to suppress shadowing, got %+v", got)
	}
	l4Overlap := Config{Rules: []Rule{
		{Domains: []string{"example.com"}, Ports: []string{"1000-2000"}, Action: "direct"},
		{Domains: []string{"sub.example.com"}, Network: "tcp", Ports: []string{"1200-1400"}, Action: "block"},
	}}
	if got := AnalyzeRuleShadowingWithDB(l4Overlap, nil); len(got) != 1 {
		t.Fatalf("expected covering Rule.Ports to emit shadowing, got %+v", got)
	}
	transportDisabled := false
	l4Disabled := Config{Rules: []Rule{
		{Domains: []string{"example.com"}, Network: "udp", Ports: []string{"443"}, Conditions: &RuleConditions{Domains: true, Transport: &transportDisabled}, Action: "direct"},
		{Domains: []string{"sub.example.com"}, Network: "tcp", Ports: []string{"443"}, Action: "block"},
	}}
	if got := AnalyzeRuleShadowingWithDB(l4Disabled, nil); len(got) != 1 {
		t.Fatalf("expected disabled earlier transport condition to cover later rule, got %+v", got)
	}
}

func TestShadowingCapAndDisabledConditions(t *testing.T) {
	rules := []Rule{{Domains: []string{"example.com"}, Action: "direct"}}
	for i := 0; i < 40; i++ {
		rules = append(rules, Rule{Domains: []string{fmt.Sprintf("s%d.example.com", i)}, Action: "block"})
	}
	got := AnalyzeRuleShadowingWithDB(Config{Rules: rules}, nil)
	if len(got) != MaxShadowingFindings {
		t.Fatalf("expected cap of %d findings, got %d", MaxShadowingFindings, len(got))
	}

	disabled := Config{Rules: []Rule{
		{Domains: []string{"example.com"}, Conditions: &RuleConditions{Domains: false}, Action: "direct"},
		{Domains: []string{"sub.example.com"}, Action: "block"},
	}}
	if got := AnalyzeRuleShadowingWithDB(disabled, nil); len(got) != 0 {
		t.Fatalf("expected disabled condition to produce no finding, got %+v", got)
	}

	withLists := Config{Rules: []Rule{
		{Domains: []string{"example.com"}, Action: "direct"},
		{Domains: []string{"sub.example.com"}, Lists: []string{"custom-list"}, Action: "block"},
	}}
	if got := AnalyzeRuleShadowingWithDB(withLists, nil); len(got) != 0 {
		t.Fatalf("expected unexpanded remote list rule to avoid false-positive shadowing, got %+v", got)
	}
}
