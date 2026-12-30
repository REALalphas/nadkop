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

	// 4 out of 6 covered = 66% -> no rule-level finding, 4 per-item findings (SafeToMove=false because moving would shadow Rule 1).
	belowThreshold := Config{Rules: []Rule{
		{Domains: []string{"a.test", "b.test", "c.test", "d.test"}, Action: "direct"},
		{Domains: []string{"a.test", "b.test", "c.test", "d.test", "e.test", "f.test"}, Action: "block"},
	}}
	got = AnalyzeRuleShadowingWithDB(belowThreshold, nil)
	if len(got) != 4 {
		t.Fatalf("expected 4 per-item findings below 80%% rule overlap, got %+v", got)
	}
	for _, f := range got {
		if f.Scope != "item" || f.ItemKind != "domain" || f.OverlapPct != 100 || f.SafeToMove {
			t.Fatalf("unexpected per-item finding: %+v", f)
		}
	}

	// Duplicate broader entries must not double-count a single covered target.
	noDoubleCount := Config{Rules: []Rule{
		{Domains: []string{"google.com", "sub.google.com"}, Action: "direct"},
		{Domains: []string{"a.sub.google.com", "other.example"}, Action: "block"},
	}}
	got = AnalyzeRuleShadowingWithDB(noDoubleCount, nil)
	if len(got) != 1 || got[0].Scope != "item" || got[0].Item != "a.sub.google.com" || got[0].OverlapPct != 100 {
		t.Fatalf("expected only 1 per-item finding after deduped overlap (50%% rule), got %+v", got)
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
	if len(got) != 2 {
		t.Fatalf("expected 1 rule-level and 1 explicit item finding when geodata is missing, got %+v", got)
	}
	if got[0].Scope != "rule" || got[0].RuleIndex != 3 || got[0].ShadowedBy != 2 || got[0].Severity != "warning" {
		t.Fatalf("unexpected rule-level finding: %+v", got[0])
	}
	if got[1].Scope != "item" || got[1].RuleIndex != 4 || got[1].ShadowedBy != 2 || got[1].Item != "other.example.com" || got[1].ItemKind != "domain" {
		t.Fatalf("unexpected explicit item finding: %+v", got[1])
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
	got = AnalyzeRuleShadowingWithDB(withLists, nil)
	if len(got) != 1 || got[0].Scope != "item" || got[0].Item != "sub.example.com" || got[0].OverlapPct != 100 {
		t.Fatalf("expected no rule-level finding and 1 explicit item finding with unexpanded remote list, got %+v", got)
	}
}

func TestShadowingMixedLargeSetAndShadowedSmallSet(t *testing.T) {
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
	var bigDomains [][]byte
	for i := 0; i < 50; i++ {
		bigDomains = append(bigDomains, pbDomain(2, fmt.Sprintf("ad%d.example", i)))
	}
	video := pbEntry("VIDEO",
		pbDomain(2, "video.example"),
		pbDomain(2, "cdn.video.example"),
		pbDomain(2, "ads.video.example", "ads"),
	)
	bigAds := pbEntry("BIG-ADS", bigDomains...)
	site := append(video, bigAds...)
	cidr := append(pbString(1, []byte{198, 51, 100, 0}), pbInt(2, 24)...)
	ip := pbString(1, append(pbString(1, []byte("TEST")), pbString(2, cidr)...))
	if err := InstallGeoFiles(root, site, ip); err != nil {
		t.Fatal(err)
	}
	db, err := OpenGeoDatabase(root)
	if err != nil {
		t.Fatal(err)
	}

	cfg := Config{Rules: []Rule{
		{Name: "Streaming", Sets: []string{"geosite:video"}, Action: "proxy", NodeRef: "srv_11111111111111111111111111111111"},
		{Name: "Ads Block", Sets: []string{"geosite:big-ads", "geosite:video@ads"}, Action: "block"},
	}}
	got := AnalyzeRuleShadowingWithDB(cfg, db)
	if len(got) != 1 {
		t.Fatalf("expected 1 per-item finding for shadowed small set inside large rule, got %+v", got)
	}
	f := got[0]
	if f.Severity != "warning" || f.Scope != "item" || f.Item != "geosite:video@ads" || f.ItemKind != "set" {
		t.Fatalf("unexpected finding: %+v", f)
	}
	if f.RuleIndex != 1 || f.RuleName != "Ads Block" || f.ShadowedBy != 0 || f.ShadowedByName != "Streaming" {
		t.Fatalf("unexpected rule references: %+v", f)
	}
	if f.OverlapPct != 100 || f.OverlapCount != 1 || f.TotalCount != 1 || !f.SafeToMove {
		t.Fatalf("unexpected overlap/safeToMove: %+v", f)
	}
	if strings.Contains(f.Message, "srv_") {
		t.Fatalf("finding leaked server ID: %s", f.Message)
	}
	if !strings.Contains(f.Message, "geosite:video@ads") || !strings.Contains(f.Message, "move Rule 2 above Rule 1") {
		t.Fatalf("unexpected message: %s", f.Message)
	}
}

func TestShadowingPerItemSuppressionAndLists(t *testing.T) {
	// Same action/node suppresses per-item findings to prevent noise.
	sameAction := Config{Rules: []Rule{
		{Domains: []string{"a.test", "b.test"}, Action: "proxy", NodeRef: "srv_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{Domains: []string{"sub.a.test", "unrelated.test"}, Action: "proxy", NodeRef: "srv_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
	}}
	if got := AnalyzeRuleShadowingWithDB(sameAction, nil); len(got) != 0 {
		t.Fatalf("expected no per-item noise for same action/node, got %+v", got)
	}

	// Different node emits per-item warning without leaking node refs.
	diffNode := Config{Rules: []Rule{
		{Domains: []string{"a.test", "b.test"}, Action: "proxy", NodeRef: "srv_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{Domains: []string{"sub.a.test", "unrelated.test"}, Action: "proxy", NodeRef: "srv_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
	}}
	got := AnalyzeRuleShadowingWithDB(diffNode, nil)
	if len(got) != 1 || got[0].Scope != "item" || got[0].Item != "sub.a.test" || got[0].Severity != "warning" {
		t.Fatalf("expected 1 per-item warning for different node, got %+v", got)
	}

	// Disjoint L4 scopes suppress per-item findings.
	disjoint := Config{Rules: []Rule{
		{Domains: []string{"a.test"}, Network: "udp", Ports: []string{"443"}, Action: "direct"},
		{Domains: []string{"sub.a.test", "other.test"}, Network: "tcp", Ports: []string{"443"}, Action: "block"},
	}}
	if got := AnalyzeRuleShadowingWithDB(disjoint, nil); len(got) != 0 {
		t.Fatalf("expected no finding for disjoint L4 transport, got %+v", got)
	}

	// Exact list name shadowing caught even when remote list file is unexpanded.
	listShadow := Config{
		Lists: []RuleList{{Name: "shared-ads", URL: "https://example.org/ads.txt", Kind: "domains"}},
		Rules: []Rule{
			{Lists: []string{"shared-ads"}, Action: "direct"},
			{Lists: []string{"shared-ads"}, Domains: []string{"extra.test"}, Action: "block"},
		},
	}
	got = AnalyzeRuleShadowingWithDB(listShadow, nil)
	if len(got) != 1 || got[0].Scope != "item" || got[0].Item != "shared-ads" || got[0].ItemKind != "list" || got[0].OverlapPct != 100 {
		t.Fatalf("expected list item shadowing finding, got %+v", got)
	}
}

func TestShadowingHoistedOrderAndBarrierSafeToMove(t *testing.T) {
	// Pure-L4 barrier strictly between earlier and later sets SafeToMove=false.
	barrier := Config{Rules: []Rule{
		{Domains: []string{"example.com"}, Action: "direct"},
		{Network: "udp", Ports: []string{"50000-65535"}, Action: "zapret"},
		{Domains: []string{"sub.example.com"}, Action: "block"},
	}}
	got := AnalyzeRuleShadowingWithDB(barrier, nil)
	if len(got) != 1 || got[0].SafeToMove {
		t.Fatalf("expected SafeToMove=false across pure-L4 barrier, got %+v", got)
	}

	// Unexpanded or blank set with L4 transport is NOT a pure-L4 barrier.
	nonBarrier := Config{Rules: []Rule{
		{Domains: []string{"example.com"}, Action: "direct"},
		{Sets: []string{"geosite:missing"}, Network: "udp", Ports: []string{"50000-65535"}, Action: "zapret"},
		{Sets: []string{"  "}, Network: "tcp", Ports: []string{"443"}, Action: "zapret"},
		{Domains: []string{"sub.example.com"}, Action: "block"},
	}}
	got = AnalyzeRuleShadowingWithDB(nonBarrier, nil)
	if len(got) != 1 || !got[0].SafeToMove {
		t.Fatalf("expected SafeToMove=true across unexpanded/blank set rules, got %+v", got)
	}

	// Proxy domain rule hoisted above IP rule in the same segment preserves relative
	// domain order and relative IP order accurately.
	hoisted := Config{Rules: []Rule{
		{IPs: []string{"10.0.0.0/8"}, Action: "direct"},
		{Domains: []string{"example.com"}, Action: "block"},
		{IPs: []string{"10.1.0.0/16"}, Action: "block"},
		{Domains: []string{"sub.example.com"}, Action: "proxy", NodeRef: "srv_11111111111111111111111111111111"},
	}}
	got = AnalyzeRuleShadowingWithDB(hoisted, nil)
	if len(got) != 2 {
		t.Fatalf("expected 2 findings (IP rule 3 by rule 1, domain rule 4 by rule 2), got %+v", got)
	}
	if got[0].RuleIndex != 2 || got[0].ShadowedBy != 0 || got[1].RuleIndex != 3 || got[1].ShadowedBy != 1 {
		t.Fatalf("unexpected hoisted shadowing pairs: %+v", got)
	}

	// Moving a rule above another rule is unsafe if it would newly shadow an intermediate rule.
	intermediate := Config{Rules: []Rule{
		{Domains: []string{"alpha.test"}, Action: "direct"},
		{Domains: []string{"sub.beta.test"}, Action: "direct"},
		{Domains: []string{"sub.alpha.test", "beta.test"}, Action: "block"},
	}}
	got = AnalyzeRuleShadowingWithDB(intermediate, nil)
	if len(got) != 1 || got[0].Scope != "item" || got[0].Item != "sub.alpha.test" || got[0].SafeToMove {
		t.Fatalf("expected SafeToMove=false when move shadows intermediate rule, got %+v", got)
	}
}

func TestReadShadowingDraftLenient(t *testing.T) {
	// Accepts incomplete rules and unknown fields without rejecting the draft.
	draft := `{"unknown":true,"rules":[{"name":"Empty","domains":[],"action":"direct"},{"name":"Valid","domains":["example.com"],"action":"direct"},{"name":"Sub","domains":["sub.example.com"],"action":"block"}]}`
	cfg, err := ReadShadowingDraft(strings.NewReader(draft))
	if err != nil {
		t.Fatalf("expected lenient draft parse to succeed, got %v", err)
	}
	got := AnalyzeRuleShadowingWithDB(cfg, nil)
	if len(got) != 1 || got[0].RuleIndex != 2 || got[0].ShadowedBy != 1 {
		t.Fatalf("unexpected draft shadowing result: %+v", got)
	}
	if _, err := ReadShadowingDraft(strings.NewReader(`[]`)); err == nil {
		t.Fatal("expected non-object JSON draft to fail")
	}
}

func TestShadowingRemoteListExpansion(t *testing.T) {
	base := t.TempDir()
	geoDir := filepath.Join(base, "geodata")
	listsDir := filepath.Join(base, "lists")

	pbDomain := func(typ uint64, val string) []byte {
		return pbString(2, append(pbInt(1, typ), pbString(2, []byte(val))...))
	}
	site := pbString(1, append(pbString(1, []byte("VIDEO")), pbDomain(2, "video.example")...))
	cidr := append(pbString(1, []byte{198, 51, 100, 0}), pbInt(2, 24)...)
	ip := pbString(1, append(pbString(1, []byte("TEST")), pbString(2, cidr)...))
	if err := InstallGeoFiles(geoDir, site, ip); err != nil {
		t.Fatal(err)
	}

	domList := RuleList{Name: "my-domains", URL: "https://example.org/domains.txt", Kind: "domains"}
	if _, _, err := InstallRuleListFile(listsDir, domList, []byte("video.example\n")); err != nil {
		t.Fatal(err)
	}
	ipList := RuleList{Name: "my-ips", URL: "https://example.org/ips.txt", Kind: "ips"}
	if _, _, err := InstallRuleListFile(listsDir, ipList, []byte("198.51.100.0/24\n")); err != nil {
		t.Fatal(err)
	}
	missingList := RuleList{Name: "missing-list", URL: "https://example.org/missing.txt", Kind: "domains"}

	// Domain list -> explicit domain & geosite:video
	cfg := Config{
		Lists: []RuleList{domList},
		Rules: []Rule{
			{Lists: []string{"my-domains"}, Action: "direct"},
			{Domains: []string{"sub.video.example"}, Action: "block"},
			{Sets: []string{"geosite:video"}, Action: "proxy", Node: "p/a"},
		},
	}
	got := AnalyzeRuleShadowingWithAssets(cfg, geoDir, listsDir)
	if len(got) != 2 || got[0].RuleIndex != 1 || got[0].ShadowedBy != 0 || got[1].RuleIndex != 2 || got[1].ShadowedBy != 0 {
		t.Fatalf("expected domain list to shadow explicit domain and geosite, got %+v", got)
	}

	// geosite:video / explicit domain -> domain list (reverse direction)
	cfg = Config{
		Lists: []RuleList{domList},
		Rules: []Rule{
			{Sets: []string{"geosite:video"}, Action: "proxy", Node: "p/a"},
			{Lists: []string{"my-domains"}, Action: "block"},
		},
	}
	got = AnalyzeRuleShadowingWithAssets(cfg, geoDir, listsDir)
	if len(got) != 1 || got[0].RuleIndex != 1 || got[0].ShadowedBy != 0 || got[0].OverlapPct != 100 {
		t.Fatalf("expected geosite to shadow domain list, got %+v", got)
	}

	// IP list -> explicit CIDR & geoip:test
	cfg = Config{
		Lists: []RuleList{ipList},
		Rules: []Rule{
			{Lists: []string{"my-ips"}, Action: "direct"},
			{IPs: []string{"198.51.100.42"}, Action: "block"},
			{Sets: []string{"geoip:test"}, Action: "proxy", Node: "p/a"},
		},
	}
	got = AnalyzeRuleShadowingWithAssets(cfg, geoDir, listsDir)
	if len(got) != 2 || got[0].RuleIndex != 1 || got[0].ShadowedBy != 0 || got[1].RuleIndex != 2 || got[1].ShadowedBy != 0 {
		t.Fatalf("expected IP list to shadow explicit IP and geoip, got %+v", got)
	}

	// geoip:test -> IP list (reverse direction)
	cfg = Config{
		Lists: []RuleList{ipList},
		Rules: []Rule{
			{Sets: []string{"geoip:test"}, Action: "proxy", Node: "p/a"},
			{Lists: []string{"my-ips"}, Action: "block"},
		},
	}
	got = AnalyzeRuleShadowingWithAssets(cfg, geoDir, listsDir)
	if len(got) != 1 || got[0].RuleIndex != 1 || got[0].ShadowedBy != 0 || got[0].OverlapPct != 100 {
		t.Fatalf("expected geoip to shadow IP list, got %+v", got)
	}

	// Missing list file falls back gracefully to exact list-name matching.
	cfg = Config{
		Lists: []RuleList{missingList},
		Rules: []Rule{
			{Lists: []string{"missing-list"}, Action: "direct"},
			{Lists: []string{"missing-list"}, Domains: []string{"extra.example"}, Action: "block"},
		},
	}
	got = AnalyzeRuleShadowingWithAssets(cfg, geoDir, listsDir)
	if len(got) != 1 || got[0].Scope != "item" || got[0].Item != "missing-list" || got[0].ItemKind != "list" {
		t.Fatalf("expected graceful fallback to exact list-name matching, got %+v", got)
	}
}

func TestShadowingZapretL7PureL4AndEffectiveNetwork(t *testing.T) {
	// Zapret L7 rule with only domain-bearing TCP and no network/ports derives
	// inline network "tcp" and acts as a pure-L4 catch-all for TCP rules only.
	tlsOnly := Config{Rules: []Rule{
		{Name: "TLS Catchall", ZapretL7: []string{"tls"}, Action: "zapret"},
		{Name: "TCP Rule", Domains: []string{"example.com"}, Network: "tcp", Ports: []string{"443"}, Action: "block"},
		{Name: "UDP Rule", Domains: []string{"udp.example.com"}, Network: "udp", Ports: []string{"443"}, Action: "block"},
		{Name: "Any Rule", Domains: []string{"any.example.com"}, Action: "block"},
	}}
	got := AnalyzeRuleShadowingWithDB(tlsOnly, nil)
	if len(got) != 1 {
		t.Fatalf("expected only TCP rule to be shadowed by TLS-only zapret catch-all, got %+v", got)
	}
	if got[0].RuleIndex != 1 || got[0].ShadowedBy != 0 || got[0].OverlapPct != 100 || got[0].SafeToMove {
		t.Fatalf("unexpected TLS catch-all finding: %+v", got[0])
	}

	// Zapret L7 rule covering both TCP and UDP without network/ports derives "tcp,udp"
	// and shadows unconstrained rules as well.
	tcpUDP := Config{Rules: []Rule{
		{ZapretL7: []string{"tls", "quic"}, Action: "zapret"},
		{Domains: []string{"example.com"}, Action: "block"},
	}}
	got = AnalyzeRuleShadowingWithDB(tcpUDP, nil)
	if len(got) != 1 || got[0].RuleIndex != 1 || got[0].ShadowedBy != 0 || got[0].OverlapPct != 100 || got[0].SafeToMove {
		t.Fatalf("expected tcp,udp zapret L7 catch-all to shadow unconstrained rule, got %+v", got)
	}

	// Mixed network "tcp,udp" with ["tls", "stun"] narrows inline network to "tcp"
	// (deferring domainless stun UDP to trailing fallback).
	mixedTCP := Config{Rules: []Rule{
		{Network: "tcp,udp", ZapretL7: []string{"tls", "stun"}, Action: "zapret"},
		{Domains: []string{"example.com"}, Network: "tcp", Ports: []string{"443"}, Action: "block"},
	}}
	got = AnalyzeRuleShadowingWithDB(mixedTCP, nil)
	if len(got) != 1 || got[0].RuleIndex != 1 || got[0].ShadowedBy != 0 || got[0].OverlapPct != 100 || got[0].SafeToMove {
		t.Fatalf("expected mixed tcp,udp [tls,stun] to shadow TCP rule inline, got %+v", got)
	}
	mixedUDP := Config{Rules: []Rule{
		{Network: "tcp,udp", ZapretL7: []string{"tls", "stun"}, Action: "zapret"},
		{Domains: []string{"example.com"}, Network: "udp", Ports: []string{"443"}, Action: "block"},
	}}
	if got := AnalyzeRuleShadowingWithDB(mixedUDP, nil); len(got) != 0 {
		t.Fatalf("expected mixed tcp,udp [tls,stun] NOT to shadow UDP rule inline, got %+v", got)
	}

	// Pure-L4 Zapret L7 rule without network/ports creates a barrier that blocks SafeToMove.
	l7Barrier := Config{Rules: []Rule{
		{Domains: []string{"example.com"}, Action: "direct"},
		{ZapretL7: []string{"tls"}, Action: "zapret"},
		{Domains: []string{"sub.example.com"}, Action: "block"},
	}}
	got = AnalyzeRuleShadowingWithDB(l7Barrier, nil)
	if len(got) != 1 || got[0].RuleIndex != 2 || got[0].ShadowedBy != 0 || got[0].SafeToMove {
		t.Fatalf("expected SafeToMove=false across Zapret L7 pure-L4 barrier, got %+v", got)
	}

	// Same barrier with a mixed tcp,udp + [tls,stun] rule also blocks SafeToMove.
	mixedBarrier := Config{Rules: []Rule{
		{Domains: []string{"example.com"}, Action: "direct"},
		{Network: "tcp,udp", ZapretL7: []string{"tls", "stun"}, Action: "zapret"},
		{Domains: []string{"sub.example.com"}, Action: "block"},
	}}
	got = AnalyzeRuleShadowingWithDB(mixedBarrier, nil)
	if len(got) != 1 || got[0].RuleIndex != 2 || got[0].ShadowedBy != 0 || got[0].SafeToMove {
		t.Fatalf("expected SafeToMove=false across mixed Zapret L7 barrier, got %+v", got)
	}

	// Purely domainless Zapret L7 rule (deferred to trailing fallback) is NOT an inline barrier
	// and does not shadow inline rules.
	deferred := Config{Rules: []Rule{
		{Domains: []string{"example.com"}, Action: "direct"},
		{ZapretL7: []string{"stun"}, Action: "zapret"},
		{Domains: []string{"sub.example.com"}, Network: "udp", Ports: []string{"3478"}, Action: "block"},
	}}
	got = AnalyzeRuleShadowingWithDB(deferred, nil)
	if len(got) != 1 || got[0].RuleIndex != 2 || got[0].ShadowedBy != 0 || !got[0].SafeToMove {
		t.Fatalf("expected deferred domainless zapret L7 rule not to block SafeToMove or shadow inline, got %+v", got)
	}

	// Earlier domain rule takes precedence over later pure-L4 rule in compiled order,
	// while SafeToMove remains false because the pure-L4 barrier sits between them.
	orderCheck := Config{Rules: []Rule{
		{Domains: []string{"example.com"}, Action: "direct"},
		{ZapretL7: []string{"tls"}, Action: "zapret"},
		{Domains: []string{"sub.example.com"}, Network: "tcp", Ports: []string{"443"}, Action: "block"},
	}}
	got = AnalyzeRuleShadowingWithDB(orderCheck, nil)
	if len(got) != 1 || got[0].RuleIndex != 2 || got[0].ShadowedBy != 0 || got[0].SafeToMove {
		t.Fatalf("expected earlier domain rule to take precedence with SafeToMove=false, got %+v", got)
	}

	// Direct AnalyzeRuleShadowingWithDB call with unnormalized ZapretL7 still agrees with compile.go.
	unnormalized := Config{Rules: []Rule{
		{Network: " TCP , UDP ", ZapretL7: []string{"TLS, STUN", "tls"}, Action: "zapret"},
		{Domains: []string{"example.com"}, Network: "tcp", Ports: []string{"443"}, Action: "block"},
		{Domains: []string{"udp.example.com"}, Network: "udp", Ports: []string{"443"}, Action: "block"},
	}}
	got = AnalyzeRuleShadowingWithDB(unnormalized, nil)
	if len(got) != 1 || got[0].RuleIndex != 1 || got[0].ShadowedBy != 0 || got[0].SafeToMove {
		t.Fatalf("expected unnormalized ZapretL7/Network to resolve inline tcp only, got %+v", got)
	}

	// Direct AnalyzeRuleShadowingWithDB calls with unnormalized Ports must use
	// normalized activeRules transport (not raw strings.Join).
	for _, rawPorts := range [][]string{{"443,"}, {"443", ""}} {
		unnormCatchall := Config{Rules: []Rule{
			{Network: "tcp,udp", ZapretL7: []string{"tls", "stun"}, Ports: rawPorts, Action: "zapret"},
			{Domains: []string{"example.com"}, Network: "tcp", Ports: []string{"443"}, Action: "block"},
			{Domains: []string{"udp.example.com"}, Network: "udp", Ports: []string{"443"}, Action: "block"},
		}}
		got = AnalyzeRuleShadowingWithDB(unnormCatchall, nil)
		if len(got) != 1 || got[0].RuleIndex != 1 || got[0].ShadowedBy != 0 || got[0].OverlapPct != 100 || got[0].SafeToMove {
			t.Fatalf("expected unnormalized Ports %v on Zapret L7 catch-all to shadow TCP:443 only, got %+v", rawPorts, got)
		}
	}

	// Intermediate rule with unnormalized Ports must still prevent false SafeToMove=true.
	unnormIntermediate := Config{Rules: []Rule{
		{Domains: []string{"alpha.test"}, Action: "direct"},
		{Domains: []string{"sub.beta.test"}, Ports: []string{"443,"}, Action: "direct"},
		{Domains: []string{"sub.alpha.test", "beta.test"}, Ports: []string{"443"}, Action: "block"},
	}}
	got = AnalyzeRuleShadowingWithDB(unnormIntermediate, nil)
	if len(got) != 1 || got[0].RuleIndex != 2 || got[0].ShadowedBy != 0 || got[0].Scope != "item" || got[0].Item != "sub.alpha.test" || got[0].SafeToMove {
		t.Fatalf("expected SafeToMove=false with unnormalized intermediate Ports, got %+v", got)
	}

	// Pure-L4 Zapret L7 rule BEFORE a domain rule takes precedence (ShadowedBy == 0).
	l4BeforeDomain := Config{Rules: []Rule{
		{ZapretL7: []string{"tls"}, Action: "zapret"},
		{Domains: []string{"example.com"}, Action: "direct"},
		{Domains: []string{"sub.example.com"}, Network: "tcp", Ports: []string{"443"}, Action: "block"},
	}}
	got = AnalyzeRuleShadowingWithDB(l4BeforeDomain, nil)
	if len(got) != 1 || got[0].RuleIndex != 2 || got[0].ShadowedBy != 0 || got[0].SafeToMove {
		t.Fatalf("expected pure-L4 rule at index 0 to take precedence over domain rule, got %+v", got)
	}

	// Mixed ["tls", "unknown"] narrows inline to "tcp" (catches TCP, not UDP).
	tlsUnknownTCP := Config{Rules: []Rule{
		{ZapretL7: []string{"tls", "unknown"}, Action: "zapret"},
		{Domains: []string{"example.com"}, Network: "tcp", Ports: []string{"443"}, Action: "block"},
		{Domains: []string{"udp.example.com"}, Network: "udp", Ports: []string{"443"}, Action: "block"},
	}}
	got = AnalyzeRuleShadowingWithDB(tlsUnknownTCP, nil)
	if len(got) != 1 || got[0].RuleIndex != 1 || got[0].ShadowedBy != 0 || got[0].OverlapPct != 100 || got[0].SafeToMove {
		t.Fatalf("expected [tls,unknown] to shadow TCP inline only, got %+v", got)
	}

	// Purely domainless ["unknown"] is fully deferred to trailing fallback and is not a barrier.
	unknownOnly := Config{Rules: []Rule{
		{Domains: []string{"example.com"}, Action: "direct"},
		{ZapretL7: []string{"unknown"}, Action: "zapret"},
		{Domains: []string{"sub.example.com"}, Network: "tcp", Ports: []string{"443"}, Action: "block"},
	}}
	got = AnalyzeRuleShadowingWithDB(unknownOnly, nil)
	if len(got) != 1 || got[0].RuleIndex != 2 || got[0].ShadowedBy != 0 || !got[0].SafeToMove {
		t.Fatalf("expected [unknown] Zapret L7 rule to be deferred and not block SafeToMove, got %+v", got)
	}
}

func TestReadShadowingDraftNormalizesZapretL7(t *testing.T) {
	draft := `{"rules":[
		{"name":"L7","zapretL7":["TLS, QUIC","tls"],"action":"zapret"},
		{"name":"Later","domains":["example.com"],"action":"block"}
	]}`
	cfg, err := ReadShadowingDraft(strings.NewReader(draft))
	if err != nil {
		t.Fatalf("expected draft parse to succeed, got %v", err)
	}
	if got := strings.Join(cfg.Rules[0].ZapretL7, ","); got != "tls,quic" {
		t.Fatalf("expected normalized zapretL7 tls,quic, got %q", got)
	}
	findings := AnalyzeRuleShadowingWithDB(cfg, nil)
	if len(findings) != 1 || findings[0].RuleIndex != 1 || findings[0].ShadowedBy != 0 || findings[0].SafeToMove {
		t.Fatalf("expected normalized draft ZapretL7 catch-all to shadow later rule, got %+v", findings)
	}

	// Invalid ZapretL7 remains accepted leniently by ReadShadowingDraft.
	invalidDraft := `{"rules":[{"zapretL7":["not-a-proto"],"action":"zapret"}]}`
	if _, err := ReadShadowingDraft(strings.NewReader(invalidDraft)); err != nil {
		t.Fatalf("expected invalid zapretL7 draft to parse leniently, got %v", err)
	}
}
