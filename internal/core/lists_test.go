package core

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestParseRuleListDomainsAndIPs(t *testing.T) {
	rawDomains := "\xEF\xBB\xBF# comment\n// slash comment\n\nExample.COM.\n*.sub.example.org\n.lead.example.net\ndomain:pref.example\nfull:Exact.Example.COM.\nexample.com\n"
	got, err := ParseRuleList([]byte(rawDomains), "domains")
	if err != nil {
		t.Fatalf("unexpected domain parse error: %v", err)
	}
	want := []string{
		"domain:example.com",
		"domain:sub.example.org",
		"domain:lead.example.net",
		"domain:pref.example",
		"full:exact.example.com",
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got domains %v, want %v", got, want)
	}

	rawIPs := "\xEF\xBB\xBF# IPs\n// comment\n1.1.1.1\n10.3.4.5/8\n2001:DB8::1/32\n1.1.1.1\n"
	gotIPs, err := ParseRuleList([]byte(rawIPs), "ips")
	if err != nil {
		t.Fatalf("unexpected IP parse error: %v", err)
	}
	wantIPs := []string{"1.1.1.1", "10.0.0.0/8", "2001:db8::/32"}
	if strings.Join(gotIPs, ",") != strings.Join(wantIPs, ",") {
		t.Fatalf("got ips %v, want %v", gotIPs, wantIPs)
	}
}

func TestParseRuleListRejectsInvalidAndLimits(t *testing.T) {
	badDomains := []string{
		"",
		"# only comments\n// none\n",
		"regexp:^foo$",
		"keyword:ads",
		"foo.*.bar",
		"https://example.com/path",
		"1.2.3.4",
		"bad\x00byte.example",
		string([]byte{0xff, 0xfe}),
	}
	for _, sample := range badDomains {
		if _, err := ParseRuleList([]byte(sample), "domains"); err == nil {
			t.Fatalf("expected error for invalid domain list %q", sample)
		}
	}

	if _, err := ParseRuleList([]byte("not-an-ip\n"), "ips"); err == nil {
		t.Fatal("expected error for invalid IP list")
	}
	if _, err := ParseRuleList([]byte("example.com\n"), "unknown"); err == nil {
		t.Fatal("expected error for invalid list kind")
	}

	oversized := bytes.Repeat([]byte("a"), MaxRuleListFileBytes+1)
	if _, err := ParseRuleList(oversized, "domains"); err == nil {
		t.Fatal("expected error for oversized list file")
	}

	var tooMany strings.Builder
	for i := 0; i <= MaxRuleListEntries; i++ {
		fmt.Fprintf(&tooMany, "h%d.example\n", i)
	}
	if _, err := ParseRuleList([]byte(tooMany.String()), "domains"); err == nil {
		t.Fatal("expected error for exceeding MaxRuleListEntries")
	}
}

func TestRuleListConfigValidation(t *testing.T) {
	raw := `{"lists":[{"name":"sites","url":"https://lists.example/sites.txt","kind":"domains","autoUpdate":true,"intervalHours":12}],"rules":[{"lists":["sites"],"domains":[],"action":"direct"}]}`
	cfg, err := ReadConfig(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if len(cfg.Lists) != 1 || !cfg.Lists[0].AutoUpdate || cfg.Lists[0].IntervalHours != 12 {
		t.Fatalf("unexpected lists parsed: %+v", cfg.Lists)
	}
	if !HasAutoUpdateRuleLists(cfg) {
		t.Fatal("expected HasAutoUpdateRuleLists true")
	}

	badConfigs := []string{
		`{"lists":[{"name":"bad/name","url":"https://lists.example/a.txt","kind":"domains"}],"rules":[]}`,
		`{"lists":[{"name":"dup","url":"https://lists.example/a.txt","kind":"domains"},{"name":"dup","url":"https://lists.example/b.txt","kind":"ips"}],"rules":[]}`,
		`{"lists":[{"name":"http","url":"http://lists.example/a.txt","kind":"domains"}],"rules":[]}`,
		`{"lists":[{"name":"user","url":"https://u:p@lists.example/a.txt","kind":"domains"}],"rules":[]}`,
		`{"lists":[{"name":"frag","url":"https://lists.example/a.txt#x","kind":"domains"}],"rules":[]}`,
		`{"lists":[{"name":"kind","url":"https://lists.example/a.txt","kind":"mixed"}],"rules":[]}`,
		`{"lists":[{"name":"intv","url":"https://lists.example/a.txt","kind":"domains","intervalHours":169}],"rules":[]}`,
		`{"lists":[],"rules":[{"lists":["missing"],"domains":[],"action":"direct"}]}`,
	}
	for _, sample := range badConfigs {
		if _, err := ReadConfig(strings.NewReader(sample)); err == nil {
			t.Fatalf("expected ReadConfig to reject %s", sample)
		}
	}

	var many []string
	for i := 0; i <= MaxRuleLists; i++ {
		many = append(many, fmt.Sprintf(`{"name":"l%d","url":"https://lists.example/%d.txt","kind":"domains"}`, i, i))
	}
	if _, err := ReadConfig(strings.NewReader(`{"lists":[` + strings.Join(many, ",") + `],"rules":[]}`)); err == nil {
		t.Fatal("expected ReadConfig to reject >16 lists")
	}
}

func TestRuleListSSRFRejection(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "::1",
		"10.0.0.1", "172.16.0.1", "192.168.1.1", "fc00::1", "fd12:3456::1",
		"169.254.1.1", "fe80::1",
		"0.0.0.0", "::",
		"224.0.0.1", "ff02::1",
		"198.18.0.1", "198.19.255.254", "fc00::42",
		"100.64.0.1", "240.0.0.1",
	}
	for _, ipStr := range blocked {
		ip := netip.MustParseAddr(ipStr)
		if !isBlockedFetchIP(ip) {
			t.Fatalf("expected %s to be blocked", ipStr)
		}
	}
	for _, ipStr := range []string{"1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"} {
		ip := netip.MustParseAddr(ipStr)
		if isBlockedFetchIP(ip) {
			t.Fatalf("expected public IP %s to be allowed", ipStr)
		}
	}

	// Real TLS server on loopback must be rejected by the default SSRF-safe UpdateRuleLists client.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("example.com\n"))
	}))
	defer srv.Close()
	cfg := Config{Lists: []RuleList{{Name: "loopback", URL: srv.URL + "/list.txt", Kind: "domains"}}}
	if _, err := UpdateRuleLists(context.Background(), cfg, t.TempDir()); err == nil {
		t.Fatal("expected UpdateRuleLists to reject loopback TLS server")
	}

	// Redirect to HTTP must be rejected by CheckRedirect.
	client := newSafeListHTTPClient()
	req, _ := http.NewRequest("GET", "http://example.com/list.txt", nil)
	if err := client.CheckRedirect(req, []*http.Request{req}); err == nil {
		t.Fatal("expected redirect to HTTP to be rejected")
	}
	// Redirect count > 5 must be rejected.
	httpsReq, _ := http.NewRequest("GET", "https://example.com/list.txt", nil)
	via := make([]*http.Request, 6)
	for i := range via {
		via[i] = httpsReq
	}
	if err := client.CheckRedirect(httpsReq, via); err == nil {
		t.Fatal("expected >5 redirects to be rejected")
	}
}

func TestRuleListAtomicUpdatePreservesPreviousOnError(t *testing.T) {
	listsDir := filepath.Join(t.TempDir(), "lists")
	list := RuleList{Name: "sites", URL: "https://example.test/sites.txt", Kind: "domains"}
	changed, _, err := InstallRuleListFile(listsDir, list, []byte("good.example\n"))
	if err != nil || !changed {
		t.Fatalf("initial install failed: changed=%v err=%v", changed, err)
	}
	info, err := os.Stat(filepath.Join(listsDir, "sites.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("expected private mode 0600, got %o", info.Mode().Perm())
	}

	var mode atomic.Int32 // 0=500, 1=invalid, 2=redirect-http, 3=ok-same, 4=ok-new
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 0:
			w.WriteHeader(500)
			_, _ = w.Write([]byte("server error"))
		case 1:
			_, _ = w.Write([]byte("regexp:^bad$\n"))
		case 2:
			http.Redirect(w, r, "http://insecure.example/list.txt", http.StatusFound)
		case 3:
			_, _ = w.Write([]byte("good.example\n"))
		case 4:
			_, _ = w.Write([]byte("updated.example\nfull:exact.example\n"))
		}
	}))
	defer srv.Close()
	list.URL = srv.URL + "/sites.txt"
	cfg := Config{Lists: []RuleList{list}, Rules: []Rule{{Action: "direct", Lists: []string{"sites"}}}}

	// Test client mirrors production redirect policy while permitting httptest TLS loopback.
	testClient := srv.Client()
	testClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > maxRuleListRedirects || req.URL.Scheme != "https" || req.URL.User != nil {
			return http.ErrUseLastResponse
		}
		return nil
	}

	for _, m := range []int32{0, 1, 2} {
		mode.Store(m)
		if _, err := updateRuleListWith(context.Background(), cfg, listsDir, list, testClient, validateRuleListURLSyntax); err == nil {
			t.Fatalf("mode %d unexpectedly succeeded", m)
		}
		entries, _, err := ReadRuleListFile(listsDir, list)
		if err != nil || len(entries) != 1 || entries[0] != "domain:good.example" {
			t.Fatalf("mode %d corrupted previous valid list: entries=%v err=%v", m, entries, err)
		}
	}

	mode.Store(3)
	changed, err = updateRuleListWith(context.Background(), cfg, listsDir, list, testClient, validateRuleListURLSyntax)
	if err != nil || changed {
		t.Fatalf("identical update expected changed=false err=nil, got changed=%v err=%v", changed, err)
	}

	mode.Store(4)
	changed, err = updateRuleListWith(context.Background(), cfg, listsDir, list, testClient, validateRuleListURLSyntax)
	if err != nil || !changed {
		t.Fatalf("new update expected changed=true err=nil, got changed=%v err=%v", changed, err)
	}
	entries, _, err := ReadRuleListFile(listsDir, list)
	if err != nil || strings.Join(entries, ",") != "domain:updated.example,full:exact.example" {
		t.Fatalf("unexpected updated entries: %v err=%v", entries, err)
	}
}

func TestRuleListCompilationXrayAndZapret(t *testing.T) {
	root := t.TempDir()
	geoDir := filepath.Join(root, "geodata")
	listsDir := filepath.Join(root, "lists")

	domList := RuleList{Name: "dpi_sites", URL: "https://lists.example/dpi.txt", Kind: "domains", AutoUpdate: true}
	ipList := RuleList{Name: "blocked_ips", URL: "https://lists.example/ips.txt", Kind: "ips"}
	if _, _, err := InstallRuleListFile(listsDir, domList, []byte("dpi.example\nfull:exact.example\n")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := InstallRuleListFile(listsDir, ipList, []byte("203.0.113.10\n198.51.100.0/24\n")); err != nil {
		t.Fatal(err)
	}

	cfg := Config{
		Default:      "direct",
		SOCKSPort:    1080,
		WANInterface: "eth0",
		ZapretArgs:   []string{"--filter-tcp=443", "--dpi-desync=fake"},
		Lists:        []RuleList{domList, ipList},
		Rules: []Rule{
			{Name: "DPI", Action: "zapret", Lists: []string{"dpi_sites"}},
			{Name: "Block", Action: "block", Lists: []string{"blocked_ips"}},
		},
	}

	if err := ValidateRuleSets(cfg, geoDir); err != nil {
		t.Fatalf("ValidateRuleSets failed: %v", err)
	}
	a, err := CompileWithGeo(cfg, nil, geoDir)
	if err != nil {
		t.Fatalf("CompileWithGeo failed: %v", err)
	}
	hosts := string(a.Hosts)
	if !strings.Contains(hosts, "dpi.example\n") || !strings.Contains(hosts, "^exact.example\n") {
		t.Fatalf("unexpected zapret-hosts.txt: %q", hosts)
	}
	var doc map[string]any
	if err := json.Unmarshal(a.Xray, &doc); err != nil {
		t.Fatal(err)
	}
	routing := doc["routing"].(map[string]any)
	if routing["domainStrategy"] != "IPOnDemand" {
		t.Fatalf("expected IPOnDemand with IP list rule, got %v", routing["domainStrategy"])
	}
	var rt RuntimeSettings
	if err := json.Unmarshal(a.Runtime, &rt); err != nil {
		t.Fatal(err)
	}
	if !rt.RuleListsAutoUpdate {
		t.Fatal("expected runtime ruleListsAutoUpdate=true")
	}

	// Missing list file blocks ValidateRuleSets and CompileWithGeo.
	missingCfg := cfg
	missingCfg.Lists = append([]RuleList{}, cfg.Lists...)
	missingCfg.Lists = append(missingCfg.Lists, RuleList{Name: "missing_file", URL: "https://lists.example/m.txt", Kind: "domains"})
	missingCfg.Rules = []Rule{{Name: "Missing", Action: "direct", Lists: []string{"missing_file"}}}
	if err := ValidateRuleSets(missingCfg, geoDir); err == nil {
		t.Fatal("expected ValidateRuleSets to reject missing list file")
	}
	if _, err := CompileWithGeo(missingCfg, nil, geoDir); err == nil {
		t.Fatal("expected CompileWithGeo to reject missing list file")
	}
}
