package core

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestValidateUpdateURL(t *testing.T) {
	got, err := ValidateUpdateURL("https://realalphas.github.io/nadkop/")
	if err != nil || got != "https://realalphas.github.io/nadkop" {
		t.Fatalf("got %q, err=%v", got, err)
	}
	if got, err := ValidateUpdateURL("   "); err != nil || got != "" {
		t.Fatalf("empty got %q, err=%v", got, err)
	}
	for _, bad := range []string{
		"http://realalphas.github.io/nadkop",
		"https://user:pass@realalphas.github.io/nadkop",
		"https://realalphas.github.io/nadkop?x=1",
		"https://realalphas.github.io/nadkop#frag",
		"https://",
		"https://example.com/bad path",
	} {
		if _, err := ValidateUpdateURL(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestComparePackageVersion(t *testing.T) {
	cases := []struct {
		a, b string
		want int
		ok   bool
	}{
		{"0.3.0-r6", "0.3.0-r6", 0, true},
		{"0.3.0-r6", "0.3.0-6", 0, true},
		{"0.3.0-r7", "0.3.0-r6", 1, true},
		{"0.3.0-r6", "0.3.0-r10", -1, true},
		{"0.4.0-r1", "0.3.9-r99", 1, true},
		{"2026.11.02-r1", "2026.11.01-r9", 1, true},
		{"bad", "0.3.0-r1", 0, false},
		{"0.3.0", "0.3.0-r1", 0, false},
	}
	for _, tc := range cases {
		got, ok := ComparePackageVersion(tc.a, tc.b)
		if got != tc.want || ok != tc.ok {
			t.Fatalf("ComparePackageVersion(%q,%q) = (%d,%v), want (%d,%v)", tc.a, tc.b, got, ok, tc.want, tc.ok)
		}
	}
}

func TestParseUpdateManifest(t *testing.T) {
	raw := `{"tag":"v0.3.1-r1","core":"0.3.1-r1","ui":"0.3.1-r1","nfqws":"2026.11.01-r1","baseURL":"https://realalphas.github.io/nadkop/releases/v0.3.1-r1"}`
	m, err := ParseUpdateManifest([]byte(raw), DefaultUpdateURL)
	if err != nil {
		t.Fatal(err)
	}
	if m.Tag != "v0.3.1-r1" || m.Core != "0.3.1-r1" || m.UI != "0.3.1-r1" || m.NFQWS != "2026.11.01-r1" {
		t.Fatalf("unexpected manifest: %+v", m)
	}
	for _, bad := range []string{
		`{"tag":"v0.3.1-r1","core":"0.3.1-r1","ui":"0.3.1-r1","nfqws":"2026.11.01-r1","baseURL":"https://evil.example/releases/v0.3.1-r1"}`,
		`{"tag":"v0.9.0-r1","core":"0.3.1-r1","ui":"0.3.1-r1","nfqws":"2026.11.01-r1","baseURL":"https://realalphas.github.io/nadkop/releases/v0.3.1-r1"}`,
		`{"tag":"v0.3.1-r1","core":"0.3.1-r1","ui":"0.3.1-r1","nfqws":"2026.11.01-r1","baseURL":"http://realalphas.github.io/nadkop/releases/v0.3.1-r1"}`,
		`{"tag":"v0.3.1-r1","core":"0.3.1-r1","ui":"0.3.1-r1","nfqws":"2026.11.01-r1","baseURL":"https://realalphas.github.io/nadkop/releases/v0.3.1-r1","extra":1}`,
		raw + ` {}`,
	} {
		if _, err := ParseUpdateManifest([]byte(bad), DefaultUpdateURL); err == nil {
			t.Fatalf("expected error for manifest: %s", bad)
		}
	}
}

func TestParseGetScriptManifest(t *testing.T) {
	script := `#!/bin/sh
BASE_URL="${1:-https://realalphas.github.io/nadkop/releases/v0.3.0-r13}"
CORE="${NADKOP_CORE:-0.3.0-r6}"
UI="${NADKOP_UI:-0.3.0-r13}"
NFQWS="${NADKOP_NFQWS:-2026.11.01-r1}"
`
	m, err := ParseGetScriptManifest([]byte(script), DefaultUpdateURL)
	if err != nil {
		t.Fatal(err)
	}
	if m.Tag != "v0.3.0-r13" || m.Core != "0.3.0-r6" || m.UI != "0.3.0-r13" || m.NFQWS != "2026.11.01-r1" {
		t.Fatalf("unexpected manifest: %+v", m)
	}
	if _, err := ParseGetScriptManifest([]byte(strings.Replace(script, "realalphas.github.io", "evil.example", 1)), DefaultUpdateURL); err == nil {
		t.Fatal("expected host mismatch rejection")
	}
}

func TestPlanUpdateAndPackageFiles(t *testing.T) {
	m := UpdateManifest{Tag: "v0.3.0-r14", Core: "0.3.0-r7", UI: "0.3.0-r14", NFQWS: "2026.11.01-r1"}
	up, down, err := PlanUpdate(PackageVersions{Core: "0.3.0-r6", UI: "0.3.0-r13", NFQWS: "2026.11.01-r1"}, m)
	if err != nil || down || !reflect.DeepEqual(up, []string{"nadkop", "luci-app-nadkop"}) {
		t.Fatalf("got up=%v down=%v err=%v", up, down, err)
	}
	up, down, err = PlanUpdate(PackageVersions{Core: "0.3.0-r7", UI: "0.3.0-r14", NFQWS: "2026.11.01-r1"}, m)
	if err != nil || down || len(up) != 0 {
		t.Fatalf("expected up to date, got up=%v down=%v err=%v", up, down, err)
	}
	_, down, err = PlanUpdate(PackageVersions{Core: "0.4.0-r1", UI: "0.3.0-r14", NFQWS: "2026.11.01-r1"}, m)
	if err != nil || !down {
		t.Fatalf("expected downgrade detection, got down=%v err=%v", down, err)
	}
	apk, err := PackageFiles(m, "apk", "aarch64")
	if err != nil {
		t.Fatal(err)
	}
	wantAPK := []string{"nadkop-nfqws-2026.11.01-r1-aarch64.apk", "nadkop-0.3.0-r7-aarch64.apk", "luci-app-nadkop-0.3.0-r14.apk"}
	if !reflect.DeepEqual(apk, wantAPK) {
		t.Fatalf("got %v, want %v", apk, wantAPK)
	}
	ipk, err := PackageFiles(m, "opkg", "x86_64")
	if err != nil {
		t.Fatal(err)
	}
	wantIPK := []string{"nadkop-nfqws_2026.11.01-r1_x86_64.ipk", "nadkop_0.3.0-r7_x86_64.ipk", "luci-app-nadkop_0.3.0-r14_all.ipk"}
	if !reflect.DeepEqual(ipk, wantIPK) {
		t.Fatalf("got %v, want %v", ipk, wantIPK)
	}
	if _, err := PackageFiles(m, "apk", "mips"); err == nil {
		t.Fatal("expected unsupported arch error")
	}
}

func TestConfigUpdatesValidation(t *testing.T) {
	c, err := ReadConfig(strings.NewReader(`{"updates":{"auto":true,"intervalHours":12,"url":"https://mirror.example/nadkop/"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Updates.Auto || UpdateInterval(c) != 12*time.Hour || UpdateBaseURL(c) != "https://mirror.example/nadkop" {
		t.Fatalf("unexpected updates config: %+v", c.Updates)
	}
	if UpdateInterval(Config{}) != DefaultUpdateIntervalHours*time.Hour {
		t.Fatal("expected default 24h update interval")
	}
	for _, bad := range []string{
		`{"updates":{"intervalHours":-1}}`,
		`{"updates":{"intervalHours":169}}`,
		`{"updates":{"url":"http://mirror.example/nadkop"}}`,
	} {
		if _, err := ReadConfig(strings.NewReader(bad)); err == nil {
			t.Fatalf("expected error for %s", bad)
		}
	}
}
