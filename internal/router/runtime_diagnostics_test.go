package router

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRuntimeDiagnosticsReflectAppliedZapret(t *testing.T) {
	for _, tc := range []struct {
		name                                      string
		applied, required, nfqws, queue, firewall bool
		state                                     string
	}{
		{name: "not-applied", state: "info"},
		{name: "direct", applied: true, state: "info"},
		{name: "failed-process", applied: true, required: true, state: "error"},
		{name: "running", applied: true, required: true, nfqws: true, queue: true, firewall: true, state: "ok"},
		{name: "missing-queue", applied: true, required: true, nfqws: true, firewall: true, state: "ok"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := fixture(t)
			current := filepath.Join(b.runtime, "current")
			if err := os.MkdirAll(current, 0700); err != nil {
				t.Fatal(err)
			}
			if tc.applied {
				if err := os.WriteFile(filepath.Join(current, "xray.json"), []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			hosts := ""
			if tc.required {
				hosts = "test.example\n"
			}
			if err := os.WriteFile(filepath.Join(current, "zapret-hosts.txt"), []byte(hosts), 0600); err != nil {
				t.Fatal(err)
			}
			queue := filepath.Join(b.runtime, "queue")
			payload := ""
			if tc.queue {
				payload = " 200 123 0 2\n"
			}
			if err := os.WriteFile(queue, []byte(payload), 0600); err != nil {
				t.Fatal(err)
			}
			run := func(_ context.Context, name string, _ ...string) ([]byte, error) {
				if filepath.Base(name) == "ubus" {
					return []byte(`{"nadkop":{"instances":{"xray":{"running":true,"pid":1},"nfqws":{"running":` + map[bool]string{true: "true", false: "false"}[tc.nfqws] + `,"pid":2}}}}`), nil
				}
				if filepath.Base(name) == "nft" && !tc.firewall {
					return []byte("private-password"), errors.New("private-password")
				}
				return nil, nil
			}
			status := b.statusWith(context.Background(), run, queue).(map[string]any)
			if status["zapretRequired"] != tc.required {
				t.Fatal(status)
			}
			checks := status["runtimeChecks"].([]diagnosticStep)
			states := map[string]string{}
			for _, check := range checks {
				states[check.ID] = check.State
				if check.Detail == "" {
					t.Fatal(check)
				}
			}
			if states["runtime-zapret"] != tc.state {
				t.Fatal(checks)
			}
			if tc.required {
				want := "error"
				if tc.queue {
					want = "ok"
				}
				if states["runtime-queue"] != want {
					t.Fatal(checks)
				}
				want = "error"
				if tc.firewall {
					want = "ok"
				}
				if states["runtime-firewall"] != want {
					t.Fatal(checks)
				}
			}
			data, _ := json.Marshal(status)
			if strings.Contains(string(data), "private-password") {
				t.Fatal("raw command output leaked")
			}
		})
	}
}

func TestRuntimeDiagnosticsChecksForwardGuard(t *testing.T) {
	for _, tc := range []struct {
		name      string
		killSw    string
		hasGuard  bool
		wantState string
	}{
		{name: "default-missing", hasGuard: false, wantState: "error"},
		{name: "default-present", hasGuard: true, wantState: "ok"},
		{name: "enabled-missing", killSw: `,"killSwitch":true`, hasGuard: false, wantState: "error"},
		{name: "disabled-missing", killSw: `,"killSwitch":false`, hasGuard: false, wantState: "ok"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := fixture(t)
			current := filepath.Join(b.runtime, "current")
			if err := os.MkdirAll(current, 0700); err != nil {
				t.Fatal(err)
			}
			runtimeJSON := `{"transparent":{"enabled":true,"interfaces":["br-lan"],"port":12345,"dnsPort":1053,"dnsUpstream":"127.0.0.1","ipv6":false` + tc.killSw + `},"socksPort":1080}`
			if err := os.WriteFile(filepath.Join(current, "runtime.json"), []byte(runtimeJSON), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(current, "xray.json"), []byte(`{}`), 0600); err != nil {
				t.Fatal(err)
			}
			run := func(_ context.Context, name string, args ...string) ([]byte, error) {
				text := strings.Join(args, " ")
				switch {
				case filepath.Base(name) == "ubus":
					return []byte(`{"nadkop":{"instances":{"xray":{"running":true,"pid":1}}}}`), nil
				case strings.Contains(text, "list chain inet nadkop forward_guard"):
					if !tc.hasGuard {
						return nil, errors.New("no such chain")
					}
					return []byte("chain forward_guard {}"), nil
				case strings.Contains(text, "list chain inet fw4 input"):
					return []byte(`iifname { "br-lan" } meta mark & 0x10000 == 0x10000 accept comment "nadkop-tproxy"`), nil
				case strings.Contains(text, "rule show"):
					return []byte(`[{"priority":10000,"table":100,"src":"all","fwmark":"0x10000","fwmask":"0x10000"}]`), nil
				case strings.Contains(text, "route show"):
					return []byte(`[{"table":100,"type":"local","dst":"default","dev":"lo"}]`), nil
				}
				return nil, nil
			}
			status := b.statusWith(context.Background(), run, filepath.Join(b.runtime, "missing-queue")).(map[string]any)
			checks := status["runtimeChecks"].([]diagnosticStep)
			for _, check := range checks {
				if check.ID == "runtime-lan" {
					if check.State != tc.wantState {
						t.Fatalf("runtime-lan state=%s want=%s detail=%q", check.State, tc.wantState, check.Detail)
					}
					return
				}
			}
			t.Fatal("runtime-lan check missing")
		})
	}
}

func TestRuntimeDiagnosticsDNSHonestyAndDoHBypass(t *testing.T) {
	cases := []struct {
		name          string
		runtimeJSON   string
		wantDNSState  string // empty means check should be absent
		wantDoHState  string // empty means check should be absent
		wantDNSSubstr string
		wantDoHSubstr string
	}{
		{
			// Legacy v0.5.0-r1 runtime.json has hasIPRules without hasDomainRules / hasProxyOrBlockDomainRules.
			name:          "legacy-v0.5.0-r1-ipondemand-plain-local-dns-warns",
			runtimeJSON:   `{"transparent":{"enabled":true,"interfaces":["br-lan"],"port":12345,"dnsPort":1053,"dnsUpstream":"127.0.0.1"},"socksPort":1080,"hasIPRules":true}`,
			wantDNSState:  "warning",
			wantDNSSubstr: "dnsUpstreamURL",
		},
		{
			name:          "domain-routing-plain-local-dns-warns",
			runtimeJSON:   `{"transparent":{"enabled":true,"interfaces":["br-lan"],"port":12345,"dnsPort":1053,"dnsUpstream":"127.0.0.1"},"socksPort":1080,"hasDomainRules":true}`,
			wantDNSState:  "warning",
			wantDNSSubstr: "resolv.conf.auto",
		},
		{
			name:          "encrypted-dns-upstream-is-ok",
			runtimeJSON:   `{"transparent":{"enabled":true,"interfaces":["br-lan"],"port":12345,"dnsPort":1053,"dnsUpstream":"127.0.0.1","dnsUpstreamURL":"https+local://1.1.1.1/dns-query"},"socksPort":1080,"hasIPRules":true,"hasDomainRules":true}`,
			wantDNSState:  "ok",
			wantDNSSubstr: "fails closed",
		},
		{
			name:          "proxy-domain-rules-without-blockEncryptedDNS-warns",
			runtimeJSON:   `{"transparent":{"enabled":true,"interfaces":["br-lan"],"port":12345,"dnsPort":1053,"dnsUpstream":"127.0.0.1","dnsUpstreamURL":"https+local://1.1.1.1/dns-query","blockEncryptedDNS":false},"socksPort":1080,"hasDomainRules":true,"hasProxyOrBlockDomainRules":true}`,
			wantDNSState:  "ok",
			wantDoHState:  "warning",
			wantDoHSubstr: "blockEncryptedDNS",
		},
		{
			name:         "proxy-domain-rules-with-blockEncryptedDNS-no-doh-warning",
			runtimeJSON:  `{"transparent":{"enabled":true,"interfaces":["br-lan"],"port":12345,"dnsPort":1053,"dnsUpstream":"127.0.0.1","dnsUpstreamURL":"https+local://1.1.1.1/dns-query","blockEncryptedDNS":true},"socksPort":1080,"hasDomainRules":true,"hasProxyOrBlockDomainRules":true}`,
			wantDNSState: "ok",
		},
		{
			name:        "transparent-disabled-no-warnings",
			runtimeJSON: `{"transparent":{"enabled":false},"socksPort":1080,"hasIPRules":true,"hasDomainRules":true,"hasProxyOrBlockDomainRules":true}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := fixture(t)
			current := filepath.Join(b.runtime, "current")
			if err := os.MkdirAll(current, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(current, "runtime.json"), []byte(tc.runtimeJSON), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(current, "xray.json"), []byte(`{}`), 0600); err != nil {
				t.Fatal(err)
			}
			run := func(_ context.Context, name string, args ...string) ([]byte, error) {
				text := strings.Join(args, " ")
				switch {
				case filepath.Base(name) == "ubus":
					return []byte(`{"nadkop":{"instances":{"xray":{"running":true,"pid":1}}}}`), nil
				case strings.Contains(text, "PodkopTable"):
					return nil, errors.New("missing")
				case strings.Contains(text, "list chain inet fw4 input"):
					return []byte(`iifname { "br-lan" } meta mark & 0x10000 == 0x10000 accept comment "nadkop-tproxy"`), nil
				case strings.Contains(text, "rule show"):
					return []byte(`[{"priority":10000,"table":100,"src":"all","fwmark":"0x10000","fwmask":"0x10000"}]`), nil
				case strings.Contains(text, "route show"):
					return []byte(`[{"table":100,"type":"local","dst":"default","dev":"lo"}]`), nil
				}
				return nil, nil
			}
			status := b.statusWith(context.Background(), run, filepath.Join(b.runtime, "missing-queue")).(map[string]any)
			checks := status["runtimeChecks"].([]diagnosticStep)
			byID := map[string]diagnosticStep{}
			for _, ch := range checks {
				byID[ch.ID] = ch
			}
			dnsCheck, hasDNS := byID["runtime-dns-upstream"]
			if tc.wantDNSState == "" {
				if hasDNS {
					t.Fatalf("unexpected runtime-dns-upstream: %+v", dnsCheck)
				}
			} else if !hasDNS || dnsCheck.State != tc.wantDNSState || (tc.wantDNSSubstr != "" && !strings.Contains(dnsCheck.Detail, tc.wantDNSSubstr)) {
				t.Fatalf("runtime-dns-upstream got=%+v (present=%v), want state=%q substr=%q", dnsCheck, hasDNS, tc.wantDNSState, tc.wantDNSSubstr)
			}
			dohCheck, hasDoH := byID["runtime-doh-bypass"]
			if tc.wantDoHState == "" {
				if hasDoH {
					t.Fatalf("unexpected runtime-doh-bypass: %+v", dohCheck)
				}
			} else if !hasDoH || dohCheck.State != tc.wantDoHState || (tc.wantDoHSubstr != "" && !strings.Contains(dohCheck.Detail, tc.wantDoHSubstr)) {
				t.Fatalf("runtime-doh-bypass got=%+v (present=%v), want state=%q substr=%q", dohCheck, hasDoH, tc.wantDoHState, tc.wantDoHSubstr)
			}
		})
	}
}
