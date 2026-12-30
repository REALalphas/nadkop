package router

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDiagnosticStepsSuccessFailureAndCleanup(t *testing.T) {
	for _, failure := range []string{"", "xray", "nfqws", "nft"} {
		t.Run(failure, func(t *testing.T) {
			b := fixture(t)
			if err := os.MkdirAll(b.runtime, 0700); err != nil {
				t.Fatal(err)
			}
			cfg := `{"sources":[],"rules":[{"name":"Video","action":"zapret","domains":["test.example"]}],"wanInterface":"eth0","zapretArgs":["--dpi-desync=fake"]}`
			if err := os.WriteFile(b.config, []byte(cfg), 0600); err != nil {
				t.Fatal(err)
			}
			var commands []string
			report := b.diagnose(context.Background(), func(ctx context.Context, name string, args ...string) ([]byte, error) {
				if filepath.Base(name) == "ubus" {
					return []byte(`{}`), nil
				}
				if filepath.Base(name) == "nft" && !(len(args) > 0 && args[0] == "-c") {
					return nil, nil
				}
				commands = append(commands, filepath.Base(name))
				if filepath.Base(name) == failure {
					return []byte("private-password private-host"), errors.New("secret-error")
				}
				return nil, nil
			})
			if len(report.Steps) != 7 || report.OK != (failure == "") {
				t.Fatalf("bad report: %+v", report)
			}
			failed := -1
			for i, s := range report.Steps {
				if s.State == "error" {
					failed = i
				}
				if failed < 0 && s.State != "ok" {
					t.Fatalf("incorrect early step: %+v", s)
				}
				if failed >= 0 && i > failed && s.State != "skipped" {
					t.Fatalf("dependent check was not skipped: %+v", s)
				}
			}
			if failure != "" && (failed < 0 || len(commands) != failed-2) {
				t.Fatalf("wrong failed stage/calls: %+v %v", report, commands)
			}
			if failure == "" && strings.Join(commands, ",") != "xray,nfqws,nft,ip,ip,uci,sh" {
				t.Fatal(commands)
			}
			data, _ := json.Marshal(report)
			if strings.Contains(string(data), "private-") || strings.Contains(string(data), "secret-error") {
				t.Fatal("diagnostics exposed command output")
			}
			files, _ := filepath.Glob(filepath.Join(b.runtime, "generation.*"))
			if len(files) != 0 {
				t.Fatal("diagnostic generation was not removed")
			}
		})
	}
}

func TestDiagnosticInvalidConfigSourceAndRoutes(t *testing.T) {
	for _, tc := range []struct{ cfg, failed string }{
		{`{"password":"private-password"}`, "config"},
		{`{"sources":[{"name":"provider","file":"/missing-provider.json"}],"rules":[]}`, "sources"},
		// Missing catalogue bindings now fail before reconciliation, in load.
		{`{"sources":[],"rules":[{"domains":["test.example"],"action":"proxy","nodeRef":"srv_00000000000000000000000000000000"}]}`, "sources"},
		// A legacy tag has no stored ID binding; compilation still rejects it.
		{`{"sources":[],"rules":[{"domains":["test.example"],"action":"proxy","node":"provider/missing"}]}`, "routes"},
	} {
		b := fixture(t)
		if err := os.WriteFile(b.config, []byte(tc.cfg), 0600); err != nil {
			t.Fatal(err)
		}
		report := b.diagnose(context.Background(), func(context.Context, string, ...string) ([]byte, error) {
			t.Fatal("command ran after an earlier failure")
			return nil, nil
		})
		if report.OK || report.Error == "" {
			t.Fatal("invalid setup passed")
		}
		found := false
		for _, s := range report.Steps {
			if s.ID == tc.failed && s.State == "error" {
				found = true
			}
		}
		if !found {
			t.Fatalf("wrong failed stage: %+v", report)
		}
		data, _ := json.Marshal(report)
		if strings.Contains(string(data), "private-password") {
			t.Fatal("config leaked")
		}
	}
}

func TestDiagnosticDirectOnlySkipsZapret(t *testing.T) {
	b := fixture(t)
	if err := os.MkdirAll(b.runtime, 0700); err != nil {
		t.Fatal(err)
	}
	report := b.diagnose(context.Background(), func(ctx context.Context, name string, args ...string) ([]byte, error) {
		// Coexistence detection runs its own nft/ip/uci/sh probes even for a
		// direct-only configuration; it never fails the check.
		switch filepath.Base(name) {
		case "xray", "ubus", "nft", "ip", "uci", "sh":
		default:
			t.Fatal("unnecessary Zapret check", name)
		}
		if filepath.Base(name) == "nft" && len(args) > 0 && args[0] == "-c" {
			t.Fatal("unnecessary Zapret check")
		}
		return nil, nil
	})
	if !report.OK || report.Steps[4].State != "skipped" || report.Steps[5].State != "skipped" {
		t.Fatalf("direct-only: %+v", report)
	}
}

func TestDiagnosticSOCKSOnlyPortConflictFailsStep(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	b := fixture(t)
	if err := os.MkdirAll(b.runtime, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := fmt.Sprintf(`{"sources":[],"rules":[],"socksPort":%d}`, port)
	if err := os.WriteFile(b.config, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	report := b.diagnose(context.Background(), func(_ context.Context, name string, _ ...string) ([]byte, error) {
		switch filepath.Base(name) {
		case "xray":
			return nil, nil
		case "ubus":
			return []byte(`{}`), nil
		default:
			t.Fatalf("unexpected command after listener conflict: %s", name)
			return nil, nil
		}
	})
	if report.OK || !strings.Contains(report.Error, "listener port") {
		t.Fatalf("expected listener port conflict error, got %+v", report)
	}
	if len(report.Steps) != 7 {
		t.Fatalf("unexpected step count: %+v", report)
	}
	for i, s := range report.Steps {
		switch {
		case i < 3:
			if s.State != "ok" {
				t.Fatalf("expected early step ok, got %+v", s)
			}
		case i == 3:
			if s.ID != "xray" || s.State != "error" || s.Detail != report.Error {
				t.Fatalf("expected xray step error matching report error, got %+v (report error: %q)", s, report.Error)
			}
		default:
			if s.State != "skipped" {
				t.Fatalf("expected dependent step skipped, got %+v", s)
			}
		}
	}
	files, _ := filepath.Glob(filepath.Join(b.runtime, "generation.*"))
	if len(files) != 0 {
		t.Fatal("diagnostic generation was not removed")
	}
}

func TestDiagnosticRoutesOkWhenEarlyIPPrecedesProxyDomain(t *testing.T) {
	for _, tc := range []struct {
		name      string
		rules     string
		wantState string
	}{
		{
			name:      "direct-ip-before-proxy-domain",
			rules:     `[{"ips":["203.0.113.0/24"],"action":"direct"},{"domains":["googleapis.com"],"action":"proxy","node":"local/exit"}]`,
			wantState: "ok",
		},
		{
			name:      "proxy-domain-before-direct-ip",
			rules:     `[{"domains":["googleapis.com"],"action":"proxy","node":"local/exit"},{"ips":["203.0.113.0/24"],"action":"direct"}]`,
			wantState: "ok",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := fixture(t)
			if err := os.MkdirAll(b.runtime, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(b.nodes, []byte(`[{"tag":"exit","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":2080}]}}]`), 0600); err != nil {
				t.Fatal(err)
			}
			cfg := `{"sources":[{"name":"local","file":` + `"` + b.nodes + `"` + `}],"rules":` + tc.rules + `}`
			if err := os.WriteFile(b.config, []byte(cfg), 0600); err != nil {
				t.Fatal(err)
			}
			report := b.diagnose(context.Background(), func(_ context.Context, name string, _ ...string) ([]byte, error) {
				if filepath.Base(name) == "ubus" {
					return []byte(`{}`), nil
				}
				return nil, nil
			})
			if !report.OK || len(report.Steps) != 7 {
				t.Fatalf("expected non-fatal 7-step report: %+v", report)
			}
			if report.Steps[2].ID != "routes" || report.Steps[2].State != tc.wantState {
				t.Fatalf("unexpected routes step: %+v", report.Steps[2])
			}
			if tc.wantState == "warning" && !strings.Contains(report.Steps[2].Detail, "IPOnDemand") {
				t.Fatalf("warning missing IPOnDemand explanation: %+v", report.Steps[2])
			}
			if report.Steps[3].ID != "xray" || report.Steps[3].State != "ok" {
				t.Fatalf("subsequent xray step should still succeed: %+v", report.Steps[3])
			}
		})
	}
}

func TestRuntimeDiagnosticsReflectIPOnDemandRisk(t *testing.T) {
	for _, tc := range []struct {
		name        string
		runtimeJSON string
		wantWarn    bool
	}{
		{
			name:        "safe-runtime",
			runtimeJSON: `{"transparent":{"enabled":true,"interfaces":["br-lan"],"port":12345,"dnsPort":1053,"dnsUpstream":"127.0.0.1"},"socksPort":1080}`,
			wantWarn:    false,
		},
		{
			name:        "risky-runtime",
			runtimeJSON: `{"transparent":{"enabled":true,"interfaces":["br-lan"],"port":12345,"dnsPort":1053,"dnsUpstream":"127.0.0.1"},"socksPort":1080,"ipOnDemandRisk":{"ipRule":1,"ipAction":"direct","proxyRule":2}}`,
			wantWarn:    true,
		},
		{
			name:        "tampered-risk-ignored",
			runtimeJSON: `{"transparent":{"enabled":false},"socksPort":1080,"ipOnDemandRisk":{"ipRule":1,"ipAction":"bogus-secret","proxyRule":2}}`,
			wantWarn:    false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := fixture(t)
			current := filepath.Join(b.runtime, "current")
			if err := os.MkdirAll(current, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(current, "xray.json"), []byte(`{}`), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(current, "runtime.json"), []byte(tc.runtimeJSON), 0600); err != nil {
				t.Fatal(err)
			}
			run := func(_ context.Context, name string, args ...string) ([]byte, error) {
				text := strings.Join(args, " ")
				switch filepath.Base(name) {
				case "ubus":
					return []byte(`{"nadkop":{"instances":{"xray":{"running":true,"pid":1}}}}`), nil
				case "nft":
					if strings.Contains(text, "PodkopTable") {
						return nil, errors.New("missing")
					}
					if strings.Contains(text, "fw4 input") {
						return []byte(`iifname { "br-lan" } meta mark & 0x10000 == 0x10000 accept comment "nadkop-tproxy"`), nil
					}
					return []byte(`chain prerouting {}`), nil
				case "ip":
					if strings.Contains(text, "-j") && strings.Contains(text, "rule") {
						return []byte(`[{"priority":10000,"table":"100","fwmark":"0x10000","fwmask":"0x10000"}]`), nil
					}
					if strings.Contains(text, "-j") && strings.Contains(text, "route") {
						return []byte(`[{"table":100,"type":"local","dst":"default","dev":"lo"}]`), nil
					}
					return nil, nil
				}
				return nil, nil
			}
			status := b.statusWith(context.Background(), run, filepath.Join(b.runtime, "missing-queue")).(map[string]any)
			checks := status["runtimeChecks"].([]diagnosticStep)
			var found *diagnosticStep
			for i := range checks {
				if checks[i].ID == "runtime-ipondemand" {
					found = &checks[i]
				}
			}
			if tc.wantWarn {
				if found == nil || found.State != "warning" || !strings.Contains(found.Detail, "IPOnDemand") || !strings.Contains(found.Detail, "127.0.0.1") {
					t.Fatalf("expected runtime-ipondemand warning, got %+v", checks)
				}
			} else if found != nil {
				t.Fatalf("unexpected runtime-ipondemand check: %+v", found)
			}
		})
	}
}

func TestPureL4L7ZapretRunsNFQWSPreflight(t *testing.T) {
	b := fixture(t)
	if err := os.MkdirAll(b.runtime, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := `{"sources":[],"rules":[{"name":"Discord Voice","action":"zapret","zapretL7":["discord"],"ports":["50000-65535"]}],"wanInterface":"eth0"}`
	if err := os.WriteFile(b.config, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	var sawNFQWS bool
	report := b.diagnose(context.Background(), func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if filepath.Base(name) == "nfqws" {
			sawNFQWS = true
			joined := strings.Join(args, " ")
			if args[0] != "--dry-run" || !strings.Contains(joined, "--filter-l7=discord") {
				t.Fatalf("unexpected nfqws args: %v", args)
			}
		}
		if filepath.Base(name) == "ubus" {
			return []byte(`{}`), nil
		}
		return nil, nil
	})
	if !report.OK || !sawNFQWS {
		t.Fatalf("expected OK report with nfqws preflight, got ok=%v saw=%v report=%+v", report.OK, sawNFQWS, report)
	}
}

func TestDiagnosticAndRuntimeDNSUpstreamNotes(t *testing.T) {
	t.Run("routes-step-dns-notes", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			cfg       string
			wantState string
			wantSub   string
		}{
			{
				name:      "dns-upstream-url-fail-closed-note",
				cfg:       `{"sources":[],"transparent":{"enabled":true,"interfaces":["br-lan"],"dnsUpstream":"127.0.0.1","dnsUpstreamURL":"https+local://1.1.1.1/dns-query"},"rules":[{"ips":["203.0.113.0/24"],"action":"direct"}]}`,
				wantState: "ok",
				wantSub:   "fails closed",
			},
			{
				name:      "default-dns-with-ip-rules-hint",
				cfg:       `{"sources":[],"transparent":{"enabled":true,"interfaces":["br-lan"],"dnsUpstream":"127.0.0.1"},"rules":[{"ips":["203.0.113.0/24"],"action":"direct"}]}`,
				wantState: "warning",
				wantSub:   "dnsUpstreamURL",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				b := fixture(t)
				if err := os.MkdirAll(b.runtime, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(b.config, []byte(tc.cfg), 0600); err != nil {
					t.Fatal(err)
				}
				report := b.diagnose(context.Background(), func(_ context.Context, name string, _ ...string) ([]byte, error) {
					if filepath.Base(name) == "ubus" {
						return []byte(`{}`), nil
					}
					return nil, nil
				})
				if report.Steps[2].ID != "routes" || report.Steps[2].State != tc.wantState || !strings.Contains(report.Steps[2].Detail, tc.wantSub) {
					t.Fatalf("unexpected routes step: %+v", report.Steps[2])
				}
				if report.Steps[3].ID != "xray" || report.Steps[3].State != "ok" {
					t.Fatalf("expected xray step to pass after routes note: %+v", report.Steps[3])
				}
			})
		}
	})
	t.Run("runtime-dns-upstream-check", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			runtimeJSON string
			wantState   string
			wantSub     string
		}{
			{
				name:        "doh-fail-closed",
				runtimeJSON: `{"transparent":{"enabled":true,"interfaces":["br-lan"],"port":12345,"dnsPort":1053,"dnsUpstream":"127.0.0.1","dnsUpstreamURL":"tls+local://9.9.9.9:853"},"socksPort":1080}`,
				wantState:   "ok",
				wantSub:     "fails closed",
			},
			{
				name:        "default-dns-hint",
				runtimeJSON: `{"transparent":{"enabled":true,"interfaces":["br-lan"],"port":12345,"dnsPort":1053,"dnsUpstream":"127.0.0.1"},"socksPort":1080,"hasIPRules":true}`,
				wantState:   "warning",
				wantSub:     "dnsUpstreamURL",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				b := fixture(t)
				current := filepath.Join(b.runtime, "current")
				if err := os.MkdirAll(current, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(current, "xray.json"), []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(current, "runtime.json"), []byte(tc.runtimeJSON), 0600); err != nil {
					t.Fatal(err)
				}
				run := func(_ context.Context, name string, args ...string) ([]byte, error) {
					text := strings.Join(args, " ")
					switch filepath.Base(name) {
					case "ubus":
						return []byte(`{"nadkop":{"instances":{"xray":{"running":true,"pid":1}}}}`), nil
					case "nft":
						if strings.Contains(text, "PodkopTable") {
							return nil, errors.New("missing")
						}
						if strings.Contains(text, "fw4 input") {
							return []byte(`iifname { "br-lan" } meta mark & 0x10000 == 0x10000 accept comment "nadkop-tproxy"`), nil
						}
						return []byte(`chain prerouting {}`), nil
					case "ip":
						if strings.Contains(text, "-j") && strings.Contains(text, "rule") {
							return []byte(`[{"priority":10000,"table":"100","fwmark":"0x10000","fwmask":"0x10000"}]`), nil
						}
						if strings.Contains(text, "-j") && strings.Contains(text, "route") {
							return []byte(`[{"table":100,"type":"local","dst":"default","dev":"lo"}]`), nil
						}
					}
					return nil, nil
				}
				status := b.statusWith(context.Background(), run, filepath.Join(b.runtime, "missing-queue")).(map[string]any)
				checks := status["runtimeChecks"].([]diagnosticStep)
				var found *diagnosticStep
				for i := range checks {
					if checks[i].ID == "runtime-dns-upstream" {
						found = &checks[i]
					}
				}
				if found == nil || found.State != tc.wantState || !strings.Contains(found.Detail, tc.wantSub) {
					t.Fatalf("expected runtime-dns-upstream state=%s containing %q, got %+v", tc.wantState, tc.wantSub, checks)
				}
			})
		}
	})
}

func TestDiagnosticRoutesReportsShadowing(t *testing.T) {
	for _, tc := range []struct {
		name      string
		rules     string
		wantState string
		wantSev   string
		wantCount int
	}{
		{
			name:      "broader-above-narrower-different-action",
			rules:     `[{"domains":["example.com"],"action":"direct"},{"domains":["sub.example.com"],"action":"block"}]`,
			wantState: "warning",
			wantSev:   "warning",
			wantCount: 1,
		},
		{
			name:      "broader-above-narrower-same-action-info",
			rules:     `[{"domains":["example.com"],"action":"direct"},{"domains":["sub.example.com"],"action":"direct"}]`,
			wantState: "ok",
			wantSev:   "info",
			wantCount: 1,
		},
		{
			name:      "narrower-above-broader-exception",
			rules:     `[{"domains":["sub.example.com"],"action":"block"},{"domains":["example.com"],"action":"direct"}]`,
			wantState: "ok",
			wantCount: 0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := fixture(t)
			if err := os.MkdirAll(b.runtime, 0700); err != nil {
				t.Fatal(err)
			}
			cfg := `{"sources":[],"rules":` + tc.rules + `}`
			if err := os.WriteFile(b.config, []byte(cfg), 0600); err != nil {
				t.Fatal(err)
			}
			report := b.diagnose(context.Background(), func(_ context.Context, name string, _ ...string) ([]byte, error) {
				if filepath.Base(name) == "ubus" {
					return []byte(`{}`), nil
				}
				return nil, nil
			})
			if !report.OK || len(report.Steps) != 7 {
				t.Fatalf("expected non-fatal 7-step report: %+v", report)
			}
			if report.Steps[2].ID != "routes" || report.Steps[2].State != tc.wantState {
				t.Fatalf("unexpected routes step: %+v", report.Steps[2])
			}
			if len(report.Shadowing) != tc.wantCount {
				t.Fatalf("expected %d shadowing findings, got %+v", tc.wantCount, report.Shadowing)
			}
			if tc.wantCount > 0 && report.Shadowing[0].Severity != tc.wantSev {
				t.Fatalf("expected severity %q, got %+v", tc.wantSev, report.Shadowing[0])
			}
		})
	}
}

func TestValidateRPCReportsNonFailingShadowing(t *testing.T) {
	b := fixture(t)
	raw, err := b.call(context.Background(), "validate", request{
		Config: json.RawMessage(`{"rules":[{"domains":["example.com"],"action":"direct"},{"domains":["sub.example.com"],"action":"block"}]}`),
	})
	if err != nil {
		t.Fatalf("validate must not fail on shadowing: %v", err)
	}
	reply := raw.(map[string]any)
	if reply["ok"] != true {
		t.Fatalf("expected ok=true, got %+v", reply)
	}
	data, err := json.Marshal(reply)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		OK        bool `json:"ok"`
		Shadowing []struct {
			Severity   string `json:"severity"`
			RuleIndex  int    `json:"ruleIndex"`
			ShadowedBy int    `json:"shadowedBy"`
			OverlapPct int    `json:"overlapPct"`
		} `json:"shadowing"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if !decoded.OK || len(decoded.Shadowing) != 1 || decoded.Shadowing[0].Severity != "warning" || decoded.Shadowing[0].RuleIndex != 1 || decoded.Shadowing[0].ShadowedBy != 0 {
		t.Fatalf("unexpected validate response: %s", string(data))
	}
}

func TestValidateRPCShadowingMode(t *testing.T) {
	b := fixture(t)
	raw, err := b.call(context.Background(), "validate", request{
		Mode:   "shadowing",
		Config: json.RawMessage(`{"rules":[{"name":"Empty","domains":[],"action":"direct"},{"name":"Broad","domains":["example.com"],"action":"direct"},{"name":"Narrow","domains":["sub.example.com","other.test"],"action":"block"}]}`),
	})
	if err != nil {
		t.Fatalf("shadowing mode must succeed on draft config: %v", err)
	}
	reply := raw.(map[string]any)
	if reply["ok"] != true {
		t.Fatalf("expected ok=true, got %+v", reply)
	}
	data, _ := json.Marshal(reply)
	var decoded struct {
		Shadowing []struct {
			Scope      string `json:"scope"`
			Item       string `json:"item"`
			SafeToMove bool   `json:"safeToMove"`
			RuleIndex  int    `json:"ruleIndex"`
			ShadowedBy int    `json:"shadowedBy"`
		} `json:"shadowing"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Shadowing) != 1 || decoded.Shadowing[0].Scope != "item" || decoded.Shadowing[0].Item != "sub.example.com" || !decoded.Shadowing[0].SafeToMove {
		t.Fatalf("unexpected shadowing mode response: %s", string(data))
	}
	if _, err := b.call(context.Background(), "validate", request{Mode: "bogus", Config: json.RawMessage(`{"rules":[]}`)}); err == nil {
		t.Fatal("expected unknown validate mode to fail")
	}
}
