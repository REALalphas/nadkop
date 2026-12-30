package router

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nadkop/internal/core"
)

func publishTestGeneration(t *testing.T, b backend, cfg core.Config, nodes []core.Node) string {
	t.Helper()
	if err := os.MkdirAll(b.runtime, 0700); err != nil {
		t.Fatal(err)
	}
	a, err := core.CompileWithGeo(cfg, nodes, b.geoRoot())
	if err != nil {
		t.Fatal(err)
	}
	gen := filepath.Join(b.runtime, "generation.active")
	if err := os.MkdirAll(gen, 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range a.Files() {
		if err := os.WriteFile(filepath.Join(gen, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	current := filepath.Join(b.runtime, "current")
	_ = os.Remove(current)
	if err := os.Symlink(gen, current); err != nil {
		t.Fatal(err)
	}
	resolved, err := filepath.EvalSymlinks(current)
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

type mockRuntimeState struct {
	genDir          string
	xrayRunning     bool
	xrayGenDir      string
	monitorRunning  bool
	monitorGenDir   string
	nfqwsRunning    bool
	nfqwsGenDir     string
	nfqwsCmd        []string
	hasPrerouting   bool
	hasForwardGuard bool
	hasPostrouting  bool
	hasFW4Exception bool
	hasV4Policy     bool
}

func mockNFQWSCommand(genDir string) []string {
	cmd := []string{"/usr/sbin/nfqws"}
	data, err := os.ReadFile(filepath.Join(genDir, "nfqws-args.json"))
	if err != nil {
		return append(cmd, "--hostlist="+filepath.Join(genDir, "zapret-hosts.txt"))
	}
	var args []string
	if json.Unmarshal(data, &args) != nil {
		return append(cmd, "--hostlist="+filepath.Join(genDir, "zapret-hosts.txt"))
	}
	for _, arg := range args {
		switch arg {
		case "--hostlist=/var/run/nadkop/current/zapret-hosts.txt":
			arg = "--hostlist=" + filepath.Join(genDir, "zapret-hosts.txt")
		case "--ipset=/var/run/nadkop/current/zapret-ips.txt":
			arg = "--ipset=" + filepath.Join(genDir, "zapret-ips.txt")
		}
		cmd = append(cmd, arg)
	}
	return cmd
}

func (m mockRuntimeState) runner() commandRunner {
	return func(_ context.Context, name string, args ...string) ([]byte, error) {
		cmd := filepath.Base(name) + " " + strings.Join(args, " ")
		switch {
		case filepath.Base(name) == "xray":
			return nil, nil
		case filepath.Base(name) == "nfqws":
			return []byte("nfqws"), nil
		case strings.HasPrefix(cmd, "ip link show dev "):
			return []byte("br-lan: <UP>"), nil
		case strings.HasPrefix(cmd, "uci -q get "):
			if strings.Contains(cmd, "auto_includes") {
				return []byte("1\n"), nil
			}
			return []byte("0\n"), nil
		case strings.Contains(cmd, "rule show"):
			if !m.hasV4Policy {
				return []byte(`[]`), nil
			}
			return []byte(`[{"priority":10000,"fwmark":"0x10000","fwmask":"0x10000","table":"100","src":"all"}]`), nil
		case strings.Contains(cmd, "route show table all"):
			if !m.hasV4Policy {
				return []byte(`[]`), nil
			}
			return []byte(`[{"table":100,"type":"local","dst":"default","dev":"lo"}]`), nil
		case strings.HasPrefix(cmd, "ubus call service list"):
			if len(args) >= 4 && strings.Contains(args[3], "podkop") {
				return []byte(`{}`), nil
			}
			xrayDir := m.xrayGenDir
			if xrayDir == "" {
				xrayDir = m.genDir
			}
			monDir := m.monitorGenDir
			if monDir == "" {
				monDir = m.genDir
			}
			nfDir := m.nfqwsGenDir
			if nfDir == "" {
				nfDir = m.genDir
			}
			nfCmd := m.nfqwsCmd
			if nfCmd == nil {
				nfCmd = mockNFQWSCommand(nfDir)
			}
			payload := map[string]any{
				"nadkop": map[string]any{
					"instances": map[string]any{
						"xray": map[string]any{
							"running": m.xrayRunning,
							"pid":     0,
							"command": []string{"/usr/bin/xray", "run", "-config", filepath.Join(xrayDir, "xray.json")},
						},
						"monitor": map[string]any{
							"running": m.monitorRunning,
							"pid":     0,
							"command": []string{"/usr/bin/nadkop", "monitor", "-manifest", filepath.Join(monDir, "health.json")},
						},
						"nfqws": map[string]any{
							"running": m.nfqwsRunning,
							"pid":     0,
							"command": nfCmd,
						},
					},
				},
			}
			return json.Marshal(payload)
		case cmd == "nft list table inet nadkop":
			if !m.hasPrerouting && !m.hasPostrouting {
				return nil, errors.New("no such table")
			}
			return []byte("table inet nadkop {}"), nil
		case cmd == "nft list chain inet nadkop prerouting":
			if !m.hasPrerouting {
				return nil, errors.New("no such chain")
			}
			return []byte("chain prerouting {}"), nil
		case cmd == "nft list chain inet nadkop forward_guard":
			if !m.hasForwardGuard {
				return nil, errors.New("no such chain")
			}
			return []byte("chain forward_guard {}"), nil
		case cmd == "nft list chain inet nadkop postrouting":
			if !m.hasPostrouting {
				return nil, errors.New("no such chain")
			}
			return []byte("chain postrouting {}"), nil
		case cmd == "nft -a list chain inet fw4 input" || cmd == "nft list chain inet fw4 input":
			if !m.hasFW4Exception {
				return []byte("chain input { policy accept; }"), nil
			}
			return []byte("chain input { iifname { \"br-lan\" } meta mark & 0x10000 == 0x10000 accept comment \"nadkop-tproxy\" # handle 7\n}"), nil
		case strings.HasPrefix(cmd, "nft -c -f "):
			return nil, nil
		default:
			return nil, fmt.Errorf("unexpected command: %s", cmd)
		}
	}
}

func TestUpdaterRefreshSkipsNoOpRestartIncludingMultiServerProbeToken(t *testing.T) {
	b := fixture(t)
	rawNodes := []byte(`[
		{"tag":"A","protocol":"socks","settings":{"servers":[{"address":"198.51.100.1","port":2081}]}},
		{"tag":"B","protocol":"socks","settings":{"servers":[{"address":"198.51.100.2","port":2082}]}}
	]`)
	nodes, err := core.ParseSubscription("provider", rawNodes)
	if err != nil {
		t.Fatal(err)
	}
	summaries, err := core.SyncServers(filepath.Join(filepath.Dir(b.config), "servers.json"), nodes, core.Config{})
	if err != nil {
		t.Fatal(err)
	}
	cfg := core.Config{
		Default:             "direct",
		SOCKSPort:           1080,
		WANInterface:        "eth0",
		UpdateIntervalHours: 6,
		ZapretArgs:          []string{"--filter-tcp=443", "--dpi-desync=fake"},
		Transparent: core.TransparentSettings{
			Enabled:    true,
			Interfaces: []string{"br-lan"},
		},
		Sources: []core.Source{{Name: "provider", URL: "https://example.test/sub"}},
		Rules: []core.Rule{
			{Name: "AI", Action: "proxy", Domains: []string{"googleapis.com"}, NodeRefs: []string{summaries[0].ID, summaries[1].ID}},
			{Name: "DPI", Action: "zapret", Domains: []string{"dpi.test"}},
		},
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b.config, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	activeGen := publishTestGeneration(t, b, cfg, nodes)

	state := mockRuntimeState{
		genDir:          activeGen,
		xrayRunning:     true,
		monitorRunning:  true,
		nfqwsRunning:    true,
		hasPrerouting:   true,
		hasForwardGuard: true,
		hasPostrouting:  true,
		hasFW4Exception: true,
		hasV4Policy:     true,
	}
	load := func(_ context.Context, s core.Source) ([]core.Node, error) {
		return core.ParseSubscription(s.Name, rawNodes)
	}
	starts := 0
	err = b.updateOnce(context.Background(), func(ctx context.Context) error {
		return b.refreshWith(ctx, load, state.runner(), func(_ context.Context, _ string) error {
			starts++
			return nil
		})
	})
	if err != nil {
		t.Fatalf("no-op refresh failed: %v", err)
	}
	if starts != 0 {
		t.Fatalf("expected no-op refresh to skip restart, got %d start(s)", starts)
	}
	dirs, _ := filepath.Glob(filepath.Join(b.runtime, "generation.*"))
	if len(dirs) != 1 || dirs[0] != activeGen {
		t.Fatalf("temporary candidate generation was not cleaned up: %v", dirs)
	}
	status, err := core.ReadActionStatus(filepath.Join(b.runtime, "update-status.json"))
	if err != nil || !status.OK || status.State != "ok" || status.Generation != activeGen {
		t.Fatalf("unexpected update status after no-op refresh: %+v err=%v", status, err)
	}
}

func TestUpdaterRefreshRestartsWhenSubscriptionChanges(t *testing.T) {
	b := fixture(t)
	initialNodes := []byte(`[
		{"tag":"A","protocol":"socks","settings":{"servers":[{"address":"198.51.100.1","port":2081}]}},
		{"tag":"B","protocol":"socks","settings":{"servers":[{"address":"198.51.100.2","port":2082}]}}
	]`)
	updatedNodes := []byte(`[
		{"tag":"A","protocol":"socks","settings":{"servers":[{"address":"198.51.100.1","port":2081}]}},
		{"tag":"B","protocol":"socks","settings":{"servers":[{"address":"198.51.100.99","port":2082}]}}
	]`)
	nodes, err := core.ParseSubscription("provider", initialNodes)
	if err != nil {
		t.Fatal(err)
	}
	summaries, err := core.SyncServers(filepath.Join(filepath.Dir(b.config), "servers.json"), nodes, core.Config{})
	if err != nil {
		t.Fatal(err)
	}
	cfg := core.Config{
		Default:             "direct",
		SOCKSPort:           1080,
		UpdateIntervalHours: 6,
		Sources:             []core.Source{{Name: "provider", URL: "https://example.test/sub"}},
		Rules:               []core.Rule{{Name: "AI", Action: "proxy", Domains: []string{"googleapis.com"}, NodeRefs: []string{summaries[0].ID, summaries[1].ID}}},
	}
	encoded, _ := json.Marshal(cfg)
	if err := os.WriteFile(b.config, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	activeGen := publishTestGeneration(t, b, cfg, nodes)
	state := mockRuntimeState{
		genDir:         activeGen,
		xrayRunning:    true,
		monitorRunning: true,
	}
	load := func(_ context.Context, s core.Source) ([]core.Node, error) {
		return core.ParseSubscription(s.Name, updatedNodes)
	}
	var startedDir string
	err = b.refreshWith(context.Background(), load, state.runner(), func(_ context.Context, dir string) error {
		startedDir = dir
		return nil
	})
	if err != nil {
		t.Fatalf("refresh with changed subscription failed: %v", err)
	}
	if startedDir == "" || startedDir == activeGen {
		t.Fatalf("expected restart with new generation, got %q", startedDir)
	}
	if _, err := os.Stat(filepath.Join(startedDir, "xray.json")); err != nil {
		t.Fatalf("started generation should remain owned by service: %v", err)
	}
}

func TestUpdaterRefreshRestartsWhenRuntimeUnhealthyOrJournalPending(t *testing.T) {
	rawNodes := []byte(`[{"tag":"A","protocol":"socks","settings":{"servers":[{"address":"198.51.100.1","port":2081}]}},{"tag":"B","protocol":"socks","settings":{"servers":[{"address":"198.51.100.2","port":2082}]}}]`)

	cases := []struct {
		name    string
		breakFn func(t *testing.T, b backend, activeGen string, state *mockRuntimeState)
	}{
		{
			name: "xray-stopped",
			breakFn: func(_ *testing.T, _ backend, _ string, s *mockRuntimeState) {
				s.xrayRunning = false
			},
		},
		{
			name: "xray-stale-generation",
			breakFn: func(t *testing.T, b backend, _ string, s *mockRuntimeState) {
				stale := filepath.Join(b.runtime, "generation.stale")
				if err := os.MkdirAll(stale, 0700); err != nil {
					t.Fatal(err)
				}
				s.xrayGenDir = stale
			},
		},
		{
			name: "monitor-stopped",
			breakFn: func(_ *testing.T, _ backend, _ string, s *mockRuntimeState) {
				s.monitorRunning = false
			},
		},
		{
			name: "nfqws-stopped",
			breakFn: func(_ *testing.T, _ backend, _ string, s *mockRuntimeState) {
				s.nfqwsRunning = false
			},
		},
		{
			name: "nfqws-stale-generation",
			breakFn: func(t *testing.T, b backend, activeGen string, s *mockRuntimeState) {
				stale := filepath.Join(b.runtime, "generation.stale")
				if err := os.MkdirAll(stale, 0700); err != nil {
					t.Fatal(err)
				}
				rawArgs, err := os.ReadFile(filepath.Join(activeGen, "nfqws-args.json"))
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(stale, "nfqws-args.json"), rawArgs, 0600); err != nil {
					t.Fatal(err)
				}
				s.nfqwsGenDir = stale
			},
		},
		{
			name: "missing-prerouting",
			breakFn: func(_ *testing.T, _ backend, _ string, s *mockRuntimeState) {
				s.hasPrerouting = false
			},
		},
		{
			name: "missing-forward-guard",
			breakFn: func(_ *testing.T, _ backend, _ string, s *mockRuntimeState) {
				s.hasForwardGuard = false
			},
		},
		{
			name: "missing-postrouting",
			breakFn: func(_ *testing.T, _ backend, _ string, s *mockRuntimeState) {
				s.hasPostrouting = false
			},
		},
		{
			name: "missing-fw4-exception",
			breakFn: func(_ *testing.T, _ backend, _ string, s *mockRuntimeState) {
				s.hasFW4Exception = false
			},
		},
		{
			name: "missing-policy-route",
			breakFn: func(_ *testing.T, _ backend, _ string, s *mockRuntimeState) {
				s.hasV4Policy = false
			},
		},
		{
			name: "pending-network-journal",
			breakFn: func(t *testing.T, b backend, activeGen string, _ *mockRuntimeState) {
				journal, _ := json.Marshal(networkTransaction{Generation: activeGen})
				if err := os.WriteFile(b.networkJournal(), journal, 0600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "missing-current-symlink",
			breakFn: func(t *testing.T, b backend, _ string, s *mockRuntimeState) {
				s.hasPrerouting = false
				s.hasPostrouting = false
				if err := os.Remove(filepath.Join(b.runtime, "current")); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "corrupted-health-password-mismatch",
			breakFn: func(t *testing.T, _ backend, activeGen string, _ *mockRuntimeState) {
				path := filepath.Join(activeGen, "health.json")
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				var m map[string]any
				if err := json.Unmarshal(data, &m); err != nil {
					t.Fatal(err)
				}
				m["password"] = "mismatched-token"
				out, _ := json.Marshal(m)
				if err := os.WriteFile(path, out, 0600); err != nil {
					t.Fatal(err)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := fixture(t)
			nodes, err := core.ParseSubscription("provider", rawNodes)
			if err != nil {
				t.Fatal(err)
			}
			summaries, err := core.SyncServers(filepath.Join(filepath.Dir(b.config), "servers.json"), nodes, core.Config{})
			if err != nil {
				t.Fatal(err)
			}
			cfg := core.Config{
				Default:             "direct",
				SOCKSPort:           1080,
				WANInterface:        "eth0",
				UpdateIntervalHours: 6,
				ZapretArgs:          []string{"--filter-tcp=443", "--dpi-desync=fake"},
				Transparent: core.TransparentSettings{
					Enabled:    true,
					Interfaces: []string{"br-lan"},
				},
				Sources: []core.Source{{Name: "provider", URL: "https://example.test/sub"}},
				Rules: []core.Rule{
					{Name: "AI", Action: "proxy", Domains: []string{"googleapis.com"}, NodeRefs: []string{summaries[0].ID, summaries[1].ID}},
					{Name: "DPI", Action: "zapret", Domains: []string{"dpi.test"}},
				},
			}
			encoded, _ := json.Marshal(cfg)
			if err := os.WriteFile(b.config, encoded, 0600); err != nil {
				t.Fatal(err)
			}
			activeGen := publishTestGeneration(t, b, cfg, nodes)
			state := mockRuntimeState{
				genDir:          activeGen,
				xrayRunning:     true,
				monitorRunning:  true,
				nfqwsRunning:    true,
				hasPrerouting:   true,
				hasForwardGuard: true,
				hasPostrouting:  true,
				hasFW4Exception: true,
				hasV4Policy:     true,
			}
			tc.breakFn(t, b, activeGen, &state)

			load := func(_ context.Context, s core.Source) ([]core.Node, error) {
				return core.ParseSubscription(s.Name, rawNodes)
			}
			starts := 0
			err = b.refreshWith(context.Background(), load, state.runner(), func(_ context.Context, _ string) error {
				starts++
				return nil
			})
			if err != nil {
				t.Fatalf("refresh failed unexpectedly: %v", err)
			}
			if starts != 1 {
				t.Fatalf("expected restart for %s, got %d starts", tc.name, starts)
			}
		})
	}
}

func TestUpdaterRefreshCleansUpCandidateOnStartFailure(t *testing.T) {
	b := fixture(t)
	cfg := core.Config{Default: "direct", SOCKSPort: 1080, UpdateIntervalHours: 6}
	encoded, _ := json.Marshal(cfg)
	if err := os.WriteFile(b.config, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	state := mockRuntimeState{}
	err := b.refreshWith(context.Background(), func(context.Context, core.Source) ([]core.Node, error) {
		return nil, nil
	}, state.runner(), func(context.Context, string) error {
		return errors.New("injected start failure")
	})
	if err == nil {
		t.Fatal("expected start failure")
	}
	dirs, _ := filepath.Glob(filepath.Join(b.runtime, "generation.*"))
	if len(dirs) != 0 {
		t.Fatalf("candidate generation leaked after failed start: %v", dirs)
	}
}

func TestUpdaterRefreshSkipsNoOpRestartSingleServer(t *testing.T) {
	b := fixture(t)
	rawNodes := []byte(`[{"tag":"A","protocol":"socks","settings":{"servers":[{"address":"198.51.100.1","port":2081}]}}]`)
	nodes, err := core.ParseSubscription("provider", rawNodes)
	if err != nil {
		t.Fatal(err)
	}
	summaries, err := core.SyncServers(filepath.Join(filepath.Dir(b.config), "servers.json"), nodes, core.Config{})
	if err != nil {
		t.Fatal(err)
	}
	cfg := core.Config{
		Default:             "direct",
		SOCKSPort:           1080,
		UpdateIntervalHours: 6,
		Transparent: core.TransparentSettings{
			Enabled:    true,
			Interfaces: []string{"br-lan"},
		},
		Sources: []core.Source{{Name: "provider", URL: "https://example.test/sub"}},
		Rules:   []core.Rule{{Name: "AI", Action: "proxy", Domains: []string{"googleapis.com"}, NodeRef: summaries[0].ID}},
	}
	encoded, _ := json.Marshal(cfg)
	if err := os.WriteFile(b.config, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	activeGen := publishTestGeneration(t, b, cfg, nodes)
	state := mockRuntimeState{
		genDir:          activeGen,
		xrayRunning:     true,
		hasPrerouting:   true,
		hasForwardGuard: true,
		hasFW4Exception: true,
		hasV4Policy:     true,
	}
	starts := 0
	err = b.refreshWith(context.Background(), func(_ context.Context, s core.Source) ([]core.Node, error) {
		return core.ParseSubscription(s.Name, rawNodes)
	}, state.runner(), func(_ context.Context, _ string) error {
		starts++
		return nil
	})
	if err != nil {
		t.Fatalf("single-server no-op refresh failed: %v", err)
	}
	if starts != 0 {
		t.Fatalf("expected single-server no-op refresh to skip restart, got %d start(s)", starts)
	}
}

func TestUpdaterRuleListSchedulingAndRetry(t *testing.T) {
	b := fixture(t)
	lists := []core.RuleList{
		{Name: "auto_default", URL: "https://lists.example/a.txt", Kind: "domains", AutoUpdate: true, IntervalHours: 0},
		{Name: "auto_2h", URL: "https://lists.example/b.txt", Kind: "ips", AutoUpdate: true, IntervalHours: 2},
		{Name: "manual", URL: "https://lists.example/c.txt", Kind: "domains", AutoUpdate: false},
	}
	cfg := core.Config{Lists: lists}
	last := map[string]time.Time{}
	t0 := time.Unix(1_700_000_000, 0)

	due := listsDueForUpdate(lists, last, t0)
	if len(due) != 2 || due[0].Name != "auto_default" || due[1].Name != "auto_2h" {
		t.Fatalf("unexpected initially due lists: %+v", due)
	}

	changed, err := b.updateRuleLists(context.Background(), cfg, due, last, t0, func(_ context.Context, _ core.Config, _ string, l core.RuleList) (bool, error) {
		if l.Name == "auto_2h" {
			return false, errors.New("temporary failure")
		}
		return true, nil
	})
	if err == nil || !changed {
		t.Fatalf("expected changed=true and error for partial failure, got changed=%v err=%v", changed, err)
	}

	// 10 minutes later: neither list is due (24h success, 15m failure cooldown).
	if got := listsDueForUpdate(lists, last, t0.Add(10*time.Minute)); len(got) != 0 {
		t.Fatalf("expected no due lists at +10m, got %+v", got)
	}
	// 15 minutes later: failed list retries, succeeded list waits for 24h.
	if got := listsDueForUpdate(lists, last, t0.Add(15*time.Minute)); len(got) != 1 || got[0].Name != "auto_2h" {
		t.Fatalf("expected auto_2h retry at +15m, got %+v", got)
	}
	// 24 hours later: both auto lists are due again, manual never is.
	if got := listsDueForUpdate(lists, last, t0.Add(24*time.Hour)); len(got) != 2 {
		t.Fatalf("expected 2 due lists at +24h, got %+v", got)
	}
}

func TestGeoRPCIncludesListStatusesAndRejectsUnknownAction(t *testing.T) {
	b := fixture(t)
	list := core.RuleList{Name: "sites", URL: "https://lists.example/sites.txt", Kind: "domains"}
	if _, _, err := core.InstallRuleListFile(b.listsRoot(), list, []byte("alpha.example\nbeta.example\n")); err != nil {
		t.Fatal(err)
	}
	cfg := core.Config{Lists: []core.RuleList{list}}
	raw, _ := json.Marshal(cfg)
	if err := os.WriteFile(b.config, raw, 0600); err != nil {
		t.Fatal(err)
	}
	res := b.geoCatalogue()
	statuses, ok := res["lists"].([]core.RuleListStatus)
	if !ok || len(statuses) != 1 || !statuses[0].Available || statuses[0].Count != 2 || statuses[0].Name != "sites" {
		t.Fatalf("unexpected geodata lists status: %+v", res["lists"])
	}
	if _, err := b.call(context.Background(), "updategeo", request{Action: "unknown"}); err == nil {
		t.Fatal("expected unknown updategeo action to fail")
	}
}

func TestUpdaterRefreshSkipsNoOpRestartPureL4AndDomainlessL7Zapret(t *testing.T) {
	rawNodes := []byte(`[{"tag":"A","protocol":"socks","settings":{"servers":[{"address":"198.51.100.1","port":2081}]}}]`)
	cases := []struct {
		name  string
		rule  core.Rule
		drift bool
	}{
		{
			name: "pure-l4-skip-noop",
			rule: core.Rule{Name: "Voice", Action: "zapret", Network: "udp", Ports: []string{"50000-65535"}},
		},
		{
			name: "domainless-l7-skip-noop",
			rule: core.Rule{Name: "Discord", Action: "zapret", ZapretL7: []string{"discord"}, Ports: []string{"50000-65535"}},
		},
		{
			name:  "pure-l4-stale-args-restarts",
			rule:  core.Rule{Name: "Voice", Action: "zapret", Network: "udp", Ports: []string{"50000-65535"}},
			drift: true,
		},
		{
			name:  "domainless-l7-stale-args-restarts",
			rule:  core.Rule{Name: "Discord", Action: "zapret", ZapretL7: []string{"discord"}, Ports: []string{"50000-65535"}},
			drift: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := fixture(t)
			nodes, err := core.ParseSubscription("provider", rawNodes)
			if err != nil {
				t.Fatal(err)
			}
			summaries, err := core.SyncServers(filepath.Join(filepath.Dir(b.config), "servers.json"), nodes, core.Config{})
			if err != nil {
				t.Fatal(err)
			}
			cfg := core.Config{
				Default:             "direct",
				SOCKSPort:           1080,
				WANInterface:        "eth0",
				UpdateIntervalHours: 6,
				ZapretArgs:          []string{"--filter-tcp=443", "--dpi-desync=fake"},
				Transparent: core.TransparentSettings{
					Enabled:    true,
					Interfaces: []string{"br-lan"},
				},
				Sources: []core.Source{{Name: "provider", URL: "https://example.test/sub"}},
				Rules: []core.Rule{
					tc.rule,
					{Name: "AI", Action: "proxy", Domains: []string{"googleapis.com"}, NodeRef: summaries[0].ID},
				},
			}
			encoded, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(b.config, encoded, 0600); err != nil {
				t.Fatal(err)
			}
			activeGen := publishTestGeneration(t, b, cfg, nodes)
			rawArgs, err := os.ReadFile(filepath.Join(activeGen, "nfqws-args.json"))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(rawArgs), "--hostlist=") || strings.Contains(string(rawArgs), "--ipset=") {
				t.Fatalf("expected no --hostlist=/--ipset= in %s, got %s", tc.name, rawArgs)
			}
			state := mockRuntimeState{
				genDir:          activeGen,
				xrayRunning:     true,
				nfqwsRunning:    true,
				hasPrerouting:   true,
				hasForwardGuard: true,
				hasPostrouting:  true,
				hasFW4Exception: true,
				hasV4Policy:     true,
			}
			if tc.drift {
				cmd := mockNFQWSCommand(activeGen)
				cmd[len(cmd)-1] = "--dpi-desync=multisplit"
				state.nfqwsCmd = cmd
			}
			starts := 0
			err = b.refreshWith(context.Background(), func(_ context.Context, s core.Source) ([]core.Node, error) {
				return core.ParseSubscription(s.Name, rawNodes)
			}, state.runner(), func(_ context.Context, _ string) error {
				starts++
				return nil
			})
			if err != nil {
				t.Fatalf("refresh failed: %v", err)
			}
			want := 0
			if tc.drift {
				want = 1
			}
			if starts != want {
				t.Fatalf("got %d start(s), want %d", starts, want)
			}
		})
	}
}

func TestInstanceUsesGenerationNFQWS(t *testing.T) {
	root := t.TempDir()
	realGen := filepath.Join(root, "real", "generation.active")
	staleGen := filepath.Join(root, "real", "generation.stale")
	if err := os.MkdirAll(realGen, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(staleGen, 0700); err != nil {
		t.Fatal(err)
	}
	symlinkRoot := filepath.Join(root, "var-run")
	if err := os.Symlink(filepath.Join(root, "real"), symlinkRoot); err != nil {
		t.Fatal(err)
	}
	resolvedGen, err := filepath.EvalSymlinks(realGen)
	if err != nil {
		t.Fatal(err)
	}
	writeArgs := func(dir string, args []string) {
		t.Helper()
		raw, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "nfqws-args.json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}

	hostArgs := []string{"--qnum=200", "--hostlist=/var/run/nadkop/current/zapret-hosts.txt", "--dpi-desync=fake"}
	ipsetArgs := []string{"--qnum=200", "--ipset=/var/run/nadkop/current/zapret-ips.txt", "--dpi-desync=fake"}
	multiArgs := []string{
		"--qnum=200",
		"--hostlist=/var/run/nadkop/current/zapret-hosts.txt",
		"--dpi-desync=fake",
		"--new",
		"--ipset=/var/run/nadkop/current/zapret-ips.txt",
		"--dpi-desync=multisplit",
	}
	writeArgs(resolvedGen, hostArgs)
	cases := []struct {
		name string
		args []string
		cmd  []string
		want bool
	}{
		{
			name: "empty-command-keeps-compat",
			args: hostArgs,
			cmd:  nil,
			want: true,
		},
		{
			name: "hostlist-matching-gen",
			args: hostArgs,
			cmd:  []string{"/usr/sbin/nfqws", "--qnum=200", "--hostlist=" + filepath.Join(resolvedGen, "zapret-hosts.txt"), "--dpi-desync=fake"},
			want: true,
		},
		{
			name: "hostlist-matching-via-symlink",
			args: hostArgs,
			cmd:  []string{"/usr/sbin/nfqws", "--qnum=200", "--hostlist=" + filepath.Join(symlinkRoot, "generation.active", "zapret-hosts.txt"), "--dpi-desync=fake"},
			want: true,
		},
		{
			name: "hostlist-stale-gen",
			args: hostArgs,
			cmd:  []string{"/usr/sbin/nfqws", "--qnum=200", "--hostlist=" + filepath.Join(staleGen, "zapret-hosts.txt"), "--dpi-desync=fake"},
			want: false,
		},
		{
			name: "hostlist-wrong-basename",
			args: hostArgs,
			cmd:  []string{"/usr/sbin/nfqws", "--qnum=200", "--hostlist=" + filepath.Join(resolvedGen, "zapret-ips.txt"), "--dpi-desync=fake"},
			want: false,
		},
		{
			name: "ipset-matching-gen",
			args: ipsetArgs,
			cmd:  []string{"/usr/sbin/nfqws", "--qnum=200", "--ipset=" + filepath.Join(resolvedGen, "zapret-ips.txt"), "--dpi-desync=fake"},
			want: true,
		},
		{
			name: "ipset-matching-via-symlink",
			args: ipsetArgs,
			cmd:  []string{"/usr/sbin/nfqws", "--qnum=200", "--ipset=" + filepath.Join(symlinkRoot, "generation.active", "zapret-ips.txt"), "--dpi-desync=fake"},
			want: true,
		},
		{
			name: "ipset-stale-gen",
			args: ipsetArgs,
			cmd:  []string{"/usr/sbin/nfqws", "--qnum=200", "--ipset=" + filepath.Join(staleGen, "zapret-ips.txt"), "--dpi-desync=fake"},
			want: false,
		},
		{
			name: "ipset-wrong-basename",
			args: ipsetArgs,
			cmd:  []string{"/usr/sbin/nfqws", "--qnum=200", "--ipset=" + filepath.Join(resolvedGen, "zapret-hosts.txt"), "--dpi-desync=fake"},
			want: false,
		},
		{
			name: "multi-profile-matching-gen",
			args: multiArgs,
			cmd: []string{
				"/usr/sbin/nfqws",
				"--qnum=200",
				"--hostlist=" + filepath.Join(resolvedGen, "zapret-hosts.txt"),
				"--dpi-desync=fake",
				"--new",
				"--ipset=" + filepath.Join(resolvedGen, "zapret-ips.txt"),
				"--dpi-desync=multisplit",
			},
			want: true,
		},
		{
			name: "multi-profile-ipset-stale",
			args: multiArgs,
			cmd: []string{
				"/usr/sbin/nfqws",
				"--qnum=200",
				"--hostlist=" + filepath.Join(resolvedGen, "zapret-hosts.txt"),
				"--dpi-desync=fake",
				"--new",
				"--ipset=" + filepath.Join(staleGen, "zapret-ips.txt"),
				"--dpi-desync=multisplit",
			},
			want: false,
		},
		{
			name: "multi-profile-hostlist-stale",
			args: multiArgs,
			cmd: []string{
				"/usr/sbin/nfqws",
				"--qnum=200",
				"--hostlist=" + filepath.Join(staleGen, "zapret-hosts.txt"),
				"--dpi-desync=fake",
				"--new",
				"--ipset=" + filepath.Join(resolvedGen, "zapret-ips.txt"),
				"--dpi-desync=multisplit",
			},
			want: false,
		},
		{
			name: "extra-argument",
			args: hostArgs,
			cmd:  []string{"/usr/sbin/nfqws", "--qnum=200", "--hostlist=" + filepath.Join(resolvedGen, "zapret-hosts.txt"), "--dpi-desync=fake", "--debug"},
			want: false,
		},
		{
			name: "missing-argument",
			args: hostArgs,
			cmd:  []string{"/usr/sbin/nfqws", "--qnum=200", "--hostlist=" + filepath.Join(resolvedGen, "zapret-hosts.txt")},
			want: false,
		},
		{
			name: "pure-l4-matching",
			args: []string{"--qnum=200", "--filter-udp=50000-65535", "--dpi-desync=fake"},
			cmd:  []string{"/usr/sbin/nfqws", "--qnum=200", "--filter-udp=50000-65535", "--dpi-desync=fake"},
			want: true,
		},
		{
			name: "pure-l4-changed-arg",
			args: []string{"--qnum=200", "--filter-udp=50000-65535", "--dpi-desync=fake"},
			cmd:  []string{"/usr/sbin/nfqws", "--qnum=200", "--filter-udp=50000-65535", "--dpi-desync=multisplit"},
			want: false,
		},
		{
			name: "pure-l4-when-hostlist-expected",
			args: hostArgs,
			cmd:  []string{"/usr/sbin/nfqws", "--qnum=200", "--filter-udp=50000-65535", "--dpi-desync=fake"},
			want: false,
		},
		{
			name: "wrong-binary",
			args: []string{"--qnum=200", "--filter-udp=50000-65535", "--dpi-desync=fake"},
			cmd:  []string{"/usr/bin/nfqws", "--qnum=200", "--filter-udp=50000-65535", "--dpi-desync=fake"},
			want: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			writeArgs(resolvedGen, tc.args)
			if got := instanceUsesGeneration("nfqws", tc.cmd, resolvedGen); got != tc.want {
				t.Fatalf("instanceUsesGeneration = %v, want %v", got, tc.want)
			}
		})
	}
	for _, rawCase := range []struct {
		name string
		raw  string
		cmd  []string
	}{
		{name: "invalid-json", raw: `{not-json`, cmd: []string{"/usr/sbin/nfqws", "--qnum=200"}},
		{name: "null-json", raw: `null`, cmd: []string{"/usr/sbin/nfqws"}},
		{name: "empty-array", raw: `[]`, cmd: []string{"/usr/sbin/nfqws"}},
	} {
		t.Run(rawCase.name, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(resolvedGen, "nfqws-args.json"), []byte(rawCase.raw), 0600); err != nil {
				t.Fatal(err)
			}
			if instanceUsesGeneration("nfqws", rawCase.cmd, resolvedGen) {
				t.Fatalf("expected %s nfqws-args.json to return false", rawCase.name)
			}
		})
	}
	if err := os.Remove(filepath.Join(resolvedGen, "nfqws-args.json")); err != nil {
		t.Fatal(err)
	}
	if instanceUsesGeneration("nfqws", []string{"/usr/sbin/nfqws", "--qnum=200"}, resolvedGen) {
		t.Fatal("expected missing nfqws-args.json to return false")
	}
}

func TestUpdaterInitialListAttempts(t *testing.T) {
	b := fixture(t)
	fresh := core.RuleList{Name: "fresh", URL: "https://lists.example/fresh.txt", Kind: "domains", AutoUpdate: true}
	missing := core.RuleList{Name: "missing", URL: "https://lists.example/missing.txt", Kind: "domains", AutoUpdate: true}
	corrupt := core.RuleList{Name: "corrupt", URL: "https://lists.example/corrupt.txt", Kind: "domains", AutoUpdate: true}
	manual := core.RuleList{Name: "manual", URL: "https://lists.example/manual.txt", Kind: "domains", AutoUpdate: false}
	if _, _, err := core.InstallRuleListFile(b.listsRoot(), fresh, []byte("alpha.example\n")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := core.InstallRuleListFile(b.listsRoot(), manual, []byte("beta.example\n")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(b.listsRoot(), "corrupt.txt"), []byte{0x00, 0xff}, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := core.Config{Lists: []core.RuleList{fresh, missing, corrupt, manual}}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b.config, raw, 0600); err != nil {
		t.Fatal(err)
	}
	attempts := b.initialListAttempts()
	if _, ok := attempts["fresh"]; !ok || attempts["fresh"].IsZero() {
		t.Fatalf("expected fresh list to be seeded from mtime, got %+v", attempts)
	}
	for _, name := range []string{"missing", "corrupt", "manual"} {
		if _, ok := attempts[name]; ok {
			t.Fatalf("did not expect %q to be seeded, got %+v", name, attempts)
		}
	}
	if due := listsDueForUpdate(cfg.Lists, attempts, attempts["fresh"].Add(time.Minute)); len(due) != 2 || due[0].Name != "missing" || due[1].Name != "corrupt" {
		t.Fatalf("unexpected due lists after seeding: %+v", due)
	}
}
