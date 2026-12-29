package router

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"nadkop/internal/core"
)

func TestParseNFTCountersOrderIndependentAndAggregated(t *testing.T) {
	payload := []byte(`{
		"nftables": [
			{"metainfo": {"version": "1.0.9"}},
			{"table": {"family": "inet", "name": "nadkop"}},
			{"rule": {"chain": "prerouting", "expr": [{"accept": null}]}},
			{"rule": {"chain": "prerouting", "comment": "foreign-comment", "expr": [{"counter": {"packets": 999, "bytes": 999}}]}},
			{"rule": {"chain": "prerouting", "comment": "nadkop:tproxy_tcp", "expr": [{"counter": {"packets": 100, "bytes": 50000}}, {"accept": null}]}},
			{"rule": {"chain": "prerouting", "comment": "nadkop:dns_intercept", "expr": [{"accept": null}, {"counter": {"packets": 42, "bytes": 3360}}]}},
			{"rule": {"chain": "prerouting", "comment": "nadkop:tproxy_tcp", "expr": [{"counter": {"packets": 200, "bytes": 100000}}, {"accept": null}]}},
			{"rule": {"chain": "prerouting", "comment": "nadkop:tproxy_udp", "expr": [{"counter": {"packets": 55, "bytes": 44000}}, {"accept": null}]}},
			{"rule": {"chain": "forward_guard", "comment": "nadkop:dot_reject", "expr": [{"counter": {"packets": 7, "bytes": 420}}, {"reject": {"type": "tcp reset"}}]}},
			{"rule": {"chain": "forward_guard", "comment": "nadkop:dot_reject", "expr": [{"counter": {"packets": 3, "bytes": 300}}, {"reject": null}]}},
			{"rule": {"chain": "postrouting", "comment": "nadkop:nfqws_queue", "expr": [{"counter": {"packets": 18446744073709551600, "bytes": 18446744073709551601}}, {"queue": {"num": 200, "flags": ["bypass"]}}]}}
		]
	}`)

	got := parseNFTCounters(payload)
	if len(got) != 5 {
		t.Fatalf("expected 5 counter groups, got %+v", got)
	}
	if got["tproxy_tcp"].Packets != 300 || got["tproxy_tcp"].Bytes != 150000 {
		t.Fatalf("unexpected tproxy_tcp: %+v", got["tproxy_tcp"])
	}
	if got["tproxy_udp"].Packets != 55 || got["tproxy_udp"].Bytes != 44000 {
		t.Fatalf("unexpected tproxy_udp: %+v", got["tproxy_udp"])
	}
	if got["dns_intercept"].Packets != 42 || got["dns_intercept"].Bytes != 3360 {
		t.Fatalf("unexpected dns_intercept: %+v", got["dns_intercept"])
	}
	if got["dot_reject"].Packets != 10 || got["dot_reject"].Bytes != 720 {
		t.Fatalf("unexpected dot_reject: %+v", got["dot_reject"])
	}
	if got["nfqws_queue"].Packets != 18446744073709551600 || got["nfqws_queue"].Bytes != 18446744073709551601 {
		t.Fatalf("uint64 counter lost precision: %+v", got["nfqws_queue"])
	}

	if bad := parseNFTCounters([]byte("not json")); bad != nil {
		t.Fatalf("expected nil on invalid JSON, got %+v", bad)
	}
	if empty := parseNFTCounters([]byte(`{"nftables":[]}`)); empty != nil {
		t.Fatalf("expected nil on empty table, got %+v", empty)
	}
}

func TestStatusWithIncludesAndDegradesCounters(t *testing.T) {
	dir := t.TempDir()
	b := backend{config: filepath.Join(dir, "config.json"), nodes: filepath.Join(dir, "nodes.json"), runtime: filepath.Join(dir, "run")}

	okRun := func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "/usr/sbin/nft" && len(args) == 6 && args[0] == "-j" && args[1] == "-t" && args[2] == "list" && args[3] == "table" && args[4] == "inet" && args[5] == "nadkop" {
			return []byte(`{"nftables":[{"rule":{"comment":"nadkop:tproxy_tcp","expr":[{"counter":{"packets":12,"bytes":1234}}]}}]}`), nil
		}
		return nil, errors.New("not mocked")
	}
	st := b.statusWith(context.Background(), okRun, filepath.Join(dir, "queue")).(map[string]any)
	counters, ok := st["counters"].(map[string]TrafficCounter)
	if !ok || counters["tproxy_tcp"].Packets != 12 || counters["tproxy_tcp"].Bytes != 1234 {
		t.Fatalf("expected counters in status response, got %#v", st["counters"])
	}

	errRun := func(_ context.Context, name string, args ...string) ([]byte, error) {
		return nil, errors.New("nft missing")
	}
	stErr := b.statusWith(context.Background(), errRun, filepath.Join(dir, "queue")).(map[string]any)
	if _, exists := stErr["counters"]; exists {
		t.Fatalf("expected counters omitted when nft fails, got %#v", stErr["counters"])
	}
}

func TestTraceRPCSavedAndDraftConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	nodesPath := filepath.Join(dir, "nodes.json")
	runDir := filepath.Join(dir, "run")

	remoteList := core.RuleList{Name: "custom-domains", URL: "https://example.com/list.txt", Kind: "domains"}
	savedCfg := core.Config{
		Default: "direct",
		Sources: []core.Source{{Name: "sub", URL: "https://invalid.example.invalid/sub"}},
		Lists:   []core.RuleList{remoteList},
		Rules: []core.Rule{
			{Name: "Saved rule", Domains: []string{"saved.example"}, Action: "block"},
			{Name: "List rule", Lists: []string{"custom-domains"}, Action: "block"},
		},
	}
	data, err := json.Marshal(savedCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nodesPath, []byte("[]\n"), 0600); err != nil {
		t.Fatal(err)
	}

	b := backend{config: cfgPath, nodes: nodesPath, runtime: runDir}
	if _, _, err := core.InstallRuleListFile(b.listsRoot(), remoteList, []byte("listed.example\n")); err != nil {
		t.Fatal(err)
	}

	// Saved config trace with omitted, null, and {} config (must NOT fetch remote subscription URL!).
	for _, tc := range []struct {
		name string
		cfg  json.RawMessage
	}{
		{"omitted", nil},
		{"null", json.RawMessage(`null`)},
		{"empty-object", json.RawMessage(`{}`)},
		{"empty-object-whitespace", json.RawMessage(`{   }`)},
	} {
		t.Run("config-"+tc.name, func(t *testing.T) {
			rawResp, err := b.call(context.Background(), "trace", request{Target: "https://sub.saved.example/path", Network: "tcp", Config: tc.cfg})
			if err != nil {
				t.Fatalf("trace saved (%s) failed: %v", tc.name, err)
			}
			resp := rawResp.(map[string]any)
			res := resp["result"].(core.TraceResult)
			if resp["source"] != "saved" || !res.Matched || res.Action != "block" || res.RuleName != "Saved rule" {
				t.Fatalf("unexpected saved trace response (%s): %+v", tc.name, resp)
			}
		})
	}

	// Remote .txt list match via b.listsRoot().
	rawListResp, err := b.call(context.Background(), "trace", request{Target: "sub.listed.example", Network: "tcp"})
	if err != nil {
		t.Fatalf("trace list failed: %v", err)
	}
	listResp := rawListResp.(map[string]any)
	listRes := listResp["result"].(core.TraceResult)
	if listResp["source"] != "saved" || !listRes.Matched || listRes.Action != "block" || listRes.RuleName != "List rule" || listRes.Reason != "list custom-domains (domain:listed.example)" {
		t.Fatalf("unexpected list trace response: %+v", listResp)
	}

	// Draft config override trace.
	draftCfg := core.Config{
		Default: "block",
		Rules: []core.Rule{
			{Name: "Draft rule", Domains: []string{"draft.example"}, Action: "direct"},
		},
	}
	draftJSON, _ := json.Marshal(draftCfg)
	rawDraft, err := b.call(context.Background(), "trace", request{Target: "draft.example", Network: "tcp", Config: draftJSON})
	if err != nil {
		t.Fatalf("trace draft failed: %v", err)
	}
	draftResp := rawDraft.(map[string]any)
	draftRes := draftResp["result"].(core.TraceResult)
	if draftResp["source"] != "draft" || !draftRes.Matched || draftRes.Action != "direct" || draftRes.RuleName != "Draft rule" {
		t.Fatalf("unexpected draft trace response: %+v", draftResp)
	}

	// Invalid target returns clean error.
	if _, err := b.call(context.Background(), "trace", request{Target: "not a domain"}); err == nil {
		t.Fatal("expected error for invalid trace target")
	}
}
