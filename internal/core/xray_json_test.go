package core

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

const profileFixture = `[
 {"remarks":"First / profile","dns":{"servers":["provider.example"]},"inbounds":[{"port":9999}],"routing":{"rules":[]},"outbounds":[
  {"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"first.example","port":443,"users":[{"id":"00000000-0000-4000-8000-000000000001"}]}]},"streamSettings":{"network":"xhttp","sockopt":{"dialerProxy":"fragment"},"xhttpSettings":{"extra":{"downloadSettings":{"sockopt":{"dialerProxy":"fragment"}}}}},"mux":{"enabled":true,"concurrency":8},"sendThrough":"0.0.0.0","targetStrategy":"AsIs"},
  {"tag":"fragment","protocol":"freedom","settings":{"fragment":{"packets":"tlshello","length":"10-20","interval":"1-2"}}},
  {"tag":"direct","protocol":"freedom"},{"tag":"block","protocol":"blackhole"}]},
 {"remarks":"Second profile","outbounds":[
  {"tag":"proxy","protocol":"trojan","settings":{"servers":[{"address":"second.example","port":443,"password":"test-password"}]},"proxySettings":{"tag":"fragment","transportLayer":true}},
  {"tag":"fragment","protocol":"freedom"},{"tag":"direct","protocol":"freedom"}]}]`

func TestLoadRequestsXrayJSONAndRejectsLinkFallback(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.UserAgent(), "Happ/") && r.Header.Get("Accept") == "application/json" {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(profileFixture))
			return
		}
		w.Write([]byte(base64.StdEncoding.EncodeToString([]byte("vless://test@host.example:443?security=tls#link"))))
	}))
	defer server.Close()
	source := Source{Name: "provider", URL: server.URL}
	load := func() ([]Node, error) {
		return loadContext(context.Background(), source, server.Client().Transport, filepath.Join(t.TempDir(), "hwid"), DeviceInfo{})
	}
	nodes, err := load()
	if err != nil || len(nodes) != 4 || nodes[0].Tag != "provider/First _ profile" {
		t.Fatalf("JSON negotiation failed: %v", err)
	}
	// Manual headers retain priority, but must not silently switch JSON to links.
	source.Headers = map[string]string{"user-agent": "LegacyClient"}
	if _, err := load(); err == nil || !strings.Contains(err.Error(), "instead of Xray JSON") || strings.Contains(err.Error(), "host.example") {
		t.Fatalf("link fallback was accepted or exposed secrets: %v", err)
	}
	source.Format = "links"
	nodes, err = load()
	if err != nil || len(nodes) != 1 || nodes[0].Tag != "provider/link" {
		t.Fatalf("explicit legacy format failed: %v", err)
	}
}

func TestXrayProfilesPreserveOutboundGraph(t *testing.T) {
	for _, body := range []string{profileFixture, base64.StdEncoding.EncodeToString([]byte(profileFixture))} {
		nodes, err := ParseSubscription("provider", []byte(body))
		if err != nil {
			t.Fatal(err)
		}
		if len(nodes) != 4 {
			t.Fatalf("expected two proxies and their helpers, got %d", len(nodes))
		}
		artifacts, err := Compile(Config{Default: "direct", SOCKSPort: 1080}, nodes)
		if err != nil {
			t.Fatal(err)
		}
		var config struct {
			Outbounds []map[string]any `json:"outbounds"`
			Inbounds  []map[string]any `json:"inbounds"`
			DNS       any              `json:"dns"`
		}
		if err := json.Unmarshal(artifacts.Xray, &config); err != nil {
			t.Fatal(err)
		}
		if len(config.Outbounds) != 6 || config.DNS != nil || len(config.Inbounds) != 1 || config.Inbounds[0]["port"] != float64(1080) {
			t.Fatal("provider listeners or unrelated helpers replaced router settings")
		}
		first, second := config.Outbounds[2], config.Outbounds[4]
		stream := first["streamSettings"].(map[string]any)
		if stream["sockopt"].(map[string]any)["dialerProxy"] != nodes[1].Tag || first["mux"].(map[string]any)["concurrency"] != float64(8) || first["sendThrough"] != "0.0.0.0" || first["targetStrategy"] != "AsIs" {
			t.Fatal("outbound options or fragmentation chain lost")
		}
		download := stream["xhttpSettings"].(map[string]any)["extra"].(map[string]any)["downloadSettings"].(map[string]any)
		if download["sockopt"].(map[string]any)["dialerProxy"] != nodes[1].Tag || second["proxySettings"].(map[string]any)["tag"] != nodes[3].Tag {
			t.Fatal("nested XHTTP or proxySettings reference lost")
		}
		local, err := UnprefixNodes("provider", nodes)
		if err != nil {
			t.Fatal(err)
		}
		encoded, _ := json.Marshal(local)
		reloaded, err := ParseSubscription("provider", encoded)
		if err != nil {
			t.Fatalf("local JSON round trip failed: %v", err)
		}
		roundTrip, _ := Compile(Config{Default: "direct", SOCKSPort: 1080}, reloaded)
		if string(roundTrip.Xray) != string(artifacts.Xray) {
			t.Fatal("saving and reloading changed outbound fields or references")
		}
	}
}

func TestXraySingleConfigAndRepeatedProfileNames(t *testing.T) {
	profile := `{"remarks":"Same","outbounds":[{"tag":"fragment","protocol":"freedom","streamSettings":{"sockopt":{"dialerProxy":"proxy"}}},{"tag":"proxy","protocol":"socks","settings":{}}]}`
	for _, input := range []string{profile, "[" + profile + "," + profile + "]"} {
		nodes, err := ParseSubscription("test", []byte(input))
		if err != nil {
			t.Fatal(err)
		}
		tags := map[string]bool{}
		for _, node := range nodes {
			if tags[node.Tag] {
				t.Fatal("repeated profile labels produced duplicate tags")
			}
			tags[node.Tag] = true
		}
		for i := 0; i < len(nodes); i += 2 {
			var stream struct{ Sockopt struct{ DialerProxy string } }
			if err := json.Unmarshal(nodes[i].StreamSettings, &stream); err != nil || stream.Sockopt.DialerProxy != nodes[i+1].Tag {
				t.Fatal("freedom -> proxy chain was not retained")
			}
		}
	}
}

func TestRejectInvalidXrayProfiles(t *testing.T) {
	for _, input := range []string{
		`{"outbounds":[]}`, `[{"outbounds":[]},{"protocol":"socks","settings":{}}]`,
		`[{"outbounds":[{"protocol":"socks","settings":{}}]},{"protocol":"socks","settings":{}}]`,
		`{"outbounds":[{"tag":"a","protocol":"socks","settings":{},"streamSettings":{"sockopt":{"dialerProxy":"missing-secret-tag"}}}]}`,
		`{"outbounds":[{"tag":"a","protocol":"socks","settings":{}},{"tag":"a","protocol":"socks","settings":{}}]}`,
		`{"outbounds":[{"tag":"a","protocol":"socks","settings":{}}]} {}`,
		`[null]`,
	} {
		if _, err := ParseSubscription("test", []byte(input)); err == nil || strings.Contains(err.Error(), "missing-secret-tag") {
			t.Fatalf("bad profile accepted or secret exposed: %v", err)
		}
	}
	if _, err := ReadConfig(strings.NewReader(`{"sources":[{"name":"test","url":"https://example.test","format":"typo"}]}`)); err == nil {
		t.Fatal("invalid format accepted")
	}
}

func TestXrayProfileWithLeadingBlackhole(t *testing.T) {
	cases := []struct {
		name              string
		body              string
		wantPrimary       string
		wantDisplay       string
		wantAuxTags       []string
		wantDialerProxy   string
		wantProxySettings string
	}{
		{
			name: "blackhole then proxy and helper",
			body: `{"remarks":"Leading blackhole","outbounds":[
				{"tag":"block","protocol":"blackhole"},
				{"tag":"proxy","protocol":"trojan","settings":{"servers":[{"address":"example.test","port":443,"password":"pw"}]},"streamSettings":{"sockopt":{"dialerProxy":"fragment"}}},
				{"tag":"fragment","protocol":"freedom","settings":{}}
			]}`,
			wantPrimary:     "provider/Leading blackhole",
			wantDisplay:     "Leading blackhole",
			wantAuxTags:     []string{"provider/Leading blackhole · fragment"},
			wantDialerProxy: "provider/Leading blackhole · fragment",
		},
		{
			name: "blackhole then referenced freedom then proxy",
			body: `{"remarks":"Helper before proxy","outbounds":[
				{"tag":"block","protocol":"blackhole"},
				{"tag":"fragment","protocol":"freedom","settings":{}},
				{"tag":"proxy","protocol":"trojan","settings":{"servers":[{"address":"example.test","port":443,"password":"pw"}]},"streamSettings":{"sockopt":{"dialerProxy":"fragment"}}}
			]}`,
			wantPrimary:     "provider/Helper before proxy",
			wantDisplay:     "Helper before proxy",
			wantAuxTags:     []string{"provider/Helper before proxy · fragment"},
			wantDialerProxy: "provider/Helper before proxy · fragment",
		},
		{
			name: "blackhole then unreferenced freedom then proxy",
			body: `{"remarks":"Block and direct","outbounds":[
				{"tag":"block","protocol":"blackhole"},
				{"tag":"direct","protocol":"freedom","settings":{}},
				{"tag":"proxy","protocol":"socks","settings":{}}
			]}`,
			wantPrimary: "provider/Block and direct",
			wantDisplay: "Block and direct",
		},
		{
			name: "multiple skipped then multiple proxies with proxySettings",
			body: `{"remarks":"Multi proxy","outbounds":[
				{"tag":"block1","protocol":"blackhole"},
				{"tag":"block2","protocol":"blackhole"},
				{"tag":"direct","protocol":"freedom","settings":{}},
				{"tag":"proxy1","protocol":"trojan","settings":{"servers":[{"address":"example.test","port":443,"password":"pw"}]},"proxySettings":{"tag":"proxy2","transportLayer":true}},
				{"tag":"proxy2","protocol":"socks","settings":{}}
			]}`,
			wantPrimary:       "provider/Multi proxy",
			wantDisplay:       "Multi proxy",
			wantAuxTags:       []string{"provider/Multi proxy · proxy2"},
			wantProxySettings: "provider/Multi proxy · proxy2",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nodes, err := ParseSubscription("provider", []byte(tc.body))
			if err != nil {
				t.Fatalf("ParseSubscription failed: %v", err)
			}
			wantCount := 1 + len(tc.wantAuxTags)
			if len(nodes) != wantCount {
				t.Fatalf("got %d nodes, want %d", len(nodes), wantCount)
			}
			var primary *Node
			var auxTags []string
			auxSet := map[string]bool{}
			for i := range nodes {
				if nodes[i].auxiliary {
					if nodes[i].displayName != "" {
						t.Fatalf("auxiliary node %q has non-empty displayName %q", nodes[i].Tag, nodes[i].displayName)
					}
					auxTags = append(auxTags, nodes[i].Tag)
					auxSet[nodes[i].Tag] = true
					continue
				}
				if primary != nil {
					t.Fatalf("expected exactly one primary node, got %q and %q", primary.Tag, nodes[i].Tag)
				}
				primary = &nodes[i]
			}
			if primary == nil {
				t.Fatalf("no primary (non-auxiliary) node selected")
			}
			if primary.Tag != tc.wantPrimary || primary.displayName != tc.wantDisplay {
				t.Fatalf("got primary tag=%q display=%q, want tag=%q display=%q",
					primary.Tag, primary.displayName, tc.wantPrimary, tc.wantDisplay)
			}
			if len(auxTags) != len(tc.wantAuxTags) {
				t.Fatalf("got auxiliary tags %q, want %q", auxTags, tc.wantAuxTags)
			}
			for i := range auxTags {
				if auxTags[i] != tc.wantAuxTags[i] {
					t.Fatalf("got auxiliary tags %q, want %q", auxTags, tc.wantAuxTags)
				}
			}
			if tc.wantDialerProxy != "" {
				var stream struct {
					Sockopt struct {
						DialerProxy string `json:"dialerProxy"`
					} `json:"sockopt"`
				}
				if err := json.Unmarshal(primary.StreamSettings, &stream); err != nil {
					t.Fatalf("unmarshal primary streamSettings: %v", err)
				}
				if stream.Sockopt.DialerProxy != tc.wantDialerProxy || !auxSet[stream.Sockopt.DialerProxy] {
					t.Fatalf("got dialerProxy=%q (in aux=%v), want %q", stream.Sockopt.DialerProxy, auxSet[stream.Sockopt.DialerProxy], tc.wantDialerProxy)
				}
			}
			if tc.wantProxySettings != "" {
				raw, err := json.Marshal(*primary)
				if err != nil {
					t.Fatalf("marshal primary node: %v", err)
				}
				var outbound struct {
					ProxySettings struct {
						Tag string `json:"tag"`
					} `json:"proxySettings"`
				}
				if err := json.Unmarshal(raw, &outbound); err != nil {
					t.Fatalf("unmarshal primary node: %v", err)
				}
				if outbound.ProxySettings.Tag != tc.wantProxySettings || !auxSet[outbound.ProxySettings.Tag] {
					t.Fatalf("got proxySettings.tag=%q (in aux=%v), want %q", outbound.ProxySettings.Tag, auxSet[outbound.ProxySettings.Tag], tc.wantProxySettings)
				}
			}

			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(tc.body))
			}))
			defer server.Close()
			if _, imported, err := discoverSource(context.Background(), Source{URL: server.URL}, nil, server.Client().Transport, filepath.Join(t.TempDir(), "hwid"), DeviceInfo{}); err != nil || len(imported) != wantCount {
				t.Fatalf("discoverSource failed: len=%d err=%v", len(imported), err)
			}
		})
	}
}

func parseRawJSONObjectUniqueKeys(t *testing.T, data []byte) map[string]json.RawMessage {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		t.Fatalf("read opening token: %v (raw=%s)", err, data)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		t.Fatalf("expected '{', got %T (%v) (raw=%s)", tok, tok, data)
	}
	fields := make(map[string]json.RawMessage)
	seenExact := make(map[string]bool)
	seenLower := make(map[string]string)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			t.Fatalf("read key token: %v (raw=%s)", err, data)
		}
		key, ok := keyTok.(string)
		if !ok {
			t.Fatalf("expected string key, got %T (%v) (raw=%s)", keyTok, keyTok, data)
		}
		if seenExact[key] {
			t.Fatalf("duplicate key %q in raw JSON: %s", key, data)
		}
		lower := strings.ToLower(key)
		if prev, exists := seenLower[lower]; exists {
			t.Fatalf("case-insensitive duplicate keys %q and %q in raw JSON: %s", prev, key, data)
		}
		seenExact[key] = true
		seenLower[lower] = key

		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			t.Fatalf("decode value for key %q: %v (raw=%s)", key, err, data)
		}
		fields[key] = val
	}
	tok, err = dec.Token()
	if err != nil {
		t.Fatalf("read closing token: %v (raw=%s)", err, data)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '}' {
		t.Fatalf("expected '}', got %T (%v) (raw=%s)", tok, tok, data)
	}
	if tok, err := dec.Token(); err != io.EOF {
		t.Fatalf("unexpected trailing token %T (%v), err=%v (raw=%s)", tok, tok, err, data)
	}
	return fields
}

func TestNodeJSONCaseVariantKeysDoNotDuplicate(t *testing.T) {
	knownKeys := []string{"tag", "protocol", "settings", "streamSettings", "location"}
	assertNoKnownInExtra := func(t *testing.T, extra map[string]json.RawMessage) {
		t.Helper()
		for k := range extra {
			for _, known := range knownKeys {
				if strings.EqualFold(k, known) {
					t.Fatalf("known field variant %q leaked into extra: %v", k, extra)
				}
			}
		}
	}

	t.Run("case-variant keys only", func(t *testing.T) {
		input := `{"Tag":"old-tag","Protocol":"vless","Settings":{"vnext":[]},"StreamSettings":{"network":"tcp"},"Location":{"city":"Berlin"},"mux":{"enabled":true},"proxySettings":{"tag":"relay","transportLayer":true},"sendThrough":"0.0.0.0"}`
		var n Node
		if err := json.Unmarshal([]byte(input), &n); err != nil {
			t.Fatal(err)
		}
		if n.Tag != "old-tag" || n.Protocol != "vless" || len(n.Settings) == 0 || len(n.StreamSettings) == 0 {
			t.Fatalf("known fields were not decoded: %+v", n)
		}
		assertNoKnownInExtra(t, n.extra)
		if len(n.extra) != 3 {
			t.Fatalf("expected 3 extra fields (mux, proxySettings, sendThrough), got %d: %v", len(n.extra), n.extra)
		}
		if n.Location != nil {
			t.Fatalf("expected nil Location for non-canonical key, got %+v", n.Location)
		}
		n.Tag = "new-tag"
		out, err := json.Marshal(n)
		if err != nil {
			t.Fatal(err)
		}
		fields := parseRawJSONObjectUniqueKeys(t, out)
		var tag string
		if err := json.Unmarshal(fields["tag"], &tag); err != nil || tag != "new-tag" {
			t.Fatalf("expected renamed tag, got %q (err=%v): %s", tag, err, out)
		}
		if string(fields["mux"]) != `{"enabled":true}` {
			t.Fatalf("extra field mux lost or altered: %s", out)
		}
		if string(fields["proxySettings"]) != `{"tag":"relay","transportLayer":true}` {
			t.Fatalf("extra field proxySettings lost or altered: %s", out)
		}
		if string(fields["sendThrough"]) != `"0.0.0.0"` {
			t.Fatalf("extra field sendThrough lost or altered: %s", out)
		}
		if _, exists := fields["Location"]; exists {
			t.Fatalf("non-canonical Location key present in raw JSON: %s", out)
		}
		if len(fields) != 7 {
			t.Fatalf("expected 7 keys (tag, protocol, settings, streamSettings, mux, proxySettings, sendThrough), got %d: %s", len(fields), out)
		}
	})

	t.Run("mixed canonical and alternate case with valid location", func(t *testing.T) {
		input := `{"tag":"canon-tag","Tag":"alt-tag","protocol":"vless","PROTOCOL":"trojan","settings":{"vnext":[{"address":"canon.example"}]},"Settings":{"servers":[{"address":"alt.example"}]},"streamSettings":{"network":"tcp"},"StreamSettings":{"network":"ws"},"location":{"city":"Berlin"},"Location":{"city":"Paris"},"mux":{"enabled":true,"concurrency":4},"proxySettings":{"tag":"hop","transportLayer":true},"sendThrough":"127.0.0.1"}`
		var n Node
		if err := json.Unmarshal([]byte(input), &n); err != nil {
			t.Fatal(err)
		}
		if n.Location == nil || n.Location.City != "Berlin" {
			t.Fatalf("expected canonical location Berlin, got %+v", n.Location)
		}
		assertNoKnownInExtra(t, n.extra)
		if len(n.extra) != 3 {
			t.Fatalf("expected only mux, proxySettings, sendThrough in extra, got %d: %v", len(n.extra), n.extra)
		}
		n.Tag = "renamed-tag"
		out, err := json.Marshal(n)
		if err != nil {
			t.Fatal(err)
		}
		fields := parseRawJSONObjectUniqueKeys(t, out)
		var tag string
		if err := json.Unmarshal(fields["tag"], &tag); err != nil || tag != "renamed-tag" {
			t.Fatalf("expected renamed tag, got %q (err=%v): %s", tag, err, out)
		}
		if _, exists := fields["Location"]; exists {
			t.Fatalf("non-canonical Location key leaked into raw JSON: %s", out)
		}
		var loc ServerLocation
		if err := json.Unmarshal(fields["location"], &loc); err != nil || loc.City != "Berlin" {
			t.Fatalf("expected marshaled location Berlin, got %+v (err=%v): %s", loc, err, out)
		}
		if string(fields["mux"]) != `{"enabled":true,"concurrency":4}` {
			t.Fatalf("extra field mux lost or altered: %s", out)
		}
		if string(fields["proxySettings"]) != `{"tag":"hop","transportLayer":true}` {
			t.Fatalf("extra field proxySettings lost or altered: %s", out)
		}
		if string(fields["sendThrough"]) != `"127.0.0.1"` {
			t.Fatalf("extra field sendThrough lost or altered: %s", out)
		}
		if len(fields) != 8 {
			t.Fatalf("expected 8 keys (tag, location, protocol, settings, streamSettings, mux, proxySettings, sendThrough), got %d: %s", len(fields), out)
		}
	})

	t.Run("alternate-case string Location", func(t *testing.T) {
		var withStringLoc Node
		if err := json.Unmarshal([]byte(`{"tag":"a","protocol":"socks","settings":{},"Location":"Tokyo"}`), &withStringLoc); err != nil {
			t.Fatalf("unexpected error unmarshaling string Location: %v", err)
		}
		assertNoKnownInExtra(t, withStringLoc.extra)
		if len(withStringLoc.extra) != 0 {
			t.Fatalf("string Location leaked into extra: %v", withStringLoc.extra)
		}
		out, err := json.Marshal(withStringLoc)
		if err != nil {
			t.Fatal(err)
		}
		fields := parseRawJSONObjectUniqueKeys(t, out)
		if _, exists := fields["Location"]; exists {
			t.Fatalf("string Location leaked into raw JSON: %s", out)
		}
	})
}
