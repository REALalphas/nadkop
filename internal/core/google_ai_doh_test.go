package core

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func matchesCompiledDomain(rules []string, host string) bool {
	for _, entry := range rules {
		if domain, ok := strings.CutPrefix(entry, "domain:"); ok {
			if host == domain || strings.HasSuffix(host, "."+domain) {
				return true
			}
		}
		if full, ok := strings.CutPrefix(entry, "full:"); ok && host == full {
			return true
		}
	}
	return false
}

func TestGoogleAIExampleConfigAndDoHOrdering(t *testing.T) {
	cfgRaw, err := os.ReadFile(filepath.Join("..", "..", "examples", "google-ai-config.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ReadConfig(bytes.NewReader(cfgRaw))
	if err != nil {
		t.Fatalf("examples/google-ai-config.json invalid: %v", err)
	}
	nodesRaw, err := os.ReadFile(filepath.Join("..", "..", "examples", "nodes.json"))
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := ParseSubscription("local", nodesRaw)
	if err != nil {
		t.Fatalf("examples/nodes.json invalid: %v", err)
	}

	// Verify both default local upstream and an upstream IP also listed in the DoH/DoT block rule.
	for _, upstream := range []string{"127.0.0.1", "8.8.8.8"} {
		t.Run("upstream-"+upstream, func(t *testing.T) {
			c := cfg
			c.Transparent.DNSUpstream = upstream
			art, err := Compile(c, nodes)
			if err != nil {
				t.Fatalf("Compile failed: %v", err)
			}

			var xray struct {
				Routing struct {
					DomainStrategy string `json:"domainStrategy"`
					Rules          []struct {
						InboundTag  []string `json:"inboundTag"`
						Domain      []string `json:"domain"`
						IP          []string `json:"ip"`
						OutboundTag string   `json:"outboundTag"`
					} `json:"rules"`
				} `json:"routing"`
			}
			if err := json.Unmarshal(art.Xray, &xray); err != nil {
				t.Fatalf("unmarshal xray.json: %v", err)
			}

			if xray.Routing.DomainStrategy != "IPOnDemand" {
				t.Fatalf("domainStrategy = %q, want IPOnDemand", xray.Routing.DomainStrategy)
			}
			if len(xray.Routing.Rules) < 6 {
				t.Fatalf("expected at least 6 routing rules, got %d", len(xray.Routing.Rules))
			}

			// Built-in DNS interception and upstream rules must stay ahead of user DoH/DoT block rules.
			if got := xray.Routing.Rules[0]; len(got.InboundTag) != 1 || got.InboundTag[0] != "__nadkop:dns-in" || got.OutboundTag != "__nadkop:dns" {
				t.Fatalf("rule 0 must route __nadkop:dns-in -> __nadkop:dns, got %+v", got)
			}
			if got := xray.Routing.Rules[1]; len(got.InboundTag) != 1 || got.InboundTag[0] != "__nadkop:dns-upstream" || got.OutboundTag != "direct" {
				t.Fatalf("rule 1 must route __nadkop:dns-upstream -> direct, got %+v", got)
			}

			// User rules order: DoH/DoT domain block -> Google AI proxy -> DoH/DoT IP block -> direct IP.
			// No IP rule may precede the Google AI proxy rule so IPOnDemand never resolves proxied domains via dnsUpstream.
			dohDomainRule := xray.Routing.Rules[2]
			googleRule := xray.Routing.Rules[3]
			dohIPRule := xray.Routing.Rules[4]
			directIPRule := xray.Routing.Rules[5]

			if dohDomainRule.OutboundTag != "block" || !matchesCompiledDomain(dohDomainRule.Domain, "dns.google") || len(dohDomainRule.IP) != 0 {
				t.Fatalf("rule 2 must block dns.google by domain only ahead of Google proxy rule, got %+v", dohDomainRule)
			}
			if googleRule.OutboundTag != "local/example" || len(googleRule.IP) != 0 {
				t.Fatalf("rule 3 must proxy Google AI domains ahead of all IP rules, got %+v", googleRule)
			}
			if dohIPRule.OutboundTag != "block" || len(dohIPRule.IP) == 0 {
				t.Fatalf("rule 4 must block DoH/DoT resolver IPs after Google AI proxy rule, got %+v", dohIPRule)
			}
			if directIPRule.OutboundTag != "direct" || len(directIPRule.IP) == 0 {
				t.Fatalf("rule 5 must be the direct IP rule after Google AI proxy rule, got %+v", directIPRule)
			}

			observedGoogleEndpoints := []string{
				"daily-cloudcode-pa.googleapis.com",
				"cloudcode-pa.googleapis.com",
				"generativelanguage.googleapis.com",
				"aiplatform.googleapis.com",
				"antigravity.google",
				"oauth2.googleapis.com",
				"accounts.google.com",
				"play.googleapis.com",
				"gemini.google.com",
				"aistudio.google.com",
				"alkalimakersuite-pa.clients6.google.com",
				"makersuite.google.com",
				"googleapis.com",
				"google.com",
				"gstatic.com",
				"googleusercontent.com",
				"1e100.net",
			}
			for _, host := range observedGoogleEndpoints {
				if matchesCompiledDomain(dohDomainRule.Domain, host) {
					t.Errorf("Google AI endpoint %q unexpectedly matched DoH/DoT block rule", host)
				}
				if !matchesCompiledDomain(googleRule.Domain, host) {
					t.Errorf("Google AI endpoint %q is not covered by example proxy rule", host)
				}
			}

			nft := string(art.NFT)
			dnsPos := strings.Index(nft, "th dport 53 tproxy to :1053")
			tproxyPos := strings.Index(nft, "tproxy to :12345")
			if dnsPos < 0 || tproxyPos < 0 || dnsPos > tproxyPos {
				t.Fatalf("port-53 DNS interception must precede general TPROXY in rules.nft:\n%s", nft)
			}
		})
	}
}
