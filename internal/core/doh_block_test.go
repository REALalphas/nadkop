package core

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestBlockEncryptedDNSDefaultOffEvenWithKillSwitch(t *testing.T) {
	ks := true
	cfg := Config{
		Default:   "direct",
		SOCKSPort: 1080,
		Transparent: TransparentSettings{
			Enabled:     true,
			Interfaces:  []string{"br-lan"},
			IPv6:        true,
			KillSwitch:  &ks,
			DNSUpstream: "8.8.8.8",
		},
		Rules: []Rule{{Name: "Direct", Action: "direct", Domains: []string{"example.com"}}},
	}
	a, err := CompileWithGeo(cfg, nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(a.Xray, &doc); err != nil {
		t.Fatal(err)
	}
	rules := doc["routing"].(map[string]any)["rules"].([]any)
	for _, item := range rules {
		r := item.(map[string]any)
		if r["outboundTag"] != "block" {
			continue
		}
		if domains, ok := r["domain"].([]any); ok {
			for _, d := range domains {
				if d == "domain:dns.google" || d == "domain:cloudflare-dns.com" {
					t.Fatalf("DoH domain block rule emitted while blockEncryptedDNS is false: %v", r)
				}
			}
		}
		if ips, ok := r["ip"].([]any); ok {
			for _, ip := range ips {
				if ip == "8.8.8.8" || ip == "1.1.1.1" {
					t.Fatalf("DoH IP block rule emitted while blockEncryptedDNS is false: %v", r)
				}
			}
		}
	}
}

func TestBlockEncryptedDNSEnabledRulesAndOrdering(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		name := "ipv4"
		if ipv6 {
			name = "ipv6"
		}
		t.Run(name, func(t *testing.T) {
			ks := false
			cfg := Config{
				Default:   "direct",
				SOCKSPort: 1080,
				Transparent: TransparentSettings{
					Enabled:           true,
					Interfaces:        []string{"br-lan"},
					IPv6:              ipv6,
					KillSwitch:        &ks,
					BlockEncryptedDNS: true,
					DNSUpstream:       "8.8.8.8",
				},
				Rules: []Rule{{Name: "Proxy", Action: "direct", Domains: []string{"example.com"}}},
			}
			a, err := CompileWithGeo(cfg, nil, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			var doc map[string]any
			if err := json.Unmarshal(a.Xray, &doc); err != nil {
				t.Fatal(err)
			}
			routing := doc["routing"].(map[string]any)
			// DoH IP block rule must NOT force IPOnDemand.
			if routing["domainStrategy"] != "AsIs" {
				t.Fatalf("expected domainStrategy AsIs, got %v", routing["domainStrategy"])
			}
			rules := routing["rules"].([]any)
			if len(rules) < 5 {
				t.Fatalf("expected at least 5 rules (dns-in, dns-upstream, doh-domains, user, doh-ips), got %d", len(rules))
			}
			r0 := rules[0].(map[string]any)
			r1 := rules[1].(map[string]any)
			r2 := rules[2].(map[string]any)
			r3 := rules[3].(map[string]any)
			r4 := rules[4].(map[string]any)
			if r0["outboundTag"] != "__nadkop:dns" || r1["outboundTag"] != "direct" {
				t.Fatalf("port-53 DNS rules must remain above DoH block rules: r0=%v r1=%v", r0, r1)
			}
			if r2["outboundTag"] != "block" {
				t.Fatalf("expected DoH domain block rule at index 2, got %v", r2)
			}
			var gotDomains []string
			for _, d := range r2["domain"].([]any) {
				gotDomains = append(gotDomains, d.(string))
			}
			for _, want := range []string{"domain:dns.google", "domain:cloudflare-dns.com", "domain:mozilla.cloudflare-dns.com", "domain:dns.quad9.net", "domain:doh.opendns.com", "domain:dns.adguard-dns.com", "domain:dns.nextdns.io", "domain:doh.sb"} {
				if !slices.Contains(gotDomains, want) {
					t.Fatalf("missing DoH domain %s in %v", want, gotDomains)
				}
			}
			if r3["domain"].([]any)[0] != "domain:example.com" {
				t.Fatalf("expected user domain rule at index 3 ahead of DoH IP block rule, got %v", r3)
			}
			if r4["outboundTag"] != "block" {
				t.Fatalf("expected DoH IP block rule at index 4, got %v", r4)
			}
			var gotIPs []string
			for _, ip := range r4["ip"].([]any) {
				gotIPs = append(gotIPs, ip.(string))
			}
			for _, want := range publicDoHIPv4 {
				if !slices.Contains(gotIPs, want) {
					t.Fatalf("missing DoH IPv4 %s in %v", want, gotIPs)
				}
			}
			hasV6 := slices.Contains(gotIPs, "2001:4860:4860::8888")
			if hasV6 != ipv6 {
				t.Fatalf("ipv6=%v but hasV6=%v in %v", ipv6, hasV6, gotIPs)
			}
		})
	}
}
