package core

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const TransparentMark = 0x00010000
const ZapretMark = 0x10000000
const BypassZapretMark = 0x20000000
const RoutingTable = 100
const RoutingPriority = 10000

const (
	fakeDNSPoolV4 = "198.18.0.0/15"
	fakeDNSPoolV6 = "fc00::/18"
	privateNetsV4 = "{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 }"
	privateNetsV6 = "{ ::/128, ::1/128, fc00::/7, fe80::/10, ff00::/8 }"
)

var (
	fakeDNSPrefixV4 = netip.MustParsePrefix(fakeDNSPoolV4)
	fakeDNSPrefixV6 = netip.MustParsePrefix(fakeDNSPoolV6)
)

type TransparentSettings struct {
	Enabled           bool     `json:"enabled"`
	Interfaces        []string `json:"interfaces,omitempty"`
	Port              int      `json:"port,omitempty"`
	DNSPort           int      `json:"dnsPort,omitempty"`
	DNSUpstream       string   `json:"dnsUpstream,omitempty"`
	DNSUpstreamURL    string   `json:"dnsUpstreamURL,omitempty"`
	IPv6              bool     `json:"ipv6"`
	KillSwitch        *bool    `json:"killSwitch,omitempty"`
	BlockEncryptedDNS bool     `json:"blockEncryptedDNS,omitempty"`
	Bypass            []string `json:"bypass,omitempty"`
}

func (t TransparentSettings) KillSwitchEnabled() bool {
	return t.KillSwitch == nil || *t.KillSwitch
}

type RuntimeSettings struct {
	Transparent                TransparentSettings `json:"transparent"`
	SOCKSPort                  int                 `json:"socksPort"`
	Health                     bool                `json:"health"`
	Zapret                     bool                `json:"zapret"`
	WANInterface               string              `json:"wanInterface,omitempty"`
	UpdateIntervalHours        int                 `json:"updateIntervalHours"`
	HasIPRules                 bool                `json:"hasIPRules,omitempty"`
	HasDomainRules             bool                `json:"hasDomainRules,omitempty"`
	HasProxyOrBlockDomainRules bool                `json:"hasProxyOrBlockDomainRules,omitempty"`
	IPOnDemandRisk             *IPOnDemandRisk     `json:"ipOnDemandRisk,omitempty"`
	AutoUpdate                 bool                `json:"autoUpdate,omitempty"`
	UpdateCheckHours           int                 `json:"updateCheckHours,omitempty"`
	GeoAutoUpdate              bool                `json:"geoAutoUpdate,omitempty"`
	GeoUpdateHours             int                 `json:"geoUpdateHours,omitempty"`
	RuleListsAutoUpdate        bool                `json:"ruleListsAutoUpdate,omitempty"`
}

type IPOnDemandRisk struct {
	IPRule      int    `json:"ipRule"`
	IPAction    string `json:"ipAction"`
	ProxyRule   int    `json:"proxyRule"`
	BarrierRule int    `json:"barrierRule,omitempty"`
}

// Warning returns a non-secret, actionable explanation when an IP-based rule
// precedes a proxy domain rule under Xray's IPOnDemand strategy.
func (r *IPOnDemandRisk) Warning(transparent TransparentSettings) string {
	if r == nil || r.IPRule <= 0 || r.ProxyRule <= r.IPRule {
		return ""
	}
	if r.BarrierRule != 0 && (r.BarrierRule <= r.IPRule || r.BarrierRule >= r.ProxyRule) {
		return ""
	}
	switch r.IPAction {
	case "direct", "zapret", "block", "proxy":
	default:
		return ""
	}
	dnsDesc := "direct system DNS"
	remediation := "Move proxy domain rules above IP rules unless early IP precedence is intentional."
	if transparent.Enabled {
		if validURL, err := ValidateDNSUpstreamURL(transparent.DNSUpstreamURL, transparent.IPv6); err == nil && validURL != "" {
			dnsDesc = fmt.Sprintf("encrypted dnsUpstreamURL (%s)", validURL)
			remediation = "Move proxy domain rules above IP rules unless early IP precedence is intentional. Note: if this DoH/DoT IP is blocked by your ISP, Xray DNS fails closed rather than silently leaking to ISP DNS."
		} else {
			upstream := transparent.DNSUpstream
			if _, err := netip.ParseAddr(upstream); err != nil {
				upstream = "127.0.0.1"
			}
			dnsDesc = fmt.Sprintf("direct dnsUpstream (%s)", upstream)
			remediation = "Move proxy domain rules above IP rules, or configure dnsUpstreamURL (https+local:// or tls+local://), dnsUpstream, or router dnsmasq to use a trusted non-ISP/encrypted resolver."
		}
	}
	if r.BarrierRule > 0 {
		return fmt.Sprintf(
			"Rule %d (%s IP/CIDR or geoip/mixed set) precedes proxy domain rule %d across pure-L4 barrier rule %d: Nadkop did not auto-hoist across the L4 barrier, so under IPOnDemand evaluating rule %d resolves later domains via %s, leaking hostnames to upstream/ISP DNS. %s",
			r.IPRule, r.IPAction, r.ProxyRule, r.BarrierRule, r.IPRule, dnsDesc, remediation,
		)
	}
	if r.IPAction == "direct" || r.IPAction == "zapret" {
		return fmt.Sprintf(
			"Rule %d (%s IP/CIDR or geoip/mixed set) precedes proxy domain rule %d: under IPOnDemand, evaluating rule %d resolves later domains via %s, leaking hostnames to upstream/ISP DNS and routing them %s if a returned edge/anycast IP matches. %s",
			r.IPRule, r.IPAction, r.ProxyRule, r.IPRule, dnsDesc, r.IPAction, remediation,
		)
	}
	return fmt.Sprintf(
		"Rule %d (%s IP/CIDR or geoip/mixed set) precedes proxy domain rule %d: under IPOnDemand, evaluating rule %d resolves later domains via %s, leaking hostnames to upstream/ISP DNS. %s",
		r.IPRule, r.IPAction, r.ProxyRule, r.IPRule, dnsDesc, remediation,
	)
}

// DNSUpstreamStatus returns a diagnostic state ("ok" or "warning") and a
// non-secret operational message about Xray's internal DNS upstream.
func (r RuntimeSettings) DNSUpstreamStatus() (state, detail string) {
	if !r.Transparent.Enabled {
		return "", ""
	}
	if r.Transparent.DNSUpstreamURL != "" {
		validURL, err := ValidateDNSUpstreamURL(r.Transparent.DNSUpstreamURL, r.Transparent.IPv6)
		if err != nil {
			return "", ""
		}
		return "ok", fmt.Sprintf(
			"Encrypted DNS upstream (%s) is configured: if this DoH/DoT IP is blocked by your ISP, Xray DNS fails closed rather than silently leaking to ISP DNS.",
			validURL,
		)
	}
	plainLocal := r.Transparent.DNSUpstream == "" || r.Transparent.DNSUpstream == "127.0.0.1" || r.Transparent.DNSUpstream == "::1"
	if plainLocal && r.HasIPRules {
		return "warning", "IP rules are active (IPOnDemand) with plaintext local DNS upstream (127.0.0.1 / router resolv.conf.auto) and no dnsUpstreamURL. Domains resolved during rule evaluation may leak to ISP DNS. Set transparent.dnsUpstreamURL to an encrypted upstream (https+local:// or tls+local://) or configure router dnsmasq to use an encrypted resolver."
	}
	if plainLocal && r.HasDomainRules {
		return "warning", "Domain-based routing is active with plaintext local DNS upstream (127.0.0.1 / router resolv.conf.auto) and no dnsUpstreamURL. Non-IP queries and fallback lookups may go to ISP DNS. Set transparent.dnsUpstreamURL (https+local:// or tls+local://) or configure router dnsmasq to use an encrypted resolver."
	}
	return "", ""
}

// DNSUpstreamNote returns the operational message from DNSUpstreamStatus.
func (r RuntimeSettings) DNSUpstreamNote() string {
	_, detail := r.DNSUpstreamStatus()
	return detail
}

// EncryptedDNSWarning warns when proxy or block domain rules are active while
// transparent.blockEncryptedDNS is disabled.
func (r RuntimeSettings) EncryptedDNSWarning() string {
	if !r.Transparent.Enabled || r.Transparent.BlockEncryptedDNS || !r.HasProxyOrBlockDomainRules {
		return ""
	}
	return "Proxy or block domain rules are active while 'Block public DoH resolvers' (blockEncryptedDNS) is disabled. Browser or device DoH/Secure DNS may bypass router routing rules; enable it in Settings if clients should fall back to router DNS."
}

var interfacePattern = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,15}$`)

// ValidateLiteralDNSAddr checks that a literal DNS IP is valid for the given IPv6
// setting and does not overlap FakeDNS pools.
func ValidateLiteralDNSAddr(addr netip.Addr, ipv6 bool, field string) error {
	if addr.Zone() != "" || addr.Is4In6() || addr.IsUnspecified() || addr.IsMulticast() || (!ipv6 && addr.Is6()) {
		return fmt.Errorf("%s must be a literal, reachable DNS server IP", field)
	}
	if fakeDNSPrefixV4.Contains(addr) || fakeDNSPrefixV6.Contains(addr) {
		return fmt.Errorf("%s overlaps the FakeDNS address pool", field)
	}
	return nil
}

// ValidateDNSUpstreamURL validates and normalizes an encrypted DNS upstream URL
// using Xray's literal-IP syntax (https+local:// or tls+local://).
func ValidateDNSUpstreamURL(raw string, ipv6 bool) (string, error) {
	if raw == "" {
		return "", nil
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= 0x20 || raw[i] == 0x7f {
			return "", fmt.Errorf("dnsUpstreamURL must not contain whitespace or control characters")
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil || u.Host == "" || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || u.RawFragment != "" {
		return "", fmt.Errorf("dnsUpstreamURL must be https+local://<ip>[:port][/path] or tls+local://<ip>[:port]")
	}
	switch u.Scheme {
	case "https+local":
	case "tls+local":
		if u.Path != "" || u.RawPath != "" {
			return "", fmt.Errorf("tls+local dnsUpstreamURL must not include a path")
		}
	default:
		return "", fmt.Errorf("dnsUpstreamURL scheme must be https+local or tls+local")
	}
	if !strings.HasPrefix(raw, u.Scheme+"://") {
		return "", fmt.Errorf("dnsUpstreamURL must be https+local://<ip>[:port][/path] or tls+local://<ip>[:port]")
	}
	host := u.Hostname()
	portStr := u.Port()
	if portStr != "" {
		if u.Host != net.JoinHostPort(host, portStr) {
			return "", fmt.Errorf("dnsUpstreamURL has an invalid host or port")
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != portStr {
			return "", fmt.Errorf("dnsUpstreamURL port must be 1–65535")
		}
	} else if u.Host != host && u.Host != "["+host+"]" {
		return "", fmt.Errorf("dnsUpstreamURL has an invalid host")
	}
	if strings.Contains(host, "%") {
		return "", fmt.Errorf("dnsUpstreamURL must not include an IPv6 zone identifier")
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "", fmt.Errorf("dnsUpstreamURL must use a literal IP address, not a hostname")
	}
	if err := ValidateLiteralDNSAddr(addr, ipv6, "dnsUpstreamURL"); err != nil {
		return "", err
	}
	if portStr == "" && u.Host != host && !addr.Is6() {
		return "", fmt.Errorf("dnsUpstreamURL has an invalid host")
	}
	return u.String(), nil
}

func (c *Config) normalizeNetwork() error {
	t := &c.Transparent
	if !t.Enabled {
		return nil
	}
	if len(t.Interfaces) == 0 || len(t.Interfaces) > 16 {
		return fmt.Errorf("transparent routing requires 1–16 LAN device names")
	}
	seen := map[string]bool{}
	for _, name := range t.Interfaces {
		if !interfacePattern.MatchString(name) || name == "lo" || name == c.WANInterface || seen[name] {
			return fmt.Errorf("invalid, duplicate or WAN transparent interface %q", name)
		}
		seen[name] = true
	}
	if t.Port == 0 {
		t.Port = 12345
	}
	if t.DNSPort == 0 {
		t.DNSPort = 1053
	}
	ports := map[int]bool{c.SOCKSPort: true, HealthAPIPort: true, HealthSOCKSPort: true, 53: true}
	for _, port := range []int{t.Port, t.DNSPort} {
		if port < 1024 || port > 65535 || ports[port] {
			return fmt.Errorf("transparent/DNS port is invalid or conflicts with another listener")
		}
		ports[port] = true
	}
	if t.DNSUpstream == "" {
		t.DNSUpstream = "127.0.0.1"
	}
	addr, err := netip.ParseAddr(t.DNSUpstream)
	if err != nil {
		return fmt.Errorf("dnsUpstream must be a literal, reachable DNS server IP")
	}
	if err := ValidateLiteralDNSAddr(addr, t.IPv6, "dnsUpstream"); err != nil {
		return err
	}
	if t.DNSUpstreamURL != "" {
		normalized, err := ValidateDNSUpstreamURL(t.DNSUpstreamURL, t.IPv6)
		if err != nil {
			return err
		}
		t.DNSUpstreamURL = normalized
	}
	if len(t.Bypass) > 256 {
		return fmt.Errorf("at most 256 bypass prefixes are supported")
	}
	for i, value := range t.Bypass {
		value, err = normalizeIP(strings.TrimSpace(value))
		if err != nil {
			return err
		}
		t.Bypass[i] = value
	}
	t.Bypass = uniqueStrings(t.Bypass)
	return nil
}

var publicDoHDomains = []string{
	"domain:dns.google",
	"domain:cloudflare-dns.com",
	"domain:mozilla.cloudflare-dns.com",
	"domain:dns.quad9.net",
	"domain:doh.opendns.com",
	"domain:dns.adguard-dns.com",
	"domain:dns.nextdns.io",
	"domain:doh.sb",
}

var publicDoHIPv4 = []string{
	"8.8.8.8",
	"8.8.4.4",
	"1.1.1.1",
	"1.0.0.1",
	"9.9.9.9",
	"149.112.112.112",
	"208.67.222.222",
	"208.67.220.220",
}

var publicDoHIPv6 = []string{
	"2001:4860:4860::8888",
	"2001:4860:4860::8844",
	"2606:4700:4700::1111",
	"2606:4700:4700::1001",
	"2620:fe::fe",
	"2620:fe::9",
	"2620:119:35::35",
	"2620:119:53::53",
}

// FakeDNS is used only for intercepted client queries. Xray's ordinary IP
// lookups skip FakeDNS, so earlier CIDR rules see real addresses (IPOnDemand).
func addTransparent(config map[string]any, c Config) {
	if !c.Transparent.Enabled {
		return
	}
	t := c.Transparent
	listen := "0.0.0.0"
	if t.IPv6 {
		listen = "::"
	}
	inbounds := config["inbounds"].([]any)
	transparent := map[string]any{"tag": "__nadkop:tproxy", "listen": listen, "port": t.Port, "protocol": "dokodemo-door",
		"settings":       map[string]any{"network": "tcp,udp", "followRedirect": true},
		"streamSettings": map[string]any{"sockopt": map[string]any{"tproxy": "tproxy"}},
		"sniffing":       map[string]any{"enabled": true, "destOverride": []string{"http", "tls", "quic", "fakedns"}, "routeOnly": false}}
	dns := map[string]any{"tag": "__nadkop:dns-in", "listen": listen, "port": t.DNSPort, "protocol": "dokodemo-door",
		"settings":       map[string]any{"address": t.DNSUpstream, "port": 53, "network": "tcp,udp", "followRedirect": true},
		"streamSettings": map[string]any{"sockopt": map[string]any{"tproxy": "tproxy"}}}
	config["inbounds"] = append(inbounds, transparent, dns)
	killSwitch := t.KillSwitchEnabled()
	dnsSettings := map[string]any{"address": t.DNSUpstream, "port": 53, "nonIPQuery": "skip"}
	if killSwitch {
		dnsSettings["blockTypes"] = []int{64, 65}
	}
	config["outbounds"] = append(config["outbounds"].([]any), map[string]any{"tag": "__nadkop:dns", "protocol": "dns", "settings": dnsSettings})
	routing := config["routing"].(map[string]any)
	prefix := []any{
		map[string]any{"type": "field", "inboundTag": []string{"__nadkop:dns-in"}, "outboundTag": "__nadkop:dns"},
		map[string]any{"type": "field", "inboundTag": []string{"__nadkop:dns-upstream"}, "outboundTag": "direct"},
	}
	// Opt-in only (never implied by killSwitch): block well-known public DoH
	// resolver domains above user rules, and literal resolver IPs after user
	// domain/proxy rules so normal port-53 DNS and IPOnDemand safety remain intact.
	if t.BlockEncryptedDNS {
		domains := append([]string{}, publicDoHDomains...)
		prefix = append(prefix, map[string]any{"type": "field", "domain": domains, "outboundTag": "block"})
	}
	rules := append(prefix, routing["rules"].([]any)...)
	if t.BlockEncryptedDNS {
		dohIPs := append([]string{}, publicDoHIPv4...)
		if t.IPv6 {
			dohIPs = append(dohIPs, publicDoHIPv6...)
		}
		rules = append(rules, map[string]any{"type": "field", "ip": dohIPs, "outboundTag": "block"})
	}
	pools := []any{map[string]any{"ipPool": fakeDNSPoolV4, "poolSize": 65535}}
	fakeIPs := []string{fakeDNSPoolV4}
	strategy := "UseIPv4"
	if t.IPv6 {
		pools = append(pools, map[string]any{"ipPool": fakeDNSPoolV6, "poolSize": 65535})
		fakeIPs = append(fakeIPs, fakeDNSPoolV6)
		strategy = "UseIP"
	}
	if killSwitch && c.Default != "block" {
		rules = append(rules, map[string]any{"type": "field", "ip": fakeIPs, "outboundTag": "block"})
	}
	routing["rules"] = rules
	config["fakedns"] = pools
	upstream := t.DNSUpstream
	if t.DNSUpstreamURL != "" {
		upstream = t.DNSUpstreamURL
	}
	config["dns"] = map[string]any{"tag": "__nadkop:dns-upstream", "queryStrategy": strategy, "servers": []any{
		map[string]any{"address": t.DNSUpstream, "domains": []string{"domain:lan", "domain:local", "domain:home.arpa"}, "skipFallback": true, "finalQuery": true},
		"fakedns", upstream,
	}}
}

type zapretNFTPlan struct {
	enabled      bool
	hasLegacy    bool
	profilePorts map[string][]string
}

func networkNFT(c Config, zapret bool) (string, string) {
	return networkNFTWithPlan(c, zapretNFTPlan{enabled: zapret, hasLegacy: zapret})
}

func networkNFTWithPlan(c Config, plan zapretNFTPlan) (string, string) {
	if !c.Transparent.Enabled && !plan.enabled {
		return "", ""
	}
	var rules strings.Builder
	rules.WriteString("table inet nadkop {\n")
	input := ""
	if c.Transparent.Enabled {
		t := c.Transparent
		var bypassV4, bypassV6 []string
		for _, prefix := range t.Bypass {
			if strings.Contains(prefix, ":") {
				bypassV6 = append(bypassV6, prefix)
			} else {
				bypassV4 = append(bypassV4, prefix)
			}
		}
		if len(bypassV4) > 0 {
			fmt.Fprintf(&rules, " set bypass_v4 {\n  type ipv4_addr\n  flags interval\n  auto-merge\n  elements = { %s }\n }\n", strings.Join(bypassV4, ", "))
		}
		if len(bypassV6) > 0 {
			fmt.Fprintf(&rules, " set bypass_v6 {\n  type ipv6_addr\n  flags interval\n  auto-merge\n  elements = { %s }\n }\n", strings.Join(bypassV6, ", "))
		}
		quoted := make([]string, len(t.Interfaces))
		for i, name := range t.Interfaces {
			quoted[i] = fmt.Sprintf("%q", name)
		}
		interfaces := "{ " + strings.Join(quoted, ", ") + " }"
		fmt.Fprintf(&rules, " chain prerouting {\n  type filter hook prerouting priority mangle; policy accept;\n  iifname != %s return\n", interfaces)
		if !t.IPv6 {
			rules.WriteString("  meta nfproto ipv6 meta l4proto { tcp, udp } drop\n")
		}
		// DNS precedes the local-address bypass: clients may use any resolver,
		// including the router. DHCP, SSH, LuCI, local services and multicast stay local.
		fmt.Fprintf(&rules, "  meta l4proto { tcp, udp } th dport 53 tproxy to :%d meta mark set meta mark | 0x10000 counter accept comment \"nadkop:dns_intercept\"\n", t.DNSPort)
		rules.WriteString("  fib daddr type local return\n")
		fmt.Fprintf(&rules, "  ip daddr %s meta l4proto tcp tproxy ip to :%d meta mark set meta mark | 0x10000 counter accept comment \"nadkop:tproxy_tcp\"\n", fakeDNSPoolV4, t.Port)
		fmt.Fprintf(&rules, "  ip daddr %s meta l4proto udp tproxy ip to :%d meta mark set meta mark | 0x10000 counter accept comment \"nadkop:tproxy_udp\"\n", fakeDNSPoolV4, t.Port)
		if t.IPv6 {
			fmt.Fprintf(&rules, "  ip6 daddr %s meta l4proto tcp tproxy ip6 to :%d meta mark set meta mark | 0x10000 counter accept comment \"nadkop:tproxy_tcp\"\n", fakeDNSPoolV6, t.Port)
			fmt.Fprintf(&rules, "  ip6 daddr %s meta l4proto udp tproxy ip6 to :%d meta mark set meta mark | 0x10000 counter accept comment \"nadkop:tproxy_udp\"\n", fakeDNSPoolV6, t.Port)
		}
		fmt.Fprintf(&rules, "  ip daddr %s return\n", privateNetsV4)
		if t.IPv6 {
			fmt.Fprintf(&rules, "  ip6 daddr %s return\n", privateNetsV6)
		}
		if len(bypassV4) > 0 {
			rules.WriteString("  ip daddr @bypass_v4 return\n")
		}
		if len(bypassV6) > 0 {
			rules.WriteString("  ip6 daddr @bypass_v6 return\n")
		}
		if t.KillSwitchEnabled() {
			// Return external DoT/DoQ so forward_guard rejects it cleanly on
			// both OpenWrt 24.10 (6.6) and 25.12 (6.12) without prerouting reject.
			rules.WriteString("  meta l4proto { tcp, udp } th dport 853 counter return comment \"nadkop:dot_return\"\n")
		}
		fmt.Fprintf(&rules, "  meta l4proto tcp tproxy to :%d meta mark set meta mark | 0x10000 counter accept comment \"nadkop:tproxy_tcp\"\n", t.Port)
		fmt.Fprintf(&rules, "  meta l4proto udp tproxy to :%d meta mark set meta mark | 0x10000 counter accept comment \"nadkop:tproxy_udp\"\n }\n", t.Port)
		fmt.Fprintf(&rules, " chain input_guard {\n  type filter hook input priority -10; policy accept;\n  iifname != \"lo\" meta l4proto { tcp, udp } th dport { %d, %d } meta mark & 0x10000 == 0 drop\n }\n", t.Port, t.DNSPort)
		if t.KillSwitchEnabled() {
			rules.WriteString(" chain forward_guard {\n  type filter hook forward priority -10; policy accept;\n  meta mark & 0x10000 == 0x10000 counter drop comment \"nadkop:forward_guard\"\n")
			fmt.Fprintf(&rules, "  iifname %s ip daddr %s counter drop comment \"nadkop:forward_guard\"\n  iifname %s ip6 daddr %s counter drop comment \"nadkop:forward_guard\"\n", interfaces, fakeDNSPoolV4, interfaces, fakeDNSPoolV6)
			fmt.Fprintf(&rules, "  ip daddr %s return\n  ip6 daddr %s return\n", privateNetsV4, privateNetsV6)
			if len(bypassV4) > 0 {
				rules.WriteString("  ip daddr @bypass_v4 return\n")
			}
			if len(bypassV6) > 0 {
				rules.WriteString("  ip6 daddr @bypass_v6 return\n")
			}
			fmt.Fprintf(&rules, "  iifname %s meta l4proto tcp th dport 853 counter reject with tcp reset comment \"nadkop:dot_reject\"\n  iifname %s meta l4proto udp th dport 853 counter reject comment \"nadkop:dot_reject\"\n }\n", interfaces, interfaces)
		}
		// A base-chain accept would still meet fw4's later input reject. This
		// narrow exception is inserted into fw4 and restored by its include.
		input = fmt.Sprintf("iifname %s meta mark & 0x10000 == 0x10000 accept comment \"nadkop-tproxy\"\n", interfaces)
	}
	if plan.enabled {
		rules.WriteString(" chain postrouting {\n  type filter hook postrouting priority mangle; policy accept;\n")
		legacy := map[string]string{}
		if plan.hasLegacy {
			for _, arg := range c.ZapretArgs {
				for _, protocol := range []string{"tcp", "udp"} {
					if strings.HasPrefix(arg, "--filter-"+protocol+"=") {
						legacy[protocol] = strings.TrimPrefix(arg, "--filter-"+protocol+"=")
					}
				}
			}
			if len(legacy) == 0 {
				legacy = map[string]string{"tcp": "80,443", "udp": "443"}
			}
		}
		const zapretCTOriginalPacketsCap = "1-10"
		emitQueueRule := func(markMatch, spec, protocol string) {
			if match, err := portFilter(spec, protocol); err == nil {
				fmt.Fprintf(&rules, "  oifname %q %s %s ct original packets %s counter queue num 200 bypass comment \"nadkop:nfqws_queue\"\n", c.WANInterface, markMatch, match, zapretCTOriginalPacketsCap)
			}
		}
		for _, protocol := range []string{"tcp", "udp"} {
			if c.Transparent.Enabled {
				specs := make([]string, 0, 1+len(plan.profilePorts[protocol]))
				if value, ok := legacy[protocol]; ok {
					specs = append(specs, value)
				}
				specs = append(specs, plan.profilePorts[protocol]...)
				if len(specs) == 0 {
					continue
				}
				for _, spec := range mergePortSpecs(specs) {
					emitQueueRule("meta mark & 0x70000000 == 0x10000000", spec, protocol)
				}
				continue
			}
			// SOCKS-only: preserve legacy 0x60000000 == 0 for hostlist/ipset ports
			// and isolate pure-L4/L7 profile ports strictly to ZapretMark.
			legacySpec := legacy[protocol]
			if legacySpec != "" {
				emitQueueRule("meta mark & 0x60000000 == 0", legacySpec, protocol)
			}
			if len(plan.profilePorts[protocol]) > 0 {
				for _, spec := range subtractPortSpecs(mergePortSpecs(plan.profilePorts[protocol]), legacySpec) {
					emitQueueRule("meta mark & 0x70000000 == 0x10000000", spec, protocol)
				}
			}
		}
		rules.WriteString(" }\n")
	}
	rules.WriteString("}\n")
	return rules.String(), input
}

type portInterval struct{ start, end int }

func parsePortIntervals(spec string) ([]portInterval, bool) {
	if spec == "*" {
		return []portInterval{{1, 65535}}, true
	}
	if strings.HasPrefix(spec, "~") || spec == "" {
		return nil, false
	}
	out := []portInterval{}
	for _, part := range strings.Split(spec, ",") {
		bounds := strings.Split(strings.TrimSpace(part), "-")
		if len(bounds) > 2 {
			return nil, false
		}
		start, err := strconv.Atoi(bounds[0])
		if err != nil || start < 1 || start > 65535 {
			return nil, false
		}
		end := start
		if len(bounds) == 2 {
			end, err = strconv.Atoi(bounds[1])
			if err != nil || end < start || end > 65535 {
				return nil, false
			}
		}
		out = append(out, portInterval{start, end})
	}
	return out, true
}

func formatPortIntervals(intervals []portInterval) string {
	if len(intervals) == 0 {
		return ""
	}
	sort.Slice(intervals, func(i, j int) bool {
		if intervals[i].start != intervals[j].start {
			return intervals[i].start < intervals[j].start
		}
		return intervals[i].end < intervals[j].end
	})
	merged := []portInterval{intervals[0]}
	for _, cur := range intervals[1:] {
		last := &merged[len(merged)-1]
		if cur.start <= last.end+1 {
			if cur.end > last.end {
				last.end = cur.end
			}
		} else {
			merged = append(merged, cur)
		}
	}
	if len(merged) == 1 && merged[0].start == 1 && merged[0].end == 65535 {
		return "*"
	}
	parts := make([]string, len(merged))
	for i, iv := range merged {
		if iv.start == iv.end {
			parts[i] = strconv.Itoa(iv.start)
		} else {
			parts[i] = fmt.Sprintf("%d-%d", iv.start, iv.end)
		}
	}
	return strings.Join(parts, ",")
}

func mergePortSpecs(specs []string) []string {
	var intervals []portInterval
	var passthrough []string
	for _, spec := range specs {
		if ivs, ok := parsePortIntervals(spec); ok {
			intervals = append(intervals, ivs...)
		} else if spec != "" {
			passthrough = append(passthrough, spec)
		}
	}
	out := uniqueStrings(passthrough)
	if merged := formatPortIntervals(intervals); merged != "" {
		if merged == "*" {
			return []string{"*"}
		}
		out = append([]string{merged}, out...)
	}
	return out
}

func subtractPortSpecs(specs []string, coveredSpec string) []string {
	if coveredSpec == "" {
		return specs
	}
	covered, ok := parsePortIntervals(coveredSpec)
	if !ok || len(covered) == 0 {
		return specs
	}
	var out []string
	for _, spec := range specs {
		target, ok := parsePortIntervals(spec)
		if !ok {
			out = append(out, spec)
			continue
		}
		for _, c := range covered {
			var next []portInterval
			for _, t := range target {
				if c.end < t.start || c.start > t.end {
					next = append(next, t)
					continue
				}
				if t.start < c.start {
					next = append(next, portInterval{t.start, c.start - 1})
				}
				if c.end < t.end {
					next = append(next, portInterval{c.end + 1, t.end})
				}
			}
			target = next
		}
		if formatted := formatPortIntervals(target); formatted != "" {
			out = append(out, formatted)
		}
	}
	return out
}

func portFilter(value, protocol string) (string, error) {
	if value == "*" {
		return "meta l4proto " + protocol, nil
	}
	operator := ""
	if strings.HasPrefix(value, "~") {
		operator = "!= "
		value = strings.TrimPrefix(value, "~")
	}
	if len(value) == 0 || len(value) > 1024 {
		return "", fmt.Errorf("invalid Zapret port filter")
	}
	parts := strings.Split(value, ",")
	for _, part := range parts {
		bounds := strings.Split(part, "-")
		if len(bounds) > 2 {
			return "", fmt.Errorf("invalid Zapret port range")
		}
		last := 0
		for _, bound := range bounds {
			port, err := strconv.Atoi(bound)
			if err != nil || port < 1 || port > 65535 || port < last || strconv.Itoa(port) != bound {
				return "", fmt.Errorf("invalid Zapret port filter")
			}
			last = port
		}
	}
	return protocol + " dport " + operator + "{ " + strings.Join(parts, ", ") + " }", nil
}

func ensureSockopt(m map[string]any) {
	found := false
	var nilKeys []string
	for k, v := range m {
		if strings.EqualFold(k, "sockopt") {
			found = true
			if v == nil {
				nilKeys = append(nilKeys, k)
			}
		}
	}
	if !found {
		m["sockopt"] = map[string]any{}
		return
	}
	for _, k := range nilKeys {
		m[k] = map[string]any{}
	}
}

func markOutbound(n Node, mark uint32) (Node, error) {
	var stream map[string]any
	if len(n.StreamSettings) > 0 && json.Unmarshal(n.StreamSettings, &stream) != nil {
		return n, fmt.Errorf("invalid outbound stream settings")
	}
	if stream == nil {
		stream = map[string]any{}
	}
	ensureSockopt(stream)
	var walk func(any) error
	walk = func(value any) error {
		switch value := value.(type) {
		case map[string]any:
			for key, child := range value {
				if strings.EqualFold(key, "downloadSettings") {
					if ds, ok := child.(map[string]any); ok {
						ensureSockopt(ds)
					}
				}
				if strings.EqualFold(key, "sockopt") {
					sockopt, ok := child.(map[string]any)
					if !ok {
						return fmt.Errorf("invalid outbound socket settings")
					}
					bits := mark
					if value, ok := sockopt["mark"]; ok {
						number, ok := value.(float64)
						if !ok || number < 0 || number > 4294967295 || number != float64(uint32(number)) || uint32(number)&(TransparentMark|ZapretMark|BypassZapretMark|0x40000000) != 0 {
							return fmt.Errorf("outbound socket mark conflicts with Nadkop routing/Zapret marks")
						}
						bits |= uint32(number)
					}
					sockopt["mark"] = bits
				}
				if err := walk(child); err != nil {
					return err
				}
			}
		case []any:
			for _, child := range value {
				if err := walk(child); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walk(stream); err != nil {
		return n, err
	}
	n.StreamSettings, _ = json.Marshal(stream)
	return n, nil
}
