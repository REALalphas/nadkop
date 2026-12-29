package core

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// TraceRequest specifies a synthetic packet/connection to trace against compiled Nadkop rules.
type TraceRequest struct {
	Target   string `json:"target"`
	Network  string `json:"network,omitempty"`  // "tcp" or "udp" (default "tcp")
	Port     int    `json:"port,omitempty"`     // 1..65535 (default 443 for domain if omitted; 0 = unspecified for IP)
	Protocol string `json:"protocol,omitempty"` // optional sniffed L7 hint ("tls", "http", "quic", etc.)
}

// TraceNFQWSProfile summarizes the first-match nfqws profile evaluation for a Zapret hit.
type TraceNFQWSProfile struct {
	Index   int      `json:"index"`
	Kind    string   `json:"kind"` // "l7", "hostlist", "ipset", "l4"
	Matched bool     `json:"matched"`
	Summary string   `json:"summary"`
	Args    []string `json:"args,omitempty"`
	Warning string   `json:"warning,omitempty"`
}

// TraceResult describes the exact compiled routing and Zapret nfqws decision for a target.
type TraceResult struct {
	Target         string             `json:"target"`
	TargetKind     string             `json:"targetKind"` // "domain" or "ip"
	Network        string             `json:"network"`
	Port           int                `json:"port,omitempty"`
	Protocol       string             `json:"protocol,omitempty"`
	RoutingMode    string             `json:"routingMode"` // "AsIs" or "IPOnDemand"
	Matched        bool               `json:"matched"`
	RuleIndex      int                `json:"ruleIndex"` // 0-based Nadkop rule index; -1 for system/default
	RuleName       string             `json:"ruleName,omitempty"`
	Action         string             `json:"action"` // "direct", "block", "proxy", "zapret"
	NodeRef        string             `json:"nodeRef,omitempty"`
	ResolvedTarget string             `json:"resolvedTarget,omitempty"`
	Reason         string             `json:"reason"`
	Hoisted        bool               `json:"hoisted"`
	XrayRuleIndex  int                `json:"xrayRuleIndex"` // 0-based index in compiled routing.rules; -1 for default
	OutboundTag    string             `json:"outboundTag"`
	NFQWSProfile   *TraceNFQWSProfile `json:"nfqwsProfile,omitempty"`
	Notes          []string           `json:"notes,omitempty"`
}

// Trace evaluates req against c using the default geodata and lists paths.
func Trace(c Config, nodes []Node, req TraceRequest) (TraceResult, error) {
	return TraceWithAssets(c, nodes, nil, GeoDataPath, ListsDataPath, req)
}

// TraceWithGeo evaluates req against c using geoPath (and its adjacent lists directory).
func TraceWithGeo(c Config, summaries []ServerSummary, geoPath string, req TraceRequest) (TraceResult, error) {
	return TraceWithAssets(c, nil, summaries, geoPath, defaultListsPathForGeo(geoPath), req)
}

// TraceWithAssets evaluates req deterministically against the exact compiled routing order
// (including blockEncryptedDNS, proxy-before-IP hoisting, killSwitch FakeDNS, and nfqws profiles)
// without making any network calls.
func TraceWithAssets(c Config, nodes []Node, summaries []ServerSummary, geoPath, listsPath string, req TraceRequest) (TraceResult, error) {
	c = c.Active()
	if c.Default == "" {
		c.Default = "direct"
	}
	if c.SOCKSPort == 0 {
		c.SOCKSPort = 1080
	}
	if c.Transparent.Enabled {
		if err := c.normalizeNetwork(); err != nil {
			return TraceResult{}, err
		}
	}

	target, targetKind, targetAddr, parsedPort, schemePort, err := normalizeTraceTarget(req.Target)
	if err != nil {
		return TraceResult{}, err
	}

	network := strings.ToLower(strings.TrimSpace(req.Network))
	if network == "" {
		network = "tcp"
	}
	if network != "tcp" && network != "udp" {
		return TraceResult{}, fmt.Errorf("invalid network %q: expected tcp or udp", req.Network)
	}

	port := req.Port
	if port < 0 || port > 65535 {
		return TraceResult{}, fmt.Errorf("invalid port %d: expected 1..65535", req.Port)
	}
	if port == 0 {
		if parsedPort > 0 {
			port = parsedPort
		} else if schemePort > 0 {
			port = schemePort
		} else if targetKind == "domain" {
			port = 443
		}
	}

	protocol := strings.ToLower(strings.TrimSpace(req.Protocol))
	if protocol != "" {
		if _, ok := allowedZapretL7[protocol]; !ok {
			return TraceResult{}, fmt.Errorf("invalid protocol hint %q", req.Protocol)
		}
	}

	refTags := map[string]string{}
	refNames := map[string]string{}
	aliases := map[string]string{}
	for _, s := range summaries {
		if s.Separator {
			continue
		}
		if s.ID != "" {
			if s.Tag != "" {
				refTags[s.ID] = s.Tag
			}
			if s.Name != "" {
				refNames[s.ID] = s.Name
			} else if s.Tag != "" {
				refNames[s.ID] = s.Tag
			}
		}
		for _, alias := range s.Aliases {
			if prev, ok := aliases[alias]; ok && prev != s.Tag {
				aliases[alias] = ""
			} else if !ok {
				aliases[alias] = s.Tag
			}
		}
	}
	for _, n := range nodes {
		if _, _, separator := serverDetails(n); separator {
			continue
		}
		if n.serverID != "" {
			refTags[n.serverID] = n.Tag
			if _, ok := refNames[n.serverID]; !ok {
				refNames[n.serverID] = n.Tag
			}
		}
		for _, alias := range n.serverAliases {
			if prev, ok := aliases[alias]; ok && prev != n.Tag {
				aliases[alias] = ""
			} else if !ok {
				aliases[alias] = n.Tag
			}
		}
	}

	var db *GeoDatabase
	var assetNotes []string
	for _, r := range c.Rules {
		if len(r.Sets) > 0 {
			var geoErr error
			db, geoErr = OpenGeoDatabase(geoPath)
			if geoErr != nil {
				assetNotes = append(assetNotes, "Geodatabase is not loaded; geosite/geoip rules could not be expanded for this trace.")
			}
			break
		}
	}

	plan, err := compileRoutingPlan(c, geoPath, listsPath, func(r Rule, ruleIndex int) (string, string, string, error) {
		key, targetTag, nodeRef := "outboundTag", r.Action, r.NodeRef
		switch r.Action {
		case "proxy":
			if len(r.NodeRefs) > 1 {
				key, targetTag = "balancerTag", fmt.Sprintf("__nadkop:rule-%d", ruleIndex)
			} else if r.NodeRef != "" {
				if tag := refTags[r.NodeRef]; tag != "" {
					targetTag = tag
				} else {
					targetTag = r.NodeRef
				}
			} else if r.Node != "" {
				targetTag = r.Node
				if alias := aliases[r.Node]; alias != "" {
					targetTag = alias
				}
			}
		case "zapret":
			targetTag = "__nadkop:zapret"
		}
		return key, targetTag, nodeRef, nil
	}, true)
	if err != nil {
		return TraceResult{}, err
	}

	// Build exact rule list matching CompileWithAssets + addTransparent order:
	// 1) transparent prefix rules (dns-in, dns-upstream, optional blockEncryptedDNS domains)
	// 2) probe rules (per known ref + catch-all)
	// 3) compiled user rules (with fence-based IPOnDemand hoisting)
	// 4) transparent suffix rules (optional blockEncryptedDNS IPs, optional killSwitch FakeDNS)
	fullMeta := make([]compiledRuleMeta, 0, len(plan.ruleMeta)+len(plan.probeRefs)+5)
	if c.Transparent.Enabled {
		fullMeta = append(fullMeta,
			compiledRuleMeta{ruleIndex: -1, kind: "internal", key: "outboundTag", target: "__nadkop:dns"},
			compiledRuleMeta{ruleIndex: -1, kind: "internal", key: "outboundTag", target: "direct"},
		)
		if c.Transparent.BlockEncryptedDNS {
			fullMeta = append(fullMeta, compiledRuleMeta{
				ruleIndex: -1,
				action:    "block",
				kind:      "blockEncryptedDNS",
				key:       "outboundTag",
				target:    "block",
				domains:   append([]string{}, publicDoHDomains...),
			})
		}
	}
	if len(plan.probeRefs) > 0 {
		for _, ref := range plan.probeRefs {
			if tag := refTags[ref]; tag != "" {
				fullMeta = append(fullMeta, compiledRuleMeta{ruleIndex: -1, kind: "internal", key: "outboundTag", target: tag})
			}
		}
		fullMeta = append(fullMeta, compiledRuleMeta{ruleIndex: -1, kind: "internal", key: "outboundTag", target: "block"})
	}
	fullMeta = append(fullMeta, plan.ruleMeta...)
	if c.Transparent.Enabled {
		if c.Transparent.BlockEncryptedDNS {
			dohIPs := append([]string{}, publicDoHIPv4...)
			if c.Transparent.IPv6 {
				dohIPs = append(dohIPs, publicDoHIPv6...)
			}
			fullMeta = append(fullMeta, compiledRuleMeta{
				ruleIndex: -1,
				action:    "block",
				kind:      "blockEncryptedDNSIP",
				key:       "outboundTag",
				target:    "block",
				ips:       dohIPs,
			})
		}
		if c.Transparent.KillSwitchEnabled() && c.Default != "block" {
			fakeIPs := []string{fakeDNSPoolV4}
			if c.Transparent.IPv6 {
				fakeIPs = append(fakeIPs, fakeDNSPoolV6)
			}
			fullMeta = append(fullMeta, compiledRuleMeta{
				ruleIndex: -1,
				action:    "block",
				kind:      "killSwitchFakeDNS",
				key:       "outboundTag",
				target:    "block",
				ips:       fakeIPs,
			})
		}
	}
	fullMeta = append(fullMeta, plan.trailingMeta...)

	result := TraceResult{
		Target:        target,
		TargetKind:    targetKind,
		Network:       network,
		Port:          port,
		Protocol:      protocol,
		RoutingMode:   plan.routingMode,
		RuleIndex:     -1,
		XrayRuleIndex: -1,
		Action:        c.Default,
		OutboundTag:   c.Default,
		Reason:        "default",
	}

	// Track missing lists referenced by any rule so we can surface a clear note.
	expandList := compileListExpander(c.Lists, listsPath, c.Rules)
	for _, r := range c.Rules {
		for _, name := range r.Lists {
			if _, _, err := expandList(name); err != nil {
				assetNotes = append(assetNotes, fmt.Sprintf("Remote list %q is not loaded locally; its entries were skipped in this trace.", name))
			}
		}
	}

	// Track earlier skipped IP/domain rules for helpful operational caveats.
	var earlierIPRules []int
	var earlierDomainRules bool
	var portHintRule string
	hasMatchingUserRule := false

	for xrayIdx, meta := range fullMeta {
		if meta.kind == "internal" {
			continue
		}
		l4OK := traceNetworkMatches(meta.network, network) && tracePortMatches(meta.port, port)
		if !l4OK {
			if port == 0 && meta.port != "" && traceNetworkMatches(meta.network, network) {
				if (targetKind == "domain" && meta.kind == "domain" && matchCompiledDomainList(meta.domains, target) != "") ||
					(targetKind == "ip" && meta.kind == "ip" && matchCompiledIPList(meta.ips, targetAddr) != "") {
					if portHintRule == "" && meta.ruleIndex >= 0 {
						portHintRule = fmt.Sprintf("Rule %d matches this target on %s port(s) %s; specify a port to test.", meta.ruleIndex+1, orAny(meta.network), meta.port)
					}
				}
			}
			continue
		}

		matched := false
		reason := ""
		switch meta.kind {
		case "blockEncryptedDNS":
			if targetKind == "domain" {
				if m := matchCompiledDomainList(meta.domains, target); m != "" {
					matched = true
					reason = "blockEncryptedDNS (" + m + ")"
				}
			}
		case "blockEncryptedDNSIP":
			if targetKind == "ip" {
				if m := matchCompiledIPList(meta.ips, targetAddr); m != "" {
					matched = true
					reason = "blockEncryptedDNS (" + m + ")"
				}
			}
		case "killSwitchFakeDNS":
			if targetKind == "ip" {
				if m := matchCompiledIPList(meta.ips, targetAddr); m != "" {
					matched = true
					reason = "killSwitch FakeDNS (" + m + ")"
				}
			}
		case "domain":
			if targetKind == "domain" {
				if m := matchCompiledDomainList(meta.domains, target); m != "" {
					matched = true
					reason = findDomainMatchReason(c.Rules[meta.ruleIndex], target, m, db, c.Lists, listsPath)
				}
			} else {
				earlierDomainRules = true
			}
		case "ip":
			if targetKind == "ip" {
				if m := matchCompiledIPList(meta.ips, targetAddr); m != "" {
					matched = true
					reason = findIPMatchReason(c.Rules[meta.ruleIndex], targetAddr, m, db, c.Lists, listsPath)
				}
			} else if meta.ruleIndex >= 0 {
				earlierIPRules = append(earlierIPRules, meta.ruleIndex+1)
			}
		case "l4":
			matched = true
			parts := []string{}
			if meta.network != "" {
				parts = append(parts, "network="+meta.network)
			}
			if meta.port != "" {
				parts = append(parts, "port="+meta.port)
			}
			reason = "l4 " + strings.Join(parts, " ")
		case "zapretL7Fallback":
			matched = true
			parts := []string{}
			if meta.network != "" {
				parts = append(parts, "network="+meta.network)
			}
			if meta.port != "" {
				parts = append(parts, "port="+meta.port)
			}
			if len(parts) > 0 {
				reason = "zapret L7 fallback (" + strings.Join(parts, " ") + ")"
			} else {
				reason = "zapret L7 fallback"
			}
		}

		if !matched {
			continue
		}

		hasMatchingUserRule = meta.ruleIndex >= 0
		result.Matched = true
		result.RuleIndex = meta.ruleIndex
		result.RuleName = meta.ruleName
		result.Action = meta.action
		result.NodeRef = meta.nodeRef
		result.Hoisted = meta.hoisted
		result.XrayRuleIndex = xrayIdx
		result.OutboundTag = meta.target
		result.Reason = reason
		result.ResolvedTarget = resolveTraceTargetLabel(meta, c, refNames)
		break
	}

	if !result.Matched {
		result.ResolvedTarget = c.Default
	}

	if result.Action == "zapret" {
		nftPlan := zapretNFTPlan{enabled: plan.zapretEnabled, hasLegacy: plan.hasLegacyZapret, profilePorts: plan.profilePorts}
		profile, zNotes := traceNFQWSProfile(plan, c, nftPlan, target, targetKind, targetAddr, network, port, protocol)
		result.NFQWSProfile = profile
		result.Notes = append(result.Notes, zNotes...)
	}

	if result.Hoisted {
		result.Notes = append(result.Notes, "This domain rule was automatically hoisted ahead of an earlier IP rule in the same segment to prevent IPOnDemand leaks.")
	}
	if targetKind == "domain" && c.Transparent.Enabled && !c.Transparent.BlockEncryptedDNS {
		result.Notes = append(result.Notes, "blockEncryptedDNS is off: a browser or app using its own DoH can bypass router DNS/FakeDNS. TLS/HTTP/QUIC sniffing may still match, but encrypted hostnames without local DNS cannot be recovered.")
	}
	if targetKind == "domain" && plan.routingMode == "IPOnDemand" && len(earlierIPRules) > 0 {
		result.Notes = append(result.Notes, fmt.Sprintf("Under IPOnDemand, earlier IP rule(s) (%s) were not bypassed for this domain (for example due to a pure-L4 barrier). At runtime Xray may resolve this domain and match the earlier IP rule first.", formatRuleNumbers(earlierIPRules)))
	}
	if targetKind == "ip" && plan.routingMode == "IPOnDemand" {
		result.Notes = append(result.Notes, "Target is an IP address: trace evaluates IP and L4 rules only (no reverse DNS). Connections carrying a sniffed TLS/HTTP/QUIC hostname or FakeDNS mapping may match earlier domain rules at runtime.")
	} else if targetKind == "ip" && earlierDomainRules {
		result.Notes = append(result.Notes, "Earlier domain rules were skipped because the target is a raw IP. Connections carrying a sniffed TLS/HTTP/QUIC hostname or FakeDNS mapping may match those domain rules at runtime.")
	}
	if targetKind == "ip" && (fakeDNSPrefixV4.Contains(targetAddr) || fakeDNSPrefixV6.Contains(targetAddr)) {
		result.Notes = append(result.Notes, "Target is inside the FakeDNS pool; real routing uses the domain name mapped by Xray FakeDNS.")
	}
	if portHintRule != "" && !hasMatchingUserRule {
		result.Notes = append(result.Notes, portHintRule)
	}
	if len(plan.probeRefs) > 0 && result.RuleIndex == -1 && result.Matched {
		result.Notes = append(result.Notes, "Rule index accounts for internal health-probe rules.")
	}
	result.Notes = append(result.Notes, uniqueStrings(assetNotes)...)
	return result, nil
}

func resolveTraceTargetLabel(meta compiledRuleMeta, c Config, refNames map[string]string) string {
	switch meta.action {
	case "direct", "block":
		return meta.action
	case "zapret":
		return "__nadkop:zapret"
	case "proxy":
		if meta.key == "balancerTag" && meta.ruleIndex >= 0 && meta.ruleIndex < len(c.Rules) {
			r := c.Rules[meta.ruleIndex]
			mode := "priority"
			if r.Selection != nil && r.Selection.Mode != "" {
				mode = r.Selection.Mode
			}
			return fmt.Sprintf("group %s (%d servers, %s)", meta.target, len(r.NodeRefs), mode)
		}
		if meta.nodeRef != "" {
			if name := refNames[meta.nodeRef]; name != "" {
				return name
			}
			return meta.nodeRef
		}
		return meta.target
	default:
		return meta.target
	}
}

func normalizeTraceTarget(raw string) (target, kind string, addr netip.Addr, explicitPort, schemePort int, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", netip.Addr{}, 0, 0, fmt.Errorf("target is required (domain, URL, or IP address)")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return "", "", netip.Addr{}, 0, 0, fmt.Errorf("invalid target %q: must not contain whitespace", raw)
	}

	host := s
	if strings.Contains(s, "://") || strings.HasPrefix(s, "//") {
		parseInput := s
		if strings.HasPrefix(s, "//") {
			parseInput = "https:" + s
		}
		u, parseErr := url.Parse(parseInput)
		if parseErr != nil || u.Hostname() == "" {
			return "", "", netip.Addr{}, 0, 0, fmt.Errorf("invalid URL target %q", raw)
		}
		host = u.Hostname()
		if p := u.Port(); p != "" {
			n, convErr := parseStrictPort(p)
			if convErr != nil {
				return "", "", netip.Addr{}, 0, 0, fmt.Errorf("invalid port %q in target", p)
			}
			explicitPort = n
		}
		switch strings.ToLower(u.Scheme) {
		case "http":
			schemePort = 80
		case "https":
			schemePort = 443
		}
	} else {
		// Strip any path, query, or fragment when a user pastes host/path without scheme.
		if idx := strings.IndexAny(host, "/?#"); idx >= 0 {
			host = host[:idx]
		}
		// Check bare IP first (handles unbracketed IPv6 like 2001:db8::1).
		if parsed, parseErr := netip.ParseAddr(host); parseErr == nil {
			if parsed.Zone() != "" {
				return "", "", netip.Addr{}, 0, 0, fmt.Errorf("IPv6 zone identifier is not supported")
			}
			parsed = parsed.Unmap()
			return parsed.String(), "ip", parsed, 0, 0, nil
		}
		if h, p, splitErr := net.SplitHostPort(host); splitErr == nil {
			n, convErr := parseStrictPort(p)
			if convErr != nil {
				return "", "", netip.Addr{}, 0, 0, fmt.Errorf("invalid port %q in target", p)
			}
			host = h
			explicitPort = n
		}
	}

	if parsed, parseErr := netip.ParseAddr(host); parseErr == nil {
		if parsed.Zone() != "" {
			return "", "", netip.Addr{}, 0, 0, fmt.Errorf("IPv6 zone identifier is not supported")
		}
		parsed = parsed.Unmap()
		return parsed.String(), "ip", parsed, explicitPort, schemePort, nil
	}

	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if !validDomain(host) {
		return "", "", netip.Addr{}, 0, 0, fmt.Errorf("invalid target %q: enter a domain name, URL, or IPv4/IPv6 address", raw)
	}
	return host, "domain", netip.Addr{}, explicitPort, schemePort, nil
}

func traceNetworkMatches(ruleNet, reqNet string) bool {
	if ruleNet == "" {
		return true
	}
	for _, part := range strings.Split(strings.ToLower(ruleNet), ",") {
		if strings.TrimSpace(part) == reqNet {
			return true
		}
	}
	return false
}

func tracePortMatches(rulePorts string, reqPort int) bool {
	if rulePorts == "" || rulePorts == "*" || rulePorts == "1-65535" {
		return true
	}
	if reqPort <= 0 {
		return false
	}
	return portSpecMatches(rulePorts, reqPort)
}

func portSpecMatches(spec string, port int) bool {
	spec = strings.TrimSpace(spec)
	if spec == "" || spec == "*" {
		return true
	}
	negated := false
	if strings.HasPrefix(spec, "~") {
		negated = true
		spec = strings.TrimPrefix(spec, "~")
	}
	intervals, ok := parsePortIntervals(spec)
	if !ok {
		return false
	}
	hit := false
	for _, iv := range intervals {
		if port >= iv.start && port <= iv.end {
			hit = true
			break
		}
	}
	if negated {
		return !hit
	}
	return hit
}

func matchCompiledDomain(entry, host string) bool {
	entry = strings.ToLower(strings.TrimSpace(entry))
	switch {
	case strings.HasPrefix(entry, "full:"):
		return host == strings.TrimSuffix(strings.TrimPrefix(entry, "full:"), ".")
	case strings.HasPrefix(entry, "domain:"):
		d := strings.TrimSuffix(strings.TrimPrefix(entry, "domain:"), ".")
		return host == d || strings.HasSuffix(host, "."+d)
	case strings.HasPrefix(entry, "keyword:"):
		kw := strings.TrimPrefix(entry, "keyword:")
		return kw != "" && strings.Contains(host, kw)
	case strings.HasPrefix(entry, "regexp:"):
		re, err := regexp.Compile(strings.TrimPrefix(entry, "regexp:"))
		if err != nil {
			return false
		}
		return re.MatchString(host)
	default:
		// Plain Xray geosite entries match as substring.
		return entry != "" && strings.Contains(host, entry)
	}
}

func matchCompiledDomainList(entries []string, host string) string {
	for _, e := range entries {
		if matchCompiledDomain(e, host) {
			return e
		}
	}
	return ""
}

func matchCompiledIP(entry string, addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	p, ok := parseRulePrefix(entry)
	if !ok {
		return false
	}
	return p.Contains(addr)
}

func matchCompiledIPList(entries []string, addr netip.Addr) string {
	for _, e := range entries {
		if matchCompiledIP(e, addr) {
			return e
		}
	}
	return ""
}

func findDomainMatchReason(r Rule, host, fallbackPattern string, db *GeoDatabase, lists []RuleList, listsPath string) string {
	r = r.Active()
	for _, d := range r.Domains {
		pat := "domain:" + d
		if matchCompiledDomain(pat, host) {
			return "domain " + d
		}
	}
	if db != nil {
		for _, set := range r.Sets {
			if domains, _, err := db.Expand(set); err == nil {
				if m := matchCompiledDomainList(domains, host); m != "" {
					return "set " + set + " (" + m + ")"
				}
			}
		}
	}
	if len(r.Lists) > 0 {
		defs := map[string]RuleList{}
		for _, l := range lists {
			defs[l.Name] = l
		}
		for _, name := range r.Lists {
			list, ok := defs[name]
			if !ok || list.Kind != "domains" {
				continue
			}
			if entries, _, err := ReadRuleListFile(listsPath, list); err == nil {
				if m := matchCompiledDomainList(entries, host); m != "" {
					return "list " + name + " (" + m + ")"
				}
			}
		}
	}
	return "domain " + fallbackPattern
}

func findIPMatchReason(r Rule, addr netip.Addr, fallbackPattern string, db *GeoDatabase, lists []RuleList, listsPath string) string {
	r = r.Active()
	for _, ip := range r.IPs {
		if matchCompiledIP(ip, addr) {
			return "ip " + ip
		}
	}
	if db != nil {
		for _, set := range r.Sets {
			if _, ips, err := db.Expand(set); err == nil {
				if m := matchCompiledIPList(ips, addr); m != "" {
					return "set " + set + " (" + m + ")"
				}
			}
		}
	}
	if len(r.Lists) > 0 {
		defs := map[string]RuleList{}
		for _, l := range lists {
			defs[l.Name] = l
		}
		for _, name := range r.Lists {
			list, ok := defs[name]
			if !ok || list.Kind != "ips" {
				continue
			}
			if entries, _, err := ReadRuleListFile(listsPath, list); err == nil {
				if m := matchCompiledIPList(entries, addr); m != "" {
					return "list " + name + " (" + m + ")"
				}
			}
		}
	}
	return "ip " + fallbackPattern
}

type parsedNFQWSProfile struct {
	index     int
	kind      string
	filterTCP string
	filterUDP string
	filterL7  []string
	hostlist  bool
	ipset     bool
	args      []string
}

func parseNFQWSProfiles(rawArgs []string) []parsedNFQWSProfile {
	var profiles []parsedNFQWSProfile
	var cur []string
	flush := func() {
		if len(cur) == 0 {
			return
		}
		p := parsedNFQWSProfile{index: len(profiles), args: append([]string{}, cur...)}
		for _, arg := range cur {
			switch {
			case strings.HasPrefix(arg, "--filter-tcp="):
				p.filterTCP = strings.TrimPrefix(arg, "--filter-tcp=")
			case strings.HasPrefix(arg, "--filter-udp="):
				p.filterUDP = strings.TrimPrefix(arg, "--filter-udp=")
			case strings.HasPrefix(arg, "--filter-l7="):
				for _, proto := range strings.Split(strings.TrimPrefix(arg, "--filter-l7="), ",") {
					proto = strings.ToLower(strings.TrimSpace(proto))
					if proto != "" {
						p.filterL7 = append(p.filterL7, proto)
					}
				}
			case strings.HasPrefix(arg, "--hostlist="):
				p.hostlist = true
			case strings.HasPrefix(arg, "--ipset="):
				p.ipset = true
			}
		}
		switch {
		case len(p.filterL7) > 0:
			p.kind = "l7"
		case p.hostlist:
			p.kind = "hostlist"
		case p.ipset:
			p.kind = "ipset"
		default:
			p.kind = "l4"
		}
		profiles = append(profiles, p)
		cur = nil
	}
	for _, arg := range rawArgs {
		if strings.HasPrefix(arg, "--qnum=") || strings.HasPrefix(arg, "--uid=") || strings.HasPrefix(arg, "--dpi-desync-fwmark=") {
			continue
		}
		if arg == "--new" {
			flush()
			continue
		}
		cur = append(cur, arg)
	}
	flush()
	return profiles
}

func (p parsedNFQWSProfile) summary() string {
	var parts []string
	if p.filterTCP != "" {
		parts = append(parts, "tcp:"+p.filterTCP)
	}
	if p.filterUDP != "" {
		parts = append(parts, "udp:"+p.filterUDP)
	}
	if len(p.filterL7) > 0 {
		parts = append(parts, "l7:"+strings.Join(p.filterL7, ","))
	}
	if p.hostlist {
		parts = append(parts, "hostlist")
	}
	if p.ipset {
		parts = append(parts, "ipset")
	}
	for _, arg := range p.args {
		if strings.HasPrefix(arg, "--dpi-desync=") {
			parts = append(parts, strings.TrimPrefix(arg, "--dpi-desync="))
		}
	}
	if len(parts) == 0 {
		return fmt.Sprintf("profile #%d (all traffic)", p.index+1)
	}
	return fmt.Sprintf("profile #%d (%s: %s)", p.index+1, p.kind, strings.Join(parts, ", "))
}

func matchesHostlist(hosts []string, domain string) bool {
	for _, entry := range hosts {
		entry = strings.ToLower(strings.TrimSpace(entry))
		if entry == "" {
			continue
		}
		if strings.HasPrefix(entry, "^") {
			if domain == strings.TrimPrefix(entry, "^") {
				return true
			}
			continue
		}
		if domain == entry || strings.HasSuffix(domain, "."+entry) {
			return true
		}
	}
	return false
}

func matchesPostroutingPorts(c Config, plan zapretNFTPlan, network string, port int) bool {
	if !plan.enabled {
		return false
	}
	var specs []string
	if plan.hasLegacy {
		hasFilter := false
		for _, arg := range c.ZapretArgs {
			if strings.HasPrefix(arg, "--filter-tcp=") || strings.HasPrefix(arg, "--filter-udp=") {
				hasFilter = true
			}
			if strings.HasPrefix(arg, "--filter-"+network+"=") {
				specs = append(specs, strings.TrimPrefix(arg, "--filter-"+network+"="))
			}
		}
		if !hasFilter {
			if network == "tcp" {
				specs = append(specs, "80,443")
			} else if network == "udp" {
				specs = append(specs, "443")
			}
		}
	}
	specs = append(specs, plan.profilePorts[network]...)
	if len(specs) == 0 {
		return false
	}
	for _, spec := range mergePortSpecs(specs) {
		if spec == "*" {
			return true
		}
		if port > 0 && portSpecMatches(spec, port) {
			return true
		}
	}
	return false
}

func traceNFQWSProfile(plan compiledRoutingPlan, c Config, nftPlan zapretNFTPlan, target, targetKind string, targetAddr netip.Addr, network string, port int, protocol string) (*TraceNFQWSProfile, []string) {
	var notes []string
	profiles := parseNFQWSProfiles(plan.nfqwsArgs)
	if len(profiles) == 0 {
		return &TraceNFQWSProfile{
			Index:   -1,
			Matched: false,
			Summary: "no nfqws profiles",
			Warning: "Rule routes to Zapret, but no nfqws profiles were compiled.",
		}, notes
	}

	var skippedL7Hints []string
	var deferredHostlist bool
	var deferredIPSet bool

	for _, p := range profiles {
		// Check protocol/port filter.
		hasAnyPortFilter := p.filterTCP != "" || p.filterUDP != ""
		if hasAnyPortFilter {
			spec := p.filterTCP
			if network == "udp" {
				spec = p.filterUDP
			}
			if spec == "" {
				continue
			}
			if !tracePortMatches(spec, port) {
				continue
			}
		}

		if p.hostlist {
			if targetKind != "domain" {
				deferredHostlist = true
				continue
			}
			if !matchesHostlist(plan.hosts, target) {
				continue
			}
		}
		if p.ipset {
			if targetKind != "ip" {
				deferredIPSet = true
				continue
			}
			if matchCompiledIPList(plan.zapretIPs, targetAddr) == "" {
				continue
			}
		}
		if len(p.filterL7) > 0 {
			if protocol == "" {
				skippedL7Hints = append(skippedL7Hints, p.summary())
				continue
			}
			matchedL7 := false
			for _, proto := range p.filterL7 {
				if proto == protocol {
					matchedL7 = true
					break
				}
			}
			if !matchedL7 {
				continue
			}
		}

		res := &TraceNFQWSProfile{
			Index:   p.index,
			Kind:    p.kind,
			Matched: true,
			Summary: p.summary(),
			Args:    p.args,
		}
		if !matchesPostroutingPorts(c, nftPlan, network, port) {
			if port > 0 {
				res.Warning = fmt.Sprintf("Matched nfqws %s, but postrouting nft rule does not queue %s/%d to NFQUEUE 200.", p.summary(), network, port)
			} else {
				res.Warning = fmt.Sprintf("Matched nfqws %s, but port was not specified so postrouting NFQUEUE 200 coverage could not be verified.", p.summary())
			}
		}
		if len(skippedL7Hints) > 0 {
			notes = append(notes, fmt.Sprintf("Earlier L7 nfqws profile(s) exist (%s); specify a protocol hint if traffic matches that L7 protocol.", strings.Join(skippedL7Hints, "; ")))
		}
		return res, notes
	}

	warning := fmt.Sprintf("No nfqws profile matches %s %s", network, formatTargetPort(target, port))
	if protocol != "" {
		warning += " (" + protocol + ")"
	}
	warning += ". Xray will mark packets for Zapret, but nfqws will not desync them."
	if len(skippedL7Hints) > 0 {
		warning += " Earlier L7 profile(s) require a matching protocol hint: " + strings.Join(skippedL7Hints, "; ") + "."
	}
	if deferredHostlist {
		notes = append(notes, "A --hostlist nfqws profile exists, which only matches when TLS SNI / HTTP Host matches zapret-hosts.txt.")
	}
	if deferredIPSet {
		notes = append(notes, "An --ipset nfqws profile exists, which only matches once the destination IP is in zapret-ips.txt.")
	}
	return &TraceNFQWSProfile{
		Index:   -1,
		Matched: false,
		Summary: "no matching profile",
		Warning: warning,
	}, notes
}

func formatTargetPort(target string, port int) string {
	if port <= 0 {
		return target
	}
	if strings.Contains(target, ":") {
		return fmt.Sprintf("[%s]:%d", target, port)
	}
	return fmt.Sprintf("%s:%d", target, port)
}

func formatRuleNumbers(nums []int) string {
	parts := make([]string, len(nums))
	for i, n := range nums {
		parts[i] = strconv.Itoa(n)
	}
	return strings.Join(parts, ", ")
}

func orAny(s string) string {
	if s == "" {
		return "any"
	}
	return s
}
