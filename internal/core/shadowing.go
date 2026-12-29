package core

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

const (
	// MaxShadowingFindings caps emitted diagnostics to keep RPC payloads compact on OpenWrt.
	MaxShadowingFindings = 32
	shadowOverlapPercent = 80
)

// RuleTransport describes optional L4 network and destination port constraints.
// Empty Network or Ports means unconstrained (matches any network or port).
type RuleTransport struct {
	Network string
	Ports   string
}

// ShadowingFinding reports an earlier broader rule shadowing a later narrower rule.
// Messages only reference rule numbers, actions, and overlap percentages so they
// never expose credentials, node tags, or probe URLs.
type ShadowingFinding struct {
	Severity   string `json:"severity"`
	RuleIndex  int    `json:"ruleIndex"`
	ShadowedBy int    `json:"shadowedBy"`
	OverlapPct int    `json:"overlapPct"`
	Message    string `json:"message"`
}

// TransportCovers reports whether transport constraint a matches every packet
// matched by transport constraint b.
func TransportCovers(a, b RuleTransport) bool {
	return networkCovers(a.Network, b.Network) && portsCover(a.Ports, b.Ports)
}

func networkCovers(a, b string) bool {
	aAny, aSet, aOK := parseNetworkSet(a)
	if !aOK {
		return false
	}
	if aAny {
		return true
	}
	bAny, bSet, bOK := parseNetworkSet(b)
	if !bOK {
		return false
	}
	if bAny {
		return aSet["tcp"] && aSet["udp"]
	}
	for proto := range bSet {
		if !aSet[proto] {
			return false
		}
	}
	return true
}

func parseNetworkSet(raw string) (anyNet bool, set map[string]bool, ok bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return true, nil, true
	}
	set = make(map[string]bool, 2)
	for _, part := range strings.Split(s, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			return false, nil, false
		}
		set[p] = true
	}
	return false, set, len(set) > 0
}

type portRange struct {
	start int
	end   int
}

func portsCover(a, b string) bool {
	aAny, aRanges, aOK := parsePortRanges(a)
	if !aOK {
		return false
	}
	if aAny {
		return true
	}
	bAny, bRanges, bOK := parsePortRanges(b)
	if !bOK {
		return false
	}
	if bAny {
		bRanges = []portRange{{start: 1, end: 65535}}
	}
	for _, br := range bRanges {
		covered := false
		for _, ar := range aRanges {
			if ar.start <= br.start && br.end <= ar.end {
				covered = true
				break
			}
			if ar.start > br.start {
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

func parsePortRanges(raw string) (anyPort bool, merged []portRange, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return true, nil, true
	}
	parts := strings.Split(s, ",")
	ranges := make([]portRange, 0, len(parts))
	for _, part := range parts {
		p := strings.TrimSpace(part)
		if p == "" {
			return false, nil, false
		}
		bounds := strings.Split(p, "-")
		if len(bounds) > 2 {
			return false, nil, false
		}
		start, err := strconv.Atoi(strings.TrimSpace(bounds[0]))
		if err != nil || start < 1 || start > 65535 {
			return false, nil, false
		}
		end := start
		if len(bounds) == 2 {
			end, err = strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err != nil || end < start || end > 65535 {
				return false, nil, false
			}
		}
		ranges = append(ranges, portRange{start: start, end: end})
	}
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].start != ranges[j].start {
			return ranges[i].start < ranges[j].start
		}
		return ranges[i].end < ranges[j].end
	})
	merged = ranges[:1]
	for _, r := range ranges[1:] {
		last := &merged[len(merged)-1]
		if r.start <= last.end+1 {
			if r.end > last.end {
				last.end = r.end
			}
		} else {
			merged = append(merged, r)
		}
	}
	return false, merged, true
}

// AnalyzeRuleShadowing checks c.Rules for earlier broader rules covering later
// narrower rules (asymmetric: narrower above broader is treated as an intentional
// exception and produces no finding). Missing or unreadable geodata is handled
// gracefully by skipping set expansion.
func AnalyzeRuleShadowing(c Config, geoPath string) []ShadowingFinding {
	var db *GeoDatabase
	for _, r := range c.Rules {
		if len(r.Active().Sets) > 0 {
			if opened, err := OpenGeoDatabase(geoPath); err == nil {
				db = opened
			}
			break
		}
	}
	return AnalyzeRuleShadowingWithDB(c, db)
}

// AnalyzeRuleShadowingWithDB runs shadowing diagnostics using an already-opened
// GeoDatabase (which may be nil to skip set expansion).
func AnalyzeRuleShadowingWithDB(c Config, db *GeoDatabase) []ShadowingFinding {
	transports := make([]RuleTransport, len(c.Rules))
	for i := range c.Rules {
		r := c.Rules[i].Active()
		transports[i] = RuleTransport{
			Network: r.Network,
			Ports:   strings.Join(r.Ports, ","),
		}
	}
	return analyzeRuleShadowingWithTransports(c, db, transports)
}

func analyzeRuleShadowingWithTransports(c Config, db *GeoDatabase, transports []RuleTransport) []ShadowingFinding {
	n := len(c.Rules)
	if n < 2 {
		return nil
	}
	expand := compileExpander(db, c.Rules)
	activeRules := make([]Rule, n)
	ruleTargets := make([]compiledTargets, n)
	for i := range c.Rules {
		r := c.Rules[i].Active()
		activeRules[i] = r
		ruleTargets[i] = collectRuleTargets(r, expand)
	}

	transportOf := func(i int) RuleTransport {
		if i >= 0 && i < len(transports) {
			return transports[i]
		}
		return RuleTransport{}
	}

	domTrie := &domainTrieNode{}
	ips := &ipPrefixIndex{
		v4: make(map[netip.Prefix][]int),
		v6: make(map[netip.Prefix][]int),
	}
	opaque := make(map[string][]int)

	seenStamp := make([]int, n)
	hits := make([]int, n)
	touched := make([]int, 0, 16)
	stamp := 0

	var findings []ShadowingFinding
	for i := 0; i < n && len(findings) < MaxShadowingFindings; i++ {
		t := ruleTargets[i]
		total := t.count()
		if total > 0 && !t.partial {
			touched = touched[:0]
			mark := func(earlier int) {
				if seenStamp[earlier] != stamp {
					seenStamp[earlier] = stamp
					if hits[earlier] == 0 {
						touched = append(touched, earlier)
					}
					hits[earlier]++
				}
			}

			for _, d := range t.domains {
				stamp++
				domTrie.visitCovering(d, mark)
			}
			for _, p := range t.ips {
				stamp++
				ips.visitCovering(p, mark)
			}
			for _, o := range t.opaque {
				stamp++
				for _, earlier := range opaque[o] {
					mark(earlier)
				}
			}

			if len(touched) > 0 {
				sort.Ints(touched)
				tb := transportOf(i)
				for _, earlier := range touched {
					overlap := hits[earlier]
					if overlap*100 < total*shadowOverlapPercent {
						continue
					}
					if !TransportCovers(transportOf(earlier), tb) {
						continue
					}
					pct := (overlap * 100) / total
					findings = append(findings, buildShadowingFinding(earlier, activeRules[earlier], i, activeRules[i], pct))
					// Report the highest-precedence (first-match winning) rule that shadows rule i.
					break
				}
				for _, earlier := range touched {
					hits[earlier] = 0
				}
			}
		}

		// Insert rule i for subsequent rules only.
		for _, d := range t.domains {
			domTrie.insert(d, i)
		}
		for _, p := range t.ips {
			ips.add(p, i)
		}
		for _, o := range t.opaque {
			opaque[o] = appendUniqueRule(opaque[o], i)
		}
	}
	return findings
}

func buildShadowingFinding(earlierIdx int, earlier Rule, laterIdx int, later Rule, pct int) ShadowingFinding {
	same := sameRuleOutcome(earlier, later)
	severity := "warning"
	msg := ""
	if same {
		severity = "info"
		msg = fmt.Sprintf("Rule %d (%s) is redundant with earlier Rule %d (%s) (%d%% overlap).",
			laterIdx+1, safeActionLabel(later.Action), earlierIdx+1, safeActionLabel(earlier.Action), pct)
	} else if earlier.Action == "proxy" && later.Action == "proxy" {
		msg = fmt.Sprintf("Rule %d (proxy) is shadowed by earlier Rule %d (proxy with a different server selection) (%d%% overlap); move Rule %d above Rule %d or remove the overlap.",
			laterIdx+1, earlierIdx+1, pct, laterIdx+1, earlierIdx+1)
	} else {
		msg = fmt.Sprintf("Rule %d (%s) is shadowed by earlier Rule %d (%s) (%d%% overlap); move Rule %d above Rule %d or remove the overlap.",
			laterIdx+1, safeActionLabel(later.Action), earlierIdx+1, safeActionLabel(earlier.Action), pct, laterIdx+1, earlierIdx+1)
	}
	return ShadowingFinding{
		Severity:   severity,
		RuleIndex:  laterIdx,
		ShadowedBy: earlierIdx,
		OverlapPct: pct,
		Message:    msg,
	}
}

func safeActionLabel(action string) string {
	switch action {
	case "direct", "block", "proxy", "zapret":
		return action
	default:
		return "unknown"
	}
}

func sameRuleOutcome(a, b Rule) bool {
	if a.Action != b.Action {
		return false
	}
	if a.Action != "proxy" {
		return true
	}
	if a.NodeRef != b.NodeRef || a.Node != b.Node {
		return false
	}
	if len(a.NodeRefs) != len(b.NodeRefs) {
		return false
	}
	for i := range a.NodeRefs {
		if a.NodeRefs[i] != b.NodeRefs[i] {
			return false
		}
	}
	if len(a.NodeRefs) > 1 {
		am, au := selectionKey(a.Selection)
		bm, bu := selectionKey(b.Selection)
		if am != bm || au != bu {
			return false
		}
	}
	return true
}

func selectionKey(sel *SelectionSettings) (mode, url string) {
	if sel == nil || sel.Mode == "" {
		return "priority", ""
	}
	if sel.Mode == "url" {
		u := sel.URL
		if u == "" {
			u = DefaultProbeURL
		}
		return "url", u
	}
	return sel.Mode, ""
}

type domainKind uint8

const (
	domainSuffix domainKind = iota + 1
	domainFull
)

type parsedDomain struct {
	kind   domainKind
	domain string
}

type compiledTargets struct {
	domains []parsedDomain
	ips     []netip.Prefix
	opaque  []string
	partial bool
}

func (t compiledTargets) count() int {
	return len(t.domains) + len(t.ips) + len(t.opaque)
}

func collectRuleTargets(r Rule, expand func(string) ([]string, []string, error)) compiledTargets {
	var out compiledTargets
	seenDomains := make(map[parsedDomain]struct{}, len(r.Domains))
	seenIPs := make(map[netip.Prefix]struct{}, len(r.IPs))
	var seenOpaque map[string]struct{}

	addDomain := func(d parsedDomain) {
		if _, ok := seenDomains[d]; ok {
			return
		}
		seenDomains[d] = struct{}{}
		out.domains = append(out.domains, d)
	}
	addIP := func(raw string) {
		p, ok := parseRulePrefix(raw)
		if !ok {
			out.partial = true
			return
		}
		if _, dup := seenIPs[p]; dup {
			return
		}
		seenIPs[p] = struct{}{}
		out.ips = append(out.ips, p)
	}
	addOpaque := func(raw string) {
		if seenOpaque == nil {
			seenOpaque = make(map[string]struct{})
		}
		if _, dup := seenOpaque[raw]; dup {
			return
		}
		seenOpaque[raw] = struct{}{}
		out.opaque = append(out.opaque, raw)
	}

	for _, raw := range r.Domains {
		if d, ok := parseRuleDomain(raw); ok {
			addDomain(d)
		} else {
			out.partial = true
		}
	}
	for _, raw := range r.IPs {
		addIP(raw)
	}
	for _, set := range r.Sets {
		domains, ips, err := expand(set)
		if err != nil {
			out.partial = true
			continue
		}
		for _, entry := range domains {
			switch {
			case strings.HasPrefix(entry, "full:"):
				if d, ok := parseRuleDomain(entry); ok {
					addDomain(d)
				} else {
					addOpaque(entry)
				}
			case strings.HasPrefix(entry, "domain:"):
				if d, ok := parseRuleDomain(entry); ok {
					addDomain(d)
				} else {
					addOpaque(entry)
				}
			default:
				addOpaque(entry)
			}
		}
		for _, raw := range ips {
			addIP(raw)
		}
	}
	if len(r.Lists) > 0 {
		out.partial = true
	}
	return out
}

func parseRuleDomain(raw string) (parsedDomain, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	kind := domainSuffix
	switch {
	case strings.HasPrefix(s, "full:"):
		kind = domainFull
		s = strings.TrimPrefix(s, "full:")
	case strings.HasPrefix(s, "domain:"):
		s = strings.TrimPrefix(s, "domain:")
	case strings.HasPrefix(s, "*."):
		s = strings.TrimPrefix(s, "*.")
	case strings.HasPrefix(s, "."):
		s = strings.TrimPrefix(s, ".")
	}
	s = strings.TrimSuffix(s, ".")
	if !validDomain(s) {
		return parsedDomain{}, false
	}
	return parsedDomain{kind: kind, domain: s}, true
}

func parseRulePrefix(raw string) (netip.Prefix, bool) {
	s := strings.TrimSpace(raw)
	if addr, err := netip.ParseAddr(s); err == nil {
		if addr.Zone() != "" {
			return netip.Prefix{}, false
		}
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), true
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Addr().Zone() != "" {
		return netip.Prefix{}, false
	}
	if p.Addr().Is4In6() {
		bits := p.Bits() - 96
		if bits < 0 {
			return netip.Prefix{}, false
		}
		return netip.PrefixFrom(p.Addr().Unmap(), bits).Masked(), true
	}
	return p.Masked(), true
}

type domainTrieNode struct {
	children    map[string]*domainTrieNode
	domainRules []int
	fullRules   []int
}

func (root *domainTrieNode) insert(d parsedDomain, ruleIdx int) {
	node := root
	labels := reverseLabels(d.domain)
	for _, label := range labels {
		if node.children == nil {
			node.children = make(map[string]*domainTrieNode, 1)
		}
		next := node.children[label]
		if next == nil {
			next = &domainTrieNode{}
			node.children[label] = next
		}
		node = next
	}
	if d.kind == domainFull {
		node.fullRules = appendUniqueRule(node.fullRules, ruleIdx)
	} else {
		node.domainRules = appendUniqueRule(node.domainRules, ruleIdx)
	}
}

func (root *domainTrieNode) visitCovering(d parsedDomain, fn func(int)) {
	node := root
	labels := reverseLabels(d.domain)
	for i, label := range labels {
		next := node.children[label]
		if next == nil {
			return
		}
		node = next
		for _, r := range node.domainRules {
			fn(r)
		}
		if i == len(labels)-1 && d.kind == domainFull {
			for _, r := range node.fullRules {
				fn(r)
			}
		}
	}
}

func reverseLabels(domain string) []string {
	parts := strings.Split(domain, ".")
	for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
		parts[i], parts[j] = parts[j], parts[i]
	}
	return parts
}

type ipPrefixIndex struct {
	v4     map[netip.Prefix][]int
	v6     map[netip.Prefix][]int
	v4Lens []int
	v6Lens []int
	v4Seen [33]bool
	v6Seen [129]bool
}

func (idx *ipPrefixIndex) add(p netip.Prefix, ruleIdx int) {
	bits := p.Bits()
	if p.Addr().Is4() {
		if !idx.v4Seen[bits] {
			idx.v4Seen[bits] = true
			idx.v4Lens = append(idx.v4Lens, bits)
		}
		idx.v4[p] = appendUniqueRule(idx.v4[p], ruleIdx)
		return
	}
	if !idx.v6Seen[bits] {
		idx.v6Seen[bits] = true
		idx.v6Lens = append(idx.v6Lens, bits)
	}
	idx.v6[p] = appendUniqueRule(idx.v6[p], ruleIdx)
}

func (idx *ipPrefixIndex) visitCovering(p netip.Prefix, fn func(int)) {
	addr := p.Addr()
	bits := p.Bits()
	if addr.Is4() {
		for _, length := range idx.v4Lens {
			if length > bits {
				continue
			}
			for _, r := range idx.v4[netip.PrefixFrom(addr, length).Masked()] {
				fn(r)
			}
		}
		return
	}
	for _, length := range idx.v6Lens {
		if length > bits {
			continue
		}
		for _, r := range idx.v6[netip.PrefixFrom(addr, length).Masked()] {
			fn(r)
		}
	}
}

func appendUniqueRule(rules []int, ruleIdx int) []int {
	if len(rules) > 0 && rules[len(rules)-1] == ruleIdx {
		return rules
	}
	return append(rules, ruleIdx)
}
