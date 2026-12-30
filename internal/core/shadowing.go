package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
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

// ShadowingFinding reports an earlier broader rule shadowing a later rule or
// an individual item (set, list, domain, or IP) inside a later rule.
// Messages never expose credentials, node tags, server IDs, or probe URLs.
type ShadowingFinding struct {
	Severity       string `json:"severity"`
	Scope          string `json:"scope,omitempty"`
	RuleIndex      int    `json:"ruleIndex"`
	RuleName       string `json:"ruleName,omitempty"`
	ShadowedBy     int    `json:"shadowedBy"`
	ShadowedByName string `json:"shadowedByName,omitempty"`
	Item           string `json:"item,omitempty"`
	ItemKind       string `json:"itemKind,omitempty"`
	OverlapPct     int    `json:"overlapPct"`
	OverlapCount   int    `json:"overlapCount,omitempty"`
	TotalCount     int    `json:"totalCount,omitempty"`
	SafeToMove     bool   `json:"safeToMove"`
	Message        string `json:"message"`
}

// ReadShadowingDraft leniently parses a draft JSON configuration for read-only
// shadowing analysis without rejecting incomplete rules, missing server refs,
// or unknown draft fields.
func ReadShadowingDraft(r io.Reader) (Config, error) {
	var c Config
	body, err := io.ReadAll(io.LimitReader(r, maxSubscription+1))
	if err != nil || len(body) > maxSubscription {
		return c, fmt.Errorf("configuration exceeds 4 MiB or cannot be read")
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return c, fmt.Errorf("expected a JSON configuration object")
	}
	var raw struct {
		Rules []Rule     `json:"rules"`
		Lists []RuleList `json:"lists"`
	}
	d := json.NewDecoder(bytes.NewReader(body))
	if err := d.Decode(&raw); err != nil {
		return c, fmt.Errorf("invalid JSON configuration")
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return c, fmt.Errorf("expected exactly one JSON object")
	}
	if len(raw.Rules) > 1024 || len(raw.Lists) > MaxRuleLists {
		return c, fmt.Errorf("at most 1024 rules and %d lists are supported", MaxRuleLists)
	}
	for i := range raw.Rules {
		rl := &raw.Rules[i]
		if len(rl.Domains)+len(rl.IPs) > 16384 || len(rl.Sets) > 64 || len(rl.Lists) > MaxRuleLists || len(rl.Ports) > 64 || len(rl.ZapretL7) > 16 {
			return c, fmt.Errorf("rule %d exceeds maximum entry count", i+1)
		}
		rl.Name = sanitizeRuleName(rl.Name)
		if rl.Network != "" {
			if norm, err := normalizeNetworkSpec(rl.Network); err == nil {
				rl.Network = norm
			}
		}
		if len(rl.Ports) > 0 {
			if norm, err := normalizePorts(rl.Ports); err == nil {
				rl.Ports = norm
			}
		}
		if len(rl.ZapretL7) > 0 {
			if norm, err := normalizeZapretL7(rl.ZapretL7); err == nil {
				rl.ZapretL7 = norm
			}
		}
	}
	c.Rules = raw.Rules
	c.Lists = raw.Lists
	return c, nil
}

func sanitizeRuleName(name string) string {
	s := strings.TrimSpace(name)
	if s == "" {
		return ""
	}
	if strings.IndexFunc(s, unicode.IsControl) >= 0 {
		var b strings.Builder
		b.Grow(len(s))
		for _, r := range s {
			if !unicode.IsControl(r) {
				b.WriteRune(r)
			}
		}
		s = strings.TrimSpace(b.String())
	}
	if utf8.RuneCountInString(s) > 80 {
		runes := []rune(s)
		s = string(runes[:80])
	}
	return s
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
// rules or individual items (asymmetric: narrower above broader is treated as
// an intentional exception and produces no finding). Evaluation uses the
// effective compiled order (including fence-based proxy-before-IP hoisting).
// Missing or unreadable geodata or rule lists are handled gracefully.
func AnalyzeRuleShadowing(c Config, geoPath string) []ShadowingFinding {
	return AnalyzeRuleShadowingWithAssets(c, geoPath, defaultListsPathForGeo(geoPath))
}

// AnalyzeRuleShadowingWithAssets checks c.Rules using both geodata and remote
// rule list files under listsPath. Missing or unreadable assets fall back
// gracefully (skipping set expansion and using exact list-name matching).
func AnalyzeRuleShadowingWithAssets(c Config, geoPath, listsPath string) []ShadowingFinding {
	var db *GeoDatabase
	for _, r := range c.Rules {
		if len(r.Active().Sets) > 0 {
			if opened, err := OpenGeoDatabase(geoPath); err == nil {
				db = opened
			}
			break
		}
	}
	return analyzeRuleShadowingWithAssets(c, db, listsPath, nil)
}

// AnalyzeRuleShadowingWithDB runs shadowing diagnostics using an already-opened
// GeoDatabase (which may be nil to skip set expansion) without reading list files.
func AnalyzeRuleShadowingWithDB(c Config, db *GeoDatabase) []ShadowingFinding {
	return analyzeRuleShadowingWithAssets(c, db, "", nil)
}

type shadowSlot struct {
	ruleIdx  int
	emitD    bool
	emitI    bool
	isPureL4 bool
}

func buildShadowSlots(activeRules []Rule, ruleTargets []compiledTargets) ([]shadowSlot, []bool, []string) {
	n := len(activeRules)
	pureL4 := make([]bool, n)
	inlineNetworks := make([]string, n)
	type entryMeta struct {
		ruleIdx int
		action  string
		hasD    bool
		hasI    bool
		pureL4  bool
	}
	entries := make([]entryMeta, 0, n)
	for i := 0; i < n; i++ {
		r := activeRules[i]
		t := ruleTargets[i]
		hasD := len(t.domains) > 0 || len(t.opaqueD) > 0
		hasI := len(t.ips) > 0 || len(t.opaqueI) > 0
		effNet, skipInline, isL4 := resolveInlineZapretL7(r, hasD, hasI)
		inlineNetworks[i] = effNet
		pureL4[i] = isL4
		if skipInline || (!hasD && !hasI && !isL4) {
			continue
		}
		entries = append(entries, entryMeta{
			ruleIdx: i,
			action:  r.Action,
			hasD:    hasD,
			hasI:    hasI,
			pureL4:  isL4,
		})
	}

	slots := make([]shadowSlot, 0, len(entries))
	flushSegment := func(seg []entryMeta) {
		firstIP := -1
		lastProxyDomainAfterIP := -1
		for i, e := range seg {
			if firstIP == -1 && e.hasI {
				firstIP = i
			}
			if firstIP >= 0 && e.action == "proxy" && e.hasD {
				lastProxyDomainAfterIP = i
			}
		}
		if lastProxyDomainAfterIP < 0 {
			for _, e := range seg {
				slots = append(slots, shadowSlot{ruleIdx: e.ruleIdx, emitD: e.hasD, emitI: e.hasI})
			}
			return
		}
		var hoistedD, deferredI, trailing []shadowSlot
		for i, e := range seg {
			if i < firstIP {
				slots = append(slots, shadowSlot{ruleIdx: e.ruleIdx, emitD: e.hasD, emitI: e.hasI})
				continue
			}
			if i > lastProxyDomainAfterIP {
				trailing = append(trailing, shadowSlot{ruleIdx: e.ruleIdx, emitD: e.hasD, emitI: e.hasI})
				continue
			}
			if e.hasD {
				hoistedD = append(hoistedD, shadowSlot{ruleIdx: e.ruleIdx, emitD: true})
			}
			if e.hasI {
				deferredI = append(deferredI, shadowSlot{ruleIdx: e.ruleIdx, emitI: true})
			}
		}
		slots = append(slots, hoistedD...)
		slots = append(slots, deferredI...)
		slots = append(slots, trailing...)
	}

	var segment []entryMeta
	for _, e := range entries {
		if e.pureL4 {
			flushSegment(segment)
			segment = nil
			slots = append(slots, shadowSlot{ruleIdx: e.ruleIdx, isPureL4: true})
			continue
		}
		segment = append(segment, e)
	}
	flushSegment(segment)
	return slots, pureL4, inlineNetworks
}

func analyzeRuleShadowingWithTransports(c Config, db *GeoDatabase, transports []RuleTransport) []ShadowingFinding {
	return analyzeRuleShadowingWithAssets(c, db, "", transports)
}

func analyzeRuleShadowingWithAssets(c Config, db *GeoDatabase, listsPath string, transports []RuleTransport) []ShadowingFinding {
	n := len(c.Rules)
	if n < 2 {
		return nil
	}
	listKinds := make(map[string]string, len(c.Lists))
	for _, l := range c.Lists {
		listKinds[l.Name] = l.Kind
	}
	expand := compileExpander(db, c.Rules)
	var expandList func(string) ([]string, []string, error)
	if listsPath != "" && len(c.Lists) > 0 {
		expandList = compileListExpander(c.Lists, listsPath, c.Rules)
	}
	activeRules := make([]Rule, n)
	ruleTargets := make([]compiledTargets, n)
	ruleItems := make([][]compiledItem, n)
	for i := range c.Rules {
		r := c.Rules[i].Active()
		r.Name = sanitizeRuleName(r.Name)
		if r.Network != "" {
			if norm, err := normalizeNetworkSpec(r.Network); err == nil {
				r.Network = norm
			}
		}
		if len(r.Ports) > 0 {
			if norm, err := normalizePorts(r.Ports); err == nil {
				r.Ports = norm
			}
		}
		if len(r.ZapretL7) > 0 {
			if norm, err := normalizeZapretL7(r.ZapretL7); err == nil {
				r.ZapretL7 = norm
			}
		}
		activeRules[i] = r
		ruleTargets[i], ruleItems[i] = collectRuleTargetsAndItems(r, expand, expandList, listKinds)
	}

	slots, pureL4, inlineNetworks := buildShadowSlots(activeRules, ruleTargets)

	transportOf := func(i int) RuleTransport {
		var tr RuleTransport
		if transports != nil {
			if i >= 0 && i < len(transports) {
				tr = transports[i]
			}
		} else if i >= 0 && i < len(activeRules) {
			tr = RuleTransport{
				Network: activeRules[i].Network,
				Ports:   strings.Join(activeRules[i].Ports, ","),
			}
		}
		if i >= 0 && i < len(inlineNetworks) && pureL4[i] {
			tr.Network = inlineNetworks[i]
		}
		return tr
	}

	domTrie := &domainTrieNode{}
	ips := &ipPrefixIndex{
		v4: make(map[netip.Prefix][]int),
		v6: make(map[netip.Prefix][]int),
	}
	opaque := make(map[string][]int)

	seenStamp := make([]int, n)
	stamp := 0

	// Per-rule and per-item hits accumulated across slots in compiled order.
	ruleHits := make([]map[int]int, n)
	itemHits := make([][]map[int]int, n)
	pureL4Coverer := make([]int, n)
	for i := 0; i < n; i++ {
		itemHits[i] = make([]map[int]int, len(ruleItems[i]))
		pureL4Coverer[i] = -1
	}
	// Track domain/IP/L4 precedence separately in effective compiled order.
	dOrder := make([]int, n)
	iOrder := make([]int, n)
	l4Order := make([]int, n)
	for idx := range dOrder {
		dOrder[idx] = -1
		iOrder[idx] = -1
		l4Order[idx] = -1
	}
	pos := 0
	for _, s := range slots {
		if s.isPureL4 && l4Order[s.ruleIdx] == -1 {
			l4Order[s.ruleIdx] = pos
		}
		if s.emitD && dOrder[s.ruleIdx] == -1 {
			dOrder[s.ruleIdx] = pos
		}
		if s.emitI && iOrder[s.ruleIdx] == -1 {
			iOrder[s.ruleIdx] = pos
		}
		pos++
	}

	// Helper: track covering hits for a slice of targets within a single slot.
	checkDomain := func(d parsedDomain, into map[int]int) {
		stamp++
		domTrie.visitCovering(d, func(earlier int) {
			if seenStamp[earlier] != stamp {
				seenStamp[earlier] = stamp
				into[earlier]++
			}
		})
	}
	checkIP := func(p netip.Prefix, into map[int]int) {
		stamp++
		ips.visitCovering(p, func(earlier int) {
			if seenStamp[earlier] != stamp {
				seenStamp[earlier] = stamp
				into[earlier]++
			}
		})
	}
	checkOpaque := func(o string, into map[int]int) {
		stamp++
		for _, earlier := range opaque[o] {
			if seenStamp[earlier] != stamp {
				seenStamp[earlier] = stamp
				into[earlier]++
			}
		}
	}

	// Track deduplicated rule-level hits per slot using seen sets for rule targets.
	var seenPureL4 []int
	for _, s := range slots {
		i := s.ruleIdx
		if pureL4Coverer[i] == -1 {
			ti := transportOf(i)
			for _, earlier := range seenPureL4 {
				if TransportCovers(transportOf(earlier), ti) {
					pureL4Coverer[i] = earlier
					break
				}
			}
		}
		if s.isPureL4 {
			seenPureL4 = append(seenPureL4, i)
			continue
		}
		items := ruleItems[i]
		// Per-item checks for targets emitted in this slot.
		for itIdx, it := range items {
			if it.total() == 0 || it.partial {
				continue
			}
			m := itemHits[i][itIdx]
			ensureMap := func() map[int]int {
				if m == nil {
					m = make(map[int]int, 4)
					itemHits[i][itIdx] = m
				}
				return m
			}
			if s.emitD {
				for _, d := range it.domains {
					checkDomain(d, ensureMap())
				}
				for _, o := range it.opaqueD {
					checkOpaque(o, ensureMap())
				}
			}
			if s.emitI {
				for _, p := range it.ips {
					checkIP(p, ensureMap())
				}
				for _, o := range it.opaqueI {
					checkOpaque(o, ensureMap())
				}
			}
		}

		// Rule-level checks for targets emitted in this slot.
		t := ruleTargets[i]
		if t.count() > 0 && !t.partial {
			rm := ruleHits[i]
			if rm == nil {
				rm = make(map[int]int, 4)
				ruleHits[i] = rm
			}
			if s.emitD {
				for _, d := range t.domains {
					checkDomain(d, rm)
				}
				for _, o := range t.opaqueD {
					checkOpaque(o, rm)
				}
			}
			if s.emitI {
				for _, p := range t.ips {
					checkIP(p, rm)
				}
				for _, o := range t.opaqueI {
					checkOpaque(o, rm)
				}
			}
		}

		// Insert this slot's targets for subsequent slots only.
		if s.emitD {
			for _, d := range t.domains {
				domTrie.insert(d, i)
			}
			for _, o := range t.opaqueD {
				opaque[o] = appendUniqueRule(opaque[o], i)
			}
		}
		if s.emitI {
			for _, p := range t.ips {
				ips.add(p, i)
			}
			for _, o := range t.opaqueI {
				opaque[o] = appendUniqueRule(opaque[o], i)
			}
		}
	}

	// Cache single-rule covering indexes lazily when computing safeToMove.
	moveIndexCache := make(map[int]*singleRuleIndex)
	isSafe := func(laterIdx, earlierIdx int) bool {
		if laterIdx <= earlierIdx {
			return false
		}
		if sameRuleOutcome(activeRules[earlierIdx], activeRules[laterIdx]) {
			return false
		}
		for k := earlierIdx; k < laterIdx; k++ {
			if pureL4[k] {
				return false
			}
		}
		laterTargets := ruleTargets[laterIdx]
		if laterTargets.count() == 0 || laterTargets.partial {
			return true
		}
		laterTransport := transportOf(laterIdx)
		var idx *singleRuleIndex
		for k := earlierIdx; k < laterIdx; k++ {
			if sameRuleOutcome(activeRules[laterIdx], activeRules[k]) {
				continue
			}
			if !TransportCovers(laterTransport, transportOf(k)) {
				continue
			}
			kt := ruleTargets[k]
			if kt.count() == 0 || kt.partial {
				continue
			}
			if idx == nil {
				var ok bool
				idx, ok = moveIndexCache[laterIdx]
				if !ok {
					idx = buildSingleRuleIndex(laterTargets)
					moveIndexCache[laterIdx] = idx
				}
			}
			if idx.coversRule(kt) {
				return false
			}
		}
		return true
	}

	earlierPrecedence := func(earlier, later int) int {
		if l4Order[earlier] >= 0 {
			return l4Order[earlier]
		}
		best := n * 4
		if dOrder[earlier] >= 0 && dOrder[later] >= 0 && dOrder[earlier] < dOrder[later] {
			best = dOrder[earlier]
		}
		if iOrder[earlier] >= 0 && iOrder[later] >= 0 && iOrder[earlier] < iOrder[later] && iOrder[earlier] < best {
			best = iOrder[earlier]
		}
		if best == n*4 {
			return earlier
		}
		return best
	}

	sortedCandidates := func(hits map[int]int, later int) []int {
		if len(hits) == 0 {
			return nil
		}
		cands := make([]int, 0, len(hits))
		for earlier := range hits {
			if earlier != later {
				cands = append(cands, earlier)
			}
		}
		sort.Slice(cands, func(a, b int) bool {
			pa, pb := earlierPrecedence(cands[a], later), earlierPrecedence(cands[b], later)
			if pa != pb {
				return pa < pb
			}
			return cands[a] < cands[b]
		})
		return cands
	}

	var findings []ShadowingFinding
	for i := 0; i < n && len(findings) < MaxShadowingFindings; i++ {
		tb := transportOf(i)
		ruleShadowedBy := -1

		// 1) Rule-level shadowing (preserves existing behavior + enriches fields).
		t := ruleTargets[i]
		total := t.count()
		bestEarlier := -1
		bestOverlap := 0
		bestPct := 0
		if total > 0 && !t.partial && len(ruleHits[i]) > 0 {
			for _, earlier := range sortedCandidates(ruleHits[i], i) {
				overlap := ruleHits[i][earlier]
				if overlap*100 < total*shadowOverlapPercent {
					continue
				}
				if !TransportCovers(transportOf(earlier), tb) {
					continue
				}
				bestEarlier = earlier
				bestOverlap = overlap
				bestPct = (overlap * 100) / total
				break
			}
		}
		if l4Earlier := pureL4Coverer[i]; l4Earlier >= 0 {
			if bestEarlier < 0 || earlierPrecedence(l4Earlier, i) < earlierPrecedence(bestEarlier, i) {
				bestEarlier = l4Earlier
				if !t.partial {
					bestOverlap = total
				} else {
					bestOverlap = 0
				}
				bestPct = 100
			}
		}
		if bestEarlier >= 0 {
			safe := isSafe(i, bestEarlier)
			overlapTotal := total
			if bestEarlier == pureL4Coverer[i] && t.partial {
				overlapTotal = 0
			}
			findings = append(findings, buildShadowingFinding(bestEarlier, activeRules[bestEarlier], i, activeRules[i], bestOverlap, overlapTotal, bestPct, safe))
			ruleShadowedBy = bestEarlier
		}

		// 2) Per-item shadowing (catches shadowed sets/lists/domains/IPs inside large rules).
		for itIdx, it := range ruleItems[i] {
			if len(findings) >= MaxShadowingFindings {
				break
			}
			itTotal := it.total()
			hits := itemHits[i][itIdx]
			if itTotal == 0 || it.partial || len(hits) == 0 {
				continue
			}
			for _, earlier := range sortedCandidates(hits, i) {
				if earlier == ruleShadowedBy {
					// Already reported at rule level for the same rule pair.
					continue
				}
				if l4Earlier := pureL4Coverer[i]; l4Earlier >= 0 && earlierPrecedence(l4Earlier, i) < earlierPrecedence(earlier, i) {
					// Already 100% shadowed by an earlier pure-L4 catch-all before this candidate is reached.
					continue
				}
				if sameRuleOutcome(activeRules[earlier], activeRules[i]) {
					// Suppress per-item noise when action and target match identically.
					continue
				}
				overlap := hits[earlier]
				if overlap*100 < itTotal*shadowOverlapPercent {
					continue
				}
				if !TransportCovers(transportOf(earlier), tb) {
					continue
				}
				pct := (overlap * 100) / itTotal
				safe := isSafe(i, earlier)
				findings = append(findings, buildItemShadowingFinding(earlier, activeRules[earlier], i, activeRules[i], it.label, it.kind, overlap, itTotal, pct, safe))
				break
			}
		}
	}
	return findings
}

func formatRuleLabel(idx int, r Rule) string {
	action := safeActionLabel(r.Action)
	if r.Name != "" {
		return fmt.Sprintf("Rule %d (%s, %s)", idx+1, r.Name, action)
	}
	return fmt.Sprintf("Rule %d (%s)", idx+1, action)
}

func buildShadowingFinding(earlierIdx int, earlier Rule, laterIdx int, later Rule, overlap, total, pct int, safe bool) ShadowingFinding {
	same := sameRuleOutcome(earlier, later)
	severity := "warning"
	msg := ""
	laterLabel := formatRuleLabel(laterIdx, later)
	earlierLabel := formatRuleLabel(earlierIdx, earlier)
	if same {
		severity = "info"
		safe = false
		msg = fmt.Sprintf("%s is redundant with earlier %s (%d%% overlap).",
			laterLabel, earlierLabel, pct)
	} else if earlier.Action == "proxy" && later.Action == "proxy" {
		if safe {
			msg = fmt.Sprintf("%s is shadowed by earlier %s with a different server selection (%d%% overlap); move Rule %d above Rule %d or remove the overlap.",
				laterLabel, earlierLabel, pct, laterIdx+1, earlierIdx+1)
		} else {
			msg = fmt.Sprintf("%s is shadowed by earlier %s with a different server selection (%d%% overlap); review rule order before moving.",
				laterLabel, earlierLabel, pct)
		}
	} else {
		if safe {
			msg = fmt.Sprintf("%s is shadowed by earlier %s (%d%% overlap); move Rule %d above Rule %d or remove the overlap.",
				laterLabel, earlierLabel, pct, laterIdx+1, earlierIdx+1)
		} else {
			msg = fmt.Sprintf("%s is shadowed by earlier %s (%d%% overlap); review rule order before moving.",
				laterLabel, earlierLabel, pct)
		}
	}
	return ShadowingFinding{
		Severity:       severity,
		Scope:          "rule",
		RuleIndex:      laterIdx,
		RuleName:       later.Name,
		ShadowedBy:     earlierIdx,
		ShadowedByName: earlier.Name,
		OverlapPct:     pct,
		OverlapCount:   overlap,
		TotalCount:     total,
		SafeToMove:     safe,
		Message:        msg,
	}
}

func buildItemShadowingFinding(earlierIdx int, earlier Rule, laterIdx int, later Rule, item, itemKind string, overlap, total, pct int, safe bool) ShadowingFinding {
	laterLabel := formatRuleLabel(laterIdx, later)
	earlierLabel := formatRuleLabel(earlierIdx, earlier)
	countText := fmt.Sprintf("%d%% overlap", pct)
	if total > 1 {
		countText = fmt.Sprintf("%d%% overlap, %d/%d entries", pct, overlap, total)
	}
	suffix := "review rule order before moving."
	if safe {
		suffix = fmt.Sprintf("move Rule %d above Rule %d or remove the overlap.", laterIdx+1, earlierIdx+1)
	}
	msg := ""
	if earlier.Action == "proxy" && later.Action == "proxy" {
		msg = fmt.Sprintf("%s: %q is shadowed by earlier %s with a different server selection (%s); %s",
			laterLabel, item, earlierLabel, countText, suffix)
	} else {
		msg = fmt.Sprintf("%s: %q is shadowed by earlier %s (%s); %s",
			laterLabel, item, earlierLabel, countText, suffix)
	}
	return ShadowingFinding{
		Severity:       "warning",
		Scope:          "item",
		RuleIndex:      laterIdx,
		RuleName:       later.Name,
		ShadowedBy:     earlierIdx,
		ShadowedByName: earlier.Name,
		Item:           item,
		ItemKind:       itemKind,
		OverlapPct:     pct,
		OverlapCount:   overlap,
		TotalCount:     total,
		SafeToMove:     safe,
		Message:        msg,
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
	opaqueD []string
	opaqueI []string
	partial bool
}

func (t compiledTargets) count() int {
	return len(t.domains) + len(t.ips) + len(t.opaqueD) + len(t.opaqueI)
}

type compiledItem struct {
	kind    string
	label   string
	domains []parsedDomain
	ips     []netip.Prefix
	opaqueD []string
	opaqueI []string
	partial bool
}

func (it compiledItem) total() int {
	return len(it.domains) + len(it.ips) + len(it.opaqueD) + len(it.opaqueI)
}

func collectRuleTargetsAndItems(r Rule, expand, expandList func(string) ([]string, []string, error), listKinds map[string]string) (compiledTargets, []compiledItem) {
	var out compiledTargets
	var items []compiledItem
	seenDomains := make(map[parsedDomain]struct{}, len(r.Domains))
	seenIPs := make(map[netip.Prefix]struct{}, len(r.IPs))
	var seenOpaqueD, seenOpaqueI map[string]struct{}

	addRuleDomain := func(d parsedDomain) {
		if _, ok := seenDomains[d]; ok {
			return
		}
		seenDomains[d] = struct{}{}
		out.domains = append(out.domains, d)
	}
	addRuleIP := func(p netip.Prefix) {
		if _, ok := seenIPs[p]; ok {
			return
		}
		seenIPs[p] = struct{}{}
		out.ips = append(out.ips, p)
	}
	addRuleOpaqueD := func(raw string) {
		if seenOpaqueD == nil {
			seenOpaqueD = make(map[string]struct{})
		}
		if _, dup := seenOpaqueD[raw]; dup {
			return
		}
		seenOpaqueD[raw] = struct{}{}
		out.opaqueD = append(out.opaqueD, raw)
	}
	addRuleOpaqueI := func(raw string) {
		if seenOpaqueI == nil {
			seenOpaqueI = make(map[string]struct{})
		}
		if _, dup := seenOpaqueI[raw]; dup {
			return
		}
		seenOpaqueI[raw] = struct{}{}
		out.opaqueI = append(out.opaqueI, raw)
	}

	for _, raw := range r.Sets {
		label := strings.ToLower(strings.TrimSpace(raw))
		if label == "" {
			out.partial = true
			continue
		}
		it := compiledItem{kind: "set", label: label}
		domains, ips, err := expand(label)
		if err != nil {
			// Rule-level analysis stays conservative on unexpanded sets.
			out.partial = true
			// Exact set-name matching still catches duplicate sets when geodata is missing.
			key := "set:" + label
			it.opaqueD = []string{key}
			addRuleOpaqueD(key)
			items = append(items, it)
			continue
		}
		itSeenD := make(map[parsedDomain]struct{}, len(domains))
		itSeenI := make(map[netip.Prefix]struct{}, len(ips))
		var itSeenO map[string]struct{}
		for _, entry := range domains {
			switch {
			case strings.HasPrefix(entry, "full:"), strings.HasPrefix(entry, "domain:"):
				if d, ok := parseRuleDomain(entry); ok {
					addRuleDomain(d)
					if _, dup := itSeenD[d]; !dup {
						itSeenD[d] = struct{}{}
						it.domains = append(it.domains, d)
					}
					continue
				}
			}
			addRuleOpaqueD(entry)
			if itSeenO == nil {
				itSeenO = make(map[string]struct{})
			}
			if _, dup := itSeenO[entry]; !dup {
				itSeenO[entry] = struct{}{}
				it.opaqueD = append(it.opaqueD, entry)
			}
		}
		for _, rawIP := range ips {
			p, ok := parseRulePrefix(rawIP)
			if !ok {
				out.partial = true
				it.partial = true
				continue
			}
			addRuleIP(p)
			if _, dup := itSeenI[p]; !dup {
				itSeenI[p] = struct{}{}
				it.ips = append(it.ips, p)
			}
		}
		items = append(items, it)
	}

	for _, raw := range r.Lists {
		name := strings.TrimSpace(raw)
		if name == "" {
			out.partial = true
			continue
		}
		it := compiledItem{kind: "list", label: name}
		expanded := false
		if expandList != nil {
			if domains, ips, err := expandList(name); err == nil {
				expanded = true
				itSeenD := make(map[parsedDomain]struct{}, len(domains))
				itSeenI := make(map[netip.Prefix]struct{}, len(ips))
				var itSeenO map[string]struct{}
				for _, entry := range domains {
					if d, ok := parseRuleDomain(entry); ok {
						addRuleDomain(d)
						if _, dup := itSeenD[d]; !dup {
							itSeenD[d] = struct{}{}
							it.domains = append(it.domains, d)
						}
						continue
					}
					addRuleOpaqueD(entry)
					if itSeenO == nil {
						itSeenO = make(map[string]struct{})
					}
					if _, dup := itSeenO[entry]; !dup {
						itSeenO[entry] = struct{}{}
						it.opaqueD = append(it.opaqueD, entry)
					}
				}
				for _, rawIP := range ips {
					p, ok := parseRulePrefix(rawIP)
					if !ok {
						out.partial = true
						it.partial = true
						continue
					}
					addRuleIP(p)
					if _, dup := itSeenI[p]; !dup {
						itSeenI[p] = struct{}{}
						it.ips = append(it.ips, p)
					}
				}
				items = append(items, it)
			}
		}
		if !expanded {
			out.partial = true
			key := "list:" + strings.ToLower(name)
			if listKinds[name] == "ips" {
				it.opaqueI = []string{key}
				addRuleOpaqueI(key)
			} else {
				it.opaqueD = []string{key}
				addRuleOpaqueD(key)
			}
			items = append(items, it)
		}
	}

	for _, raw := range r.Domains {
		label := strings.TrimSpace(raw)
		if d, ok := parseRuleDomain(label); ok {
			addRuleDomain(d)
			items = append(items, compiledItem{kind: "domain", label: label, domains: []parsedDomain{d}})
		} else {
			out.partial = true
		}
	}

	for _, raw := range r.IPs {
		label := strings.TrimSpace(raw)
		p, ok := parseRulePrefix(label)
		if !ok {
			out.partial = true
			continue
		}
		addRuleIP(p)
		items = append(items, compiledItem{kind: "ip", label: label, ips: []netip.Prefix{p}})
	}

	return out, items
}

type singleRuleIndex struct {
	domTrie *domainTrieNode
	ips     *ipPrefixIndex
	opaqueD map[string]struct{}
	opaqueI map[string]struct{}
}

func buildSingleRuleIndex(t compiledTargets) *singleRuleIndex {
	idx := &singleRuleIndex{
		domTrie: &domainTrieNode{},
		ips: &ipPrefixIndex{
			v4: make(map[netip.Prefix][]int),
			v6: make(map[netip.Prefix][]int),
		},
	}
	for _, d := range t.domains {
		idx.domTrie.insert(d, 0)
	}
	for _, p := range t.ips {
		idx.ips.add(p, 0)
	}
	if len(t.opaqueD) > 0 {
		idx.opaqueD = make(map[string]struct{}, len(t.opaqueD))
		for _, o := range t.opaqueD {
			idx.opaqueD[o] = struct{}{}
		}
	}
	if len(t.opaqueI) > 0 {
		idx.opaqueI = make(map[string]struct{}, len(t.opaqueI))
		for _, o := range t.opaqueI {
			idx.opaqueI[o] = struct{}{}
		}
	}
	return idx
}

func (idx *singleRuleIndex) coversRule(other compiledTargets) bool {
	total := other.count()
	if total == 0 {
		return false
	}
	overlap := 0
	for _, d := range other.domains {
		hit := false
		idx.domTrie.visitCovering(d, func(int) { hit = true })
		if hit {
			overlap++
		}
	}
	for _, p := range other.ips {
		hit := false
		idx.ips.visitCovering(p, func(int) { hit = true })
		if hit {
			overlap++
		}
	}
	for _, o := range other.opaqueD {
		if _, ok := idx.opaqueD[o]; ok {
			overlap++
		}
	}
	for _, o := range other.opaqueI {
		if _, ok := idx.opaqueI[o]; ok {
			overlap++
		}
	}
	return overlap*100 >= total*shadowOverlapPercent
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
