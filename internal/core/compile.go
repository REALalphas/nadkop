package core

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

type Artifacts struct {
	Xray    []byte
	Hosts   []byte
	Zapret  []byte
	NFT     []byte
	ICMP    []byte
	IPs     []byte
	Health  []byte
	Input   []byte
	Runtime []byte
}

func (a Artifacts) Files() map[string][]byte {
	var restore []byte
	if len(a.NFT) > 0 {
		restore = append([]byte("add table inet nadkop\nflush table inet nadkop\n"), a.NFT...)
	}
	return map[string][]byte{"xray.json": a.Xray, "zapret-hosts.txt": a.Hosts, "zapret-ips.txt": a.IPs, "icmp-dgram": a.ICMP, "nfqws-args.json": a.Zapret, "rules.nft": a.NFT, "health.json": a.Health, "input.nft": a.Input, "runtime.json": a.Runtime, "restore.nft": restore}
}

func Compile(c Config, nodes []Node) (Artifacts, error) {
	return CompileWithAssets(c, nodes, GeoDataPath, ListsDataPath)
}

func CompileWithGeo(c Config, nodes []Node, geoPath string) (Artifacts, error) {
	return CompileWithAssets(c, nodes, geoPath, defaultListsPathForGeo(geoPath))
}

type compiledRuleMeta struct {
	ruleIndex int // -1 for internal, system, or default rules
	ruleName  string
	action    string // "direct", "block", "proxy", "zapret", or "" for internal
	kind      string // "internal", "blockEncryptedDNS", "blockEncryptedDNSIP", "killSwitchFakeDNS", "domain", "ip", "l4"
	nodeRef   string
	key       string // "outboundTag" or "balancerTag"
	target    string
	hoisted   bool
	network   string
	port      string
	domains   []string
	ips       []string
}

type compiledRoutingPlan struct {
	rules                      []any
	ruleMeta                   []compiledRuleMeta
	trailingRules              []any
	trailingMeta               []compiledRuleMeta
	balancers                  []any
	monitor                    HealthManifest
	probeRefs                  []string
	hosts                      []string
	zapretIPs                  []string
	nfqwsArgs                  []string
	hasLegacyZapret            bool
	zapretEnabled              bool
	profilePorts               map[string][]string
	hasIPRules                 bool
	hasDomainRules             bool
	hasProxyOrBlockDomainRules bool
	routingMode                string
	ipOnDemandRisk             *IPOnDemandRisk
	hasZapret                  bool
}

type refResolver func(r Rule, ruleIndex int) (key, target, nodeRef string, err error)

func compileRoutingPlan(c Config, geoPath, listsPath string, resolve refResolver, allowMissingAssets bool) (compiledRoutingPlan, error) {
	c = c.Active()
	var plan compiledRoutingPlan
	plan.profilePorts = map[string][]string{}
	for _, r := range c.Rules {
		plan.hasZapret = plan.hasZapret || r.Action == "zapret"
	}
	var db *GeoDatabase
	for _, r := range c.Rules {
		if len(r.Sets) > 0 {
			var err error
			db, err = OpenGeoDatabase(geoPath)
			if err != nil {
				if !allowMissingAssets {
					return plan, err
				}
				db = nil
			}
			break
		}
	}

	probeSet := map[string]bool{}
	for _, r := range c.Rules {
		if len(r.NodeRefs) > 1 {
			for _, ref := range r.NodeRefs {
				probeSet[ref] = true
			}
		}
	}
	for ref := range probeSet {
		plan.probeRefs = append(plan.probeRefs, ref)
	}
	sort.Strings(plan.probeRefs)

	applyL4 := func(entry map[string]any, network, port string) {
		if network != "" {
			entry["network"] = network
		}
		if port != "" {
			entry["port"] = port
		}
	}

	type compiledEntry struct {
		ruleIndex int
		ruleName  string
		action    string
		nodeRef   string
		key       string
		target    string
		domains   []string
		ips       []string
		network   string
		port      string
		pureL4    bool
	}
	emitSplit := func(dst *[]any, dstMeta *[]compiledRuleMeta, e compiledEntry, emitD, emitI, hoistedD bool) {
		if emitD && len(e.domains) > 0 {
			rule := map[string]any{"type": "field", "domain": e.domains, e.key: e.target}
			applyL4(rule, e.network, e.port)
			*dst = append(*dst, rule)
			*dstMeta = append(*dstMeta, compiledRuleMeta{
				ruleIndex: e.ruleIndex,
				ruleName:  e.ruleName,
				action:    e.action,
				kind:      "domain",
				nodeRef:   e.nodeRef,
				key:       e.key,
				target:    e.target,
				hoisted:   hoistedD,
				network:   e.network,
				port:      e.port,
				domains:   e.domains,
			})
		}
		if emitI && len(e.ips) > 0 {
			rule := map[string]any{"type": "field", "ip": e.ips, e.key: e.target}
			applyL4(rule, e.network, e.port)
			*dst = append(*dst, rule)
			*dstMeta = append(*dstMeta, compiledRuleMeta{
				ruleIndex: e.ruleIndex,
				ruleName:  e.ruleName,
				action:    e.action,
				kind:      "ip",
				nodeRef:   e.nodeRef,
				key:       e.key,
				target:    e.target,
				network:   e.network,
				port:      e.port,
				ips:       e.ips,
			})
		}
	}
	emitPureL4 := func(dst *[]any, dstMeta *[]compiledRuleMeta, e compiledEntry) {
		rule := map[string]any{"type": "field", e.key: e.target}
		applyL4(rule, e.network, e.port)
		*dst = append(*dst, rule)
		*dstMeta = append(*dstMeta, compiledRuleMeta{
			ruleIndex: e.ruleIndex,
			ruleName:  e.ruleName,
			action:    e.action,
			kind:      "l4",
			nodeRef:   e.nodeRef,
			key:       e.key,
			target:    e.target,
			network:   e.network,
			port:      e.port,
		})
	}

	expand := compileExpander(db, c.Rules)
	udpDesyncArgs := c.ZapretUDPArgs
	if len(udpDesyncArgs) == 0 {
		udpDesyncArgs = defaultZapretUDPArgs()
	}
	tcpDesyncArgs := zapretNonFilterArgs(c.ZapretArgs)
	var l7Profiles, scopedL7Profiles, l4Profiles [][]string
	trailingAllTCP := false
	var trailingTCPPorts []string
	trailingAllUDP := false
	var trailingUDPPorts []string
	trailingRuleIdx := -2 // -2 = unset, >=0 = single source rule, -1 = multiple rules
	trailingRuleName := ""
	recordTrailingSource := func(idx int, name string) {
		if trailingRuleIdx == -2 {
			trailingRuleIdx = idx
			trailingRuleName = name
		} else if trailingRuleIdx != idx {
			trailingRuleIdx = -1
			trailingRuleName = ""
		}
	}
	entries := make([]compiledEntry, 0, len(c.Rules))
	listKinds := make(map[string]string, len(c.Lists))
	for _, list := range c.Lists {
		listKinds[list.Name] = list.Kind
	}
	expandList := compileListExpander(c.Lists, listsPath, c.Rules)
	for ruleIndex, r := range c.Rules {
		var domains, ips []string
		var unexpandedIP bool
		var err error
		if allowMissingAssets {
			domains, ips, unexpandedIP = ruleMatchesBestEffort(r, expand, expandList, listKinds)
		} else {
			domains, ips, err = ruleMatchesWithLists(r, expand, expandList)
			if err != nil {
				return plan, err
			}
		}
		hasNoMatchers := len(domains) == 0 && len(ips) == 0 && len(r.Domains) == 0 && len(r.IPs) == 0 && len(r.Sets) == 0 && len(r.Lists) == 0
		network := r.Network
		port := strings.Join(r.Ports, ",")
		skipInline := false
		if len(ips) > 0 {
			plan.hasIPRules = true
		}
		if len(domains) > 0 {
			plan.hasDomainRules = true
			if r.Action == "proxy" || r.Action == "block" {
				plan.hasProxyOrBlockDomainRules = true
			}
		}
		key, target, nodeRef, err := resolve(r, ruleIndex)
		if err != nil {
			return plan, err
		}
		if r.Action == "proxy" && len(r.NodeRefs) > 1 {
			group := HealthGroup{Tag: target, Mode: "priority", URL: DefaultProbeURL}
			if r.Selection != nil {
				group.Mode = r.Selection.Mode
				if group.Mode == "url" && r.Selection.URL != "" {
					group.URL = r.Selection.URL
				}
			}
			plan.monitor.Groups = append(plan.monitor.Groups, group)
			plan.balancers = append(plan.balancers, map[string]any{"tag": group.Tag, "selector": []string{"__nadkop:block"}, "strategy": map[string]any{"type": "random"}})
		} else if r.Action == "zapret" {
			if !allowMissingAssets {
				if err := validateDomainlessZapretDefault(c.Default, ruleIndex, r, len(ips)); err != nil {
					return plan, err
				}
			}
			target = "__nadkop:zapret"
			for _, d := range domains {
				switch {
				case strings.HasPrefix(d, "domain:"):
					plan.hosts = append(plan.hosts, strings.TrimPrefix(d, "domain:"))
				case strings.HasPrefix(d, "full:"):
					plan.hosts = append(plan.hosts, "^"+strings.TrimPrefix(d, "full:"))
				default:
					if !allowMissingAssets {
						return plan, fmt.Errorf("Rule %s: Zapret does not support regexp/keyword in the selected geosite; select Proxy/Direct/Block or a set without regexp", r.Name)
					}
				}
			}
			plan.zapretIPs = append(plan.zapretIPs, ips...)
			portList := port
			if portList == "" {
				portList = "1-65535"
			}
			allowTCP := r.Network == "" || strings.Contains(r.Network, "tcp")
			allowUDP := r.Network == "" || strings.Contains(r.Network, "udp")
			if len(r.ZapretL7) > 0 {
				dlTCP, dlUDP := domainlessL7Protocols(r.ZapretL7, r.Network)
				emitTrailingTCP := !unexpandedIP && len(ips) == 0 && len(dlTCP) > 0
				emitTrailingUDP := !unexpandedIP && len(ips) == 0 && len(dlUDP) > 0
				if allowMissingAssets && len(domains) == 0 && len(ips) == 0 && !hasNoMatchers && !emitTrailingTCP && !emitTrailingUDP {
					continue
				}
				var tcpDB, udpDB, tcpDL, udpDL []string
				hasUnknown := false
				for _, proto := range r.ZapretL7 {
					switch allowedZapretL7[proto] {
					case "tcp":
						if domainlessZapretL7[proto] {
							tcpDL = append(tcpDL, proto)
						} else {
							tcpDB = append(tcpDB, proto)
						}
					case "udp":
						if domainlessZapretL7[proto] {
							udpDL = append(udpDL, proto)
						} else {
							udpDB = append(udpDB, proto)
						}
					case "both":
						hasUnknown = true
					}
				}
				if allowMissingAssets && len(domains) == 0 && len(ips) == 0 && !hasNoMatchers {
					tcpDB = nil
					udpDB = nil
				}
				// Scope L7 profiles to match Xray routing:
				// - domain-only rules: --hostlist for domain-bearing L7, unscoped for domainless/unknown (paired with trailing fallback).
				// - IP-only rules: --ipset for all L7 protocols (no trailing fallback).
				// - mixed domain+IP rules: separate --hostlist (domain-bearing) and --ipset (all L7) profiles; never AND them in one profile or emit unscoped profiles.
				// - pure-L4 rules: unscoped.
				hasDomains := len(domains) > 0
				hasIPs := len(ips) > 0
				const (
					hostlistFlag = "--hostlist=/var/run/nadkop/current/zapret-hosts.txt"
					ipsetFlag    = "--ipset=/var/run/nadkop/current/zapret-ips.txt"
				)
				emitL7 := func(dst *[][]string, scopeFlag, protoFlag, filterPort string, protos, desync []string) {
					var prof []string
					if scopeFlag != "" {
						prof = append(prof, scopeFlag)
					}
					prof = append(prof, protoFlag+"="+filterPort, "--filter-l7="+strings.Join(protos, ","))
					prof = append(prof, desync...)
					*dst = append(*dst, prof)
				}
				emitScoped := func(protoFlag, filterPort string, dbProtos, dlProtos, desync []string) int {
					allDL := append([]string{}, dlProtos...)
					if hasUnknown {
						allDL = append(allDL, "unknown")
					}
					allProtos := append(append([]string{}, dbProtos...), allDL...)
					if len(allProtos) == 0 {
						return 0
					}
					count := 0
					switch {
					case hasDomains && hasIPs:
						if len(dbProtos) > 0 {
							emitL7(&scopedL7Profiles, hostlistFlag, protoFlag, filterPort, dbProtos, desync)
							count++
						}
						emitL7(&scopedL7Profiles, ipsetFlag, protoFlag, filterPort, allProtos, desync)
						count++
					case hasDomains:
						if len(allDL) > 0 {
							emitL7(&l7Profiles, "", protoFlag, filterPort, allDL, desync)
							count++
						}
						if len(dbProtos) > 0 {
							emitL7(&scopedL7Profiles, hostlistFlag, protoFlag, filterPort, dbProtos, desync)
							count++
						}
					case hasIPs:
						emitL7(&scopedL7Profiles, ipsetFlag, protoFlag, filterPort, allProtos, desync)
						count++
					default:
						emitL7(&l7Profiles, "", protoFlag, filterPort, allProtos, desync)
						count++
					}
					return count
				}
				emitted := 0
				if allowUDP && (len(udpDB) > 0 || len(udpDL) > 0 || hasUnknown) {
					if n := emitScoped("--filter-udp", portList, udpDB, udpDL, udpDesyncArgs); n > 0 {
						emitted += n
						plan.profilePorts["udp"] = append(plan.profilePorts["udp"], portList)
					}
				}
				if allowTCP && (len(tcpDB) > 0 || len(tcpDL) > 0 || hasUnknown) {
					if n := emitScoped("--filter-tcp", portList, tcpDB, tcpDL, tcpDesyncArgs); n > 0 {
						emitted += n
						plan.profilePorts["tcp"] = append(plan.profilePorts["tcp"], portList)
					}
				}
				if emitted == 0 && !allowMissingAssets {
					return plan, fmt.Errorf("Rule %s: selected Zapret L7 protocols do not match network %q", r.Name, r.Network)
				}
				if emitTrailingTCP {
					recordTrailingSource(ruleIndex, r.Name)
					if port == "" {
						trailingAllTCP = true
					} else {
						trailingTCPPorts = append(trailingTCPPorts, port)
					}
				}
				if emitTrailingUDP {
					recordTrailingSource(ruleIndex, r.Name)
					if port == "" {
						trailingAllUDP = true
					} else {
						trailingUDPPorts = append(trailingUDPPorts, port)
					}
				}
			} else if hasNoMatchers {
				if allowUDP {
					prof := []string{"--filter-udp=" + portList}
					prof = append(prof, udpDesyncArgs...)
					l4Profiles = append(l4Profiles, prof)
					plan.profilePorts["udp"] = append(plan.profilePorts["udp"], portList)
				}
				if allowTCP {
					prof := []string{"--filter-tcp=" + portList}
					prof = append(prof, tcpDesyncArgs...)
					l4Profiles = append(l4Profiles, prof)
					plan.profilePorts["tcp"] = append(plan.profilePorts["tcp"], portList)
				}
			}
		}
		var pureL4 bool
		network, skipInline, pureL4 = resolveInlineZapretL7(r, len(domains) > 0, len(ips) > 0)
		if skipInline || (len(domains) == 0 && len(ips) == 0 && !pureL4) {
			continue
		}
		entries = append(entries, compiledEntry{
			ruleIndex: ruleIndex,
			ruleName:  r.Name,
			action:    r.Action,
			nodeRef:   nodeRef,
			key:       key,
			target:    target,
			domains:   domains,
			ips:       ips,
			network:   network,
			port:      port,
			pureL4:    pureL4,
		})
	}

	// Fence-based IPOnDemand hoisting: segment rules by pure-L4 barriers L.
	// Within each segment, hoist D/D_part ahead of I/I_part only when a proxy
	// domain rule follows an I/I_part in that same segment. Never hoist across L.
	flushSegment := func(seg []compiledEntry) {
		firstIP := -1
		lastProxyDomainAfterIP := -1
		for i, e := range seg {
			if firstIP == -1 && len(e.ips) > 0 {
				firstIP = i
			}
			if firstIP >= 0 && e.action == "proxy" && len(e.domains) > 0 {
				lastProxyDomainAfterIP = i
			}
		}
		if lastProxyDomainAfterIP < 0 {
			for _, e := range seg {
				emitSplit(&plan.rules, &plan.ruleMeta, e, true, true, false)
			}
			return
		}
		var hoistedDomains, deferredIPs, trailing []any
		var hoistedMeta, deferredMeta, trailingMeta []compiledRuleMeta
		for i, e := range seg {
			if i < firstIP {
				emitSplit(&plan.rules, &plan.ruleMeta, e, true, true, false)
				continue
			}
			if i > lastProxyDomainAfterIP {
				emitSplit(&trailing, &trailingMeta, e, true, true, false)
				continue
			}
			emitSplit(&hoistedDomains, &hoistedMeta, e, true, false, i > firstIP)
			emitSplit(&deferredIPs, &deferredMeta, e, false, true, false)
		}
		plan.rules = append(plan.rules, hoistedDomains...)
		plan.ruleMeta = append(plan.ruleMeta, hoistedMeta...)
		plan.rules = append(plan.rules, deferredIPs...)
		plan.ruleMeta = append(plan.ruleMeta, deferredMeta...)
		plan.rules = append(plan.rules, trailing...)
		plan.ruleMeta = append(plan.ruleMeta, trailingMeta...)
	}

	var segment []compiledEntry
	var earliestIP *compiledEntry
	firstBarrierRule := 0
	for i := range entries {
		e := entries[i]
		if e.pureL4 {
			if earliestIP == nil {
				for j := range segment {
					if len(segment[j].ips) > 0 {
						candidate := segment[j]
						earliestIP = &candidate
						firstBarrierRule = e.ruleIndex + 1
						break
					}
				}
			}
			flushSegment(segment)
			segment = nil
			emitPureL4(&plan.rules, &plan.ruleMeta, e)
			continue
		}
		if earliestIP != nil && plan.ipOnDemandRisk == nil && e.action == "proxy" && len(e.domains) > 0 {
			plan.ipOnDemandRisk = &IPOnDemandRisk{
				IPRule:      earliestIP.ruleIndex + 1,
				IPAction:    earliestIP.action,
				ProxyRule:   e.ruleIndex + 1,
				BarrierRule: firstBarrierRule,
			}
		}
		segment = append(segment, e)
	}
	flushSegment(segment)

	defaultAction := c.Default
	if defaultAction == "" {
		defaultAction = "direct"
	}
	if defaultAction == "direct" && (trailingAllTCP || len(trailingTCPPorts) > 0 || trailingAllUDP || len(trailingUDPPorts) > 0) {
		srcIdx := trailingRuleIdx
		if srcIdx < 0 {
			srcIdx = -1
		}
		appendTrailing := func(proto, portSpec string) {
			rule := map[string]any{"type": "field", "network": proto, "outboundTag": "__nadkop:zapret"}
			if portSpec != "" && portSpec != "*" {
				rule["port"] = portSpec
			} else {
				portSpec = ""
			}
			plan.trailingRules = append(plan.trailingRules, rule)
			plan.trailingMeta = append(plan.trailingMeta, compiledRuleMeta{
				ruleIndex: srcIdx,
				ruleName:  trailingRuleName,
				action:    "zapret",
				kind:      "zapretL7Fallback",
				key:       "outboundTag",
				target:    "__nadkop:zapret",
				network:   proto,
				port:      portSpec,
			})
		}
		emitTrailing := func(proto string, all bool, ports []string) {
			if all {
				appendTrailing(proto, "")
				return
			}
			for _, spec := range mergePortSpecs(ports) {
				appendTrailing(proto, spec)
			}
		}
		switch {
		case trailingAllTCP && trailingAllUDP:
			appendTrailing("tcp,udp", "")
		case !trailingAllTCP && !trailingAllUDP && len(trailingTCPPorts) > 0 && len(trailingUDPPorts) > 0:
			tcpSpecs := mergePortSpecs(trailingTCPPorts)
			udpSpecs := mergePortSpecs(trailingUDPPorts)
			if strings.Join(tcpSpecs, ",") == strings.Join(udpSpecs, ",") {
				for _, spec := range tcpSpecs {
					appendTrailing("tcp,udp", spec)
				}
			} else {
				emitTrailing("tcp", false, trailingTCPPorts)
				emitTrailing("udp", false, trailingUDPPorts)
			}
		default:
			if trailingAllTCP || len(trailingTCPPorts) > 0 {
				emitTrailing("tcp", trailingAllTCP, trailingTCPPorts)
			}
			if trailingAllUDP || len(trailingUDPPorts) > 0 {
				emitTrailing("udp", trailingAllUDP, trailingUDPPorts)
			}
		}
	}

	plan.routingMode = "AsIs"
	if plan.hasIPRules {
		plan.routingMode = "IPOnDemand"
	}

	plan.hosts = uniqueStrings(plan.hosts)
	plan.zapretIPs = uniqueStrings(plan.zapretIPs)
	sort.Strings(plan.hosts)
	sort.Strings(plan.zapretIPs)

	// In nfqws, first matching profile wins. Emit in exact order:
	// 1) L7 profiles (domainless + pure-L4), 2) hostlist/ipset-scoped L7
	// profiles, 3) --hostlist, 4) --ipset, 5) L4-only profiles.
	args := []string{"--qnum=200", "--uid=2147483647:2147483647", "--dpi-desync-fwmark=0x40000000"}
	profileCount := 0
	appendProfile := func(prof []string) {
		if profileCount > 0 {
			args = append(args, "--new")
		}
		args = append(args, prof...)
		profileCount++
	}
	for _, prof := range l7Profiles {
		appendProfile(prof)
	}
	for _, prof := range scopedL7Profiles {
		appendProfile(prof)
	}
	if len(plan.hosts) > 0 {
		prof := append([]string{"--hostlist=/var/run/nadkop/current/zapret-hosts.txt"}, c.ZapretArgs...)
		appendProfile(prof)
	}
	if len(plan.zapretIPs) > 0 {
		prof := append([]string{"--ipset=/var/run/nadkop/current/zapret-ips.txt"}, c.ZapretArgs...)
		appendProfile(prof)
	}
	for _, prof := range l4Profiles {
		appendProfile(prof)
	}
	plan.nfqwsArgs = args
	plan.hasLegacyZapret = len(plan.hosts)+len(plan.zapretIPs) > 0
	plan.zapretEnabled = profileCount > 0
	return plan, nil
}

func ruleMatchesBestEffort(r Rule, expand, expandList func(string) ([]string, []string, error), listKinds map[string]string) (domains, ips []string, unexpandedIP bool) {
	r = r.Active()
	for _, d := range r.Domains {
		domains = append(domains, "domain:"+d)
	}
	ips = append(ips, r.IPs...)
	for _, set := range r.Sets {
		if d, ip, err := expand(set); err == nil {
			domains = append(domains, d...)
			ips = append(ips, ip...)
		} else {
			lower := strings.ToLower(strings.TrimSpace(set))
			if !strings.HasPrefix(lower, "geosite:") {
				unexpandedIP = true
			}
		}
	}
	for _, name := range r.Lists {
		if expandList == nil {
			if kind, ok := listKinds[name]; !ok || kind != "domains" {
				unexpandedIP = true
			}
			continue
		}
		if d, ip, err := expandList(name); err == nil {
			domains = append(domains, d...)
			ips = append(ips, ip...)
		} else if kind, ok := listKinds[name]; !ok || kind != "domains" {
			unexpandedIP = true
		}
	}
	return uniqueStrings(domains), uniqueStrings(ips), unexpandedIP
}

func CompileWithAssets(c Config, nodes []Node, geoPath, listsPath string) (Artifacts, error) {
	c = c.Active()
	if c.Default == "" {
		c.Default = "direct"
	}
	if c.SOCKSPort == 0 {
		c.SOCKSPort = 1080
	}
	if err := c.normalizeNetwork(); err != nil {
		return Artifacts{}, err
	}
	hasZapret := false
	for _, r := range c.Rules {
		hasZapret = hasZapret || r.Action == "zapret"
	}
	nodes = resolveFinalMaskNodes(nodes)

	references := map[string]string{}
	aliases := map[string]string{}
	for _, n := range nodes {
		if _, _, separator := serverDetails(n); separator {
			continue
		}
		if n.serverID != "" {
			references[n.serverID] = n.Tag
		}
		for _, alias := range n.serverAliases {
			if previous, ok := aliases[alias]; ok && previous != n.Tag {
				aliases[alias] = ""
			} else if !ok {
				aliases[alias] = n.Tag
			}
		}
	}
	tags := map[string]bool{"direct": true, "block": true}
	out := []any{map[string]any{"tag": c.Default, "protocol": map[string]string{"direct": "freedom", "block": "blackhole"}[c.Default]}}
	other := "block"
	if c.Default == "block" {
		other = "direct"
	}
	out = append(out, map[string]any{"tag": other, "protocol": map[string]string{"direct": "freedom", "block": "blackhole"}[other]})
	if hasZapret {
		for _, raw := range out {
			ob := raw.(map[string]any)
			if ob["protocol"] == "freedom" {
				ob["streamSettings"] = map[string]any{"sockopt": map[string]any{"mark": BypassZapretMark}}
			}
		}
		out = append(out, map[string]any{"tag": "__nadkop:zapret", "protocol": "freedom", "streamSettings": map[string]any{"sockopt": map[string]any{"mark": ZapretMark}}})
		tags["__nadkop:zapret"] = true
	}
	for _, n := range nodes {
		if _, _, separator := serverDetails(n); separator {
			continue
		}
		if tags[n.Tag] {
			return Artifacts{}, fmt.Errorf("duplicate outbound tag")
		}
		tags[n.Tag] = true
		n.Location = nil // Subscription display metadata is not an Xray outbound option.
		if hasZapret || c.Transparent.Enabled {
			var err error
			mark := uint32(0)
			if hasZapret {
				mark = BypassZapretMark
			}
			n, err = markOutbound(n, mark)
			if err != nil {
				return Artifacts{}, err
			}
		}
		out = append(out, n)
	}

	plan, err := compileRoutingPlan(c, geoPath, listsPath, func(r Rule, ruleIndex int) (string, string, string, error) {
		key, target, nodeRef := "outboundTag", r.Action, r.NodeRef
		if r.Action == "proxy" && len(r.NodeRefs) > 1 {
			key, target = "balancerTag", fmt.Sprintf("__nadkop:rule-%d", ruleIndex)
		} else if r.Action == "proxy" {
			target = r.Node
			if r.NodeRef != "" {
				var found bool
				target, found = references[r.NodeRef]
				if !found {
					return "", "", "", fmt.Errorf("selected server is missing from the subscription; its reference is retained")
				}
			} else if !tags[target] && aliases[target] != "" {
				target = aliases[target]
			}
		} else if r.Action == "zapret" {
			target = "__nadkop:zapret"
		}
		if key == "outboundTag" && !tags[target] {
			return "", "", "", fmt.Errorf("unknown node %q", target)
		}
		return key, target, nodeRef, nil
	}, false)
	if err != nil {
		return Artifacts{}, err
	}

	// Populate monitor members from resolved references.
	for i := range plan.monitor.Groups {
		var ruleIdx int
		if _, err := fmt.Sscanf(plan.monitor.Groups[i].Tag, "__nadkop:rule-%d", &ruleIdx); err == nil && ruleIdx >= 0 && ruleIdx < len(c.Rules) {
			for _, ref := range c.Rules[ruleIdx].NodeRefs {
				plan.monitor.Groups[i].Members = append(plan.monitor.Groups[i].Members, HealthMember{ID: ref, Tag: references[ref]})
			}
		}
	}

	rules := []any{}
	inbounds := []any{map[string]any{"tag": "socks", "listen": "127.0.0.1", "port": c.SOCKSPort, "protocol": "socks", "settings": map[string]any{"auth": "noauth", "udp": true}, "sniffing": map[string]any{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true}}}
	monitor := plan.monitor
	monitor.API = fmt.Sprintf("127.0.0.1:%d", HealthAPIPort)
	monitor.SOCKS = fmt.Sprintf("127.0.0.1:%d", HealthSOCKSPort)
	if len(plan.probeRefs) > 0 {
		var token [16]byte
		if _, err := rand.Read(token[:]); err != nil {
			return Artifacts{}, fmt.Errorf("cannot create monitoring credentials")
		}
		monitor.Password = hex.EncodeToString(token[:])
		out = append(out, map[string]any{"tag": "__nadkop:block", "protocol": "blackhole"})
		accounts := []any{}
		for _, ref := range plan.probeRefs {
			accounts = append(accounts, map[string]any{"user": ref, "pass": monitor.Password})
			if tag := references[ref]; tag != "" {
				rules = append(rules, map[string]any{"type": "field", "inboundTag": []string{"__nadkop:probe"}, "user": []string{ref}, "outboundTag": tag})
			}
		}
		rules = append(rules, map[string]any{"type": "field", "inboundTag": []string{"__nadkop:probe"}, "outboundTag": "block"})
		inbounds = append(inbounds, map[string]any{"tag": "__nadkop:probe", "listen": "127.0.0.1", "port": HealthSOCKSPort, "protocol": "socks", "settings": map[string]any{"auth": "password", "accounts": accounts, "udp": false}})
	}
	rules = append(rules, plan.rules...)

	routing := map[string]any{"domainStrategy": plan.routingMode, "rules": rules}
	config := map[string]any{"log": map[string]string{"loglevel": "warning"}, "inbounds": inbounds, "outbounds": out, "routing": routing}
	addTransparent(config, c)
	if len(plan.trailingRules) > 0 {
		routingRules := routing["rules"].([]any)
		routingRules = append(routingRules, plan.trailingRules...)
		routing["rules"] = routingRules
	}
	var health []byte
	if len(monitor.Groups) > 0 {
		routing["balancers"] = plan.balancers
		config["api"] = map[string]any{"tag": "__nadkop:api", "listen": monitor.API, "services": []string{"RoutingService"}}
		health, _ = json.Marshal(monitor)
	}
	x, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return Artifacts{}, err
	}
	hostText := ""
	if len(plan.hosts) > 0 {
		hostText = strings.Join(plan.hosts, "\n") + "\n"
	}
	ipText := ""
	if len(plan.zapretIPs) > 0 {
		ipText = strings.Join(plan.zapretIPs, "\n") + "\n"
	}
	z, _ := json.MarshalIndent(plan.nfqwsArgs, "", "  ")
	nft, input := networkNFTWithPlan(c, zapretNFTPlan{enabled: plan.zapretEnabled, hasLegacy: plan.hasLegacyZapret, profilePorts: plan.profilePorts})
	runtime, err := json.Marshal(RuntimeSettings{Transparent: c.Transparent, SOCKSPort: c.SOCKSPort, Health: len(monitor.Groups) > 0, Zapret: plan.zapretEnabled, WANInterface: c.WANInterface, UpdateIntervalHours: c.UpdateIntervalHours, HasIPRules: plan.hasIPRules, HasDomainRules: plan.hasDomainRules, HasProxyOrBlockDomainRules: plan.hasProxyOrBlockDomainRules, IPOnDemandRisk: plan.ipOnDemandRisk, AutoUpdate: c.Updates.Auto, UpdateCheckHours: c.Updates.IntervalHours, GeoAutoUpdate: c.Geodata.AutoUpdate, GeoUpdateHours: c.Geodata.IntervalHours, RuleListsAutoUpdate: HasAutoUpdateRuleLists(c)})
	if err != nil {
		return Artifacts{}, err
	}
	icmp := []byte{}
	if NeedsICMPDatagram(nodes) {
		icmp = []byte("1\n")
	}
	return Artifacts{ICMP: icmp, Xray: append(x, '\n'), Hosts: []byte(hostText), Zapret: append(z, '\n'), NFT: []byte(nft), Health: health, IPs: []byte(ipText), Input: []byte(input), Runtime: append(runtime, '\n')}, nil
}
