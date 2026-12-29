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
	var db *GeoDatabase
	for _, r := range c.Rules {
		if len(r.Sets) > 0 {
			var err error
			db, err = OpenGeoDatabase(geoPath)
			if err != nil {
				return Artifacts{}, err
			}
			break
		}
	}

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
	rules := []any{}
	balancers := []any{}
	inbounds := []any{map[string]any{"tag": "socks", "listen": "127.0.0.1", "port": c.SOCKSPort, "protocol": "socks", "settings": map[string]any{"auth": "noauth", "udp": true}, "sniffing": map[string]any{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true}}}
	monitor := HealthManifest{API: fmt.Sprintf("127.0.0.1:%d", HealthAPIPort), SOCKS: fmt.Sprintf("127.0.0.1:%d", HealthSOCKSPort)}
	probeRefs := map[string]bool{}
	for _, r := range c.Rules {
		if len(r.NodeRefs) > 1 {
			for _, ref := range r.NodeRefs {
				probeRefs[ref] = true
			}
		}
	}
	if len(probeRefs) > 0 {
		var token [16]byte
		if _, err := rand.Read(token[:]); err != nil {
			return Artifacts{}, fmt.Errorf("cannot create monitoring credentials")
		}
		monitor.Password = hex.EncodeToString(token[:])
		out = append(out, map[string]any{"tag": "__nadkop:block", "protocol": "blackhole"})
		accounts := []any{}
		refKeys := []string{}
		for ref := range probeRefs {
			refKeys = append(refKeys, ref)
		}
		sort.Strings(refKeys)
		for _, ref := range refKeys {
			accounts = append(accounts, map[string]any{"user": ref, "pass": monitor.Password})
			if tag := references[ref]; tag != "" {
				rules = append(rules, map[string]any{"type": "field", "inboundTag": []string{"__nadkop:probe"}, "user": []string{ref}, "outboundTag": tag})
			}
		}
		rules = append(rules, map[string]any{"type": "field", "inboundTag": []string{"__nadkop:probe"}, "outboundTag": "block"})
		inbounds = append(inbounds, map[string]any{"tag": "__nadkop:probe", "listen": "127.0.0.1", "port": HealthSOCKSPort, "protocol": "socks", "settings": map[string]any{"auth": "password", "accounts": accounts, "udp": false}})
	}
	hosts := []string{}
	zapretIPs := []string{}
	hasIPRules := false
	hasDomainRules := false
	hasProxyOrBlockDomainRules := false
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
		action    string
		key       string
		target    string
		domains   []string
		ips       []string
		network   string
		port      string
		pureL4    bool
	}
	emitSplit := func(dst *[]any, e compiledEntry, emitD, emitI bool) {
		if emitD && len(e.domains) > 0 {
			rule := map[string]any{"type": "field", "domain": e.domains, e.key: e.target}
			applyL4(rule, e.network, e.port)
			*dst = append(*dst, rule)
		}
		if emitI && len(e.ips) > 0 {
			rule := map[string]any{"type": "field", "ip": e.ips, e.key: e.target}
			applyL4(rule, e.network, e.port)
			*dst = append(*dst, rule)
		}
	}
	emitPureL4 := func(dst *[]any, e compiledEntry) {
		rule := map[string]any{"type": "field", e.key: e.target}
		applyL4(rule, e.network, e.port)
		*dst = append(*dst, rule)
	}

	expand := compileExpander(db, c.Rules)
	udpDesyncArgs := c.ZapretUDPArgs
	if len(udpDesyncArgs) == 0 {
		udpDesyncArgs = defaultZapretUDPArgs()
	}
	tcpDesyncArgs := zapretNonFilterArgs(c.ZapretArgs)
	var l7Profiles, scopedL7Profiles, l4Profiles [][]string
	profilePorts := map[string][]string{}
	trailingAllTCP := false
	var trailingTCPPorts []string
	trailingAllUDP := false
	var trailingUDPPorts []string
	entries := make([]compiledEntry, 0, len(c.Rules))
	expandList := compileListExpander(c.Lists, listsPath, c.Rules)
	for ruleIndex, r := range c.Rules {
		domains, ips, err := ruleMatchesWithLists(r, expand, expandList)
		if err != nil {
			return Artifacts{}, err
		}
		network := r.Network
		port := strings.Join(r.Ports, ",")
		skipInline := false
		if len(ips) > 0 {
			hasIPRules = true
		}
		if len(domains) > 0 {
			hasDomainRules = true
			if r.Action == "proxy" || r.Action == "block" {
				hasProxyOrBlockDomainRules = true
			}
		}
		key, target := "outboundTag", r.Action
		if r.Action == "proxy" && len(r.NodeRefs) > 1 {
			group := HealthGroup{Tag: fmt.Sprintf("__nadkop:rule-%d", ruleIndex), Mode: "priority", URL: DefaultProbeURL}
			if r.Selection != nil {
				group.Mode = r.Selection.Mode
				if group.Mode == "url" && r.Selection.URL != "" {
					group.URL = r.Selection.URL
				}
			}
			for _, ref := range r.NodeRefs {
				group.Members = append(group.Members, HealthMember{ID: ref, Tag: references[ref]})
			}
			monitor.Groups = append(monitor.Groups, group)
			balancers = append(balancers, map[string]any{"tag": group.Tag, "selector": []string{"__nadkop:block"}, "strategy": map[string]any{"type": "random"}})
			key, target = "balancerTag", group.Tag
		} else if r.Action == "proxy" {
			target = r.Node
			if r.NodeRef != "" {
				var found bool
				target, found = references[r.NodeRef]
				if !found {
					return Artifacts{}, fmt.Errorf("selected server is missing from the subscription; its reference is retained")
				}
			} else if !tags[target] && aliases[target] != "" {
				target = aliases[target]
			}
		} else if r.Action == "zapret" {
			if err := validateDomainlessZapretDefault(c.Default, ruleIndex, r, len(ips)); err != nil {
				return Artifacts{}, err
			}
			target = "__nadkop:zapret"
			for _, d := range domains {
				switch {
				case strings.HasPrefix(d, "domain:"):
					hosts = append(hosts, strings.TrimPrefix(d, "domain:"))
				case strings.HasPrefix(d, "full:"):
					hosts = append(hosts, "^"+strings.TrimPrefix(d, "full:"))
				default:
					return Artifacts{}, fmt.Errorf("Rule %s: Zapret does not support regexp/keyword in the selected geosite; select Proxy/Direct/Block or a set without regexp", r.Name)
				}
			}
			zapretIPs = append(zapretIPs, ips...)
			portList := port
			if portList == "" {
				portList = "1-65535"
			}
			allowTCP := r.Network == "" || strings.Contains(r.Network, "tcp")
			allowUDP := r.Network == "" || strings.Contains(r.Network, "udp")
			if len(r.ZapretL7) > 0 {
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
				// On domain/set/list-scoped rules (without IPs), scope domain-bearing
				// L7 profiles (http, tls, quic) with --hostlist so trailing fallbacks
				// never pull unrelated direct traffic into those profiles.
				scopeDomainBearing := len(domains) > 0 && len(ips) == 0
				emitL7 := func(dst *[][]string, protoFlag, filterPort string, hostlist bool, protos, desync []string) {
					var prof []string
					if hostlist {
						prof = append(prof, "--hostlist=/var/run/nadkop/current/zapret-hosts.txt")
					}
					prof = append(prof, protoFlag+"="+filterPort, "--filter-l7="+strings.Join(protos, ","))
					prof = append(prof, desync...)
					*dst = append(*dst, prof)
				}
				emitted := 0
				if allowUDP && (len(udpDB) > 0 || len(udpDL) > 0 || hasUnknown) {
					if scopeDomainBearing {
						if len(udpDL) > 0 || hasUnknown {
							protos := append([]string{}, udpDL...)
							if hasUnknown {
								protos = append(protos, "unknown")
							}
							emitL7(&l7Profiles, "--filter-udp", portList, false, protos, udpDesyncArgs)
							emitted++
						}
						if len(udpDB) > 0 {
							emitL7(&scopedL7Profiles, "--filter-udp", portList, true, udpDB, udpDesyncArgs)
							emitted++
						}
					} else {
						protos := append(append([]string{}, udpDB...), udpDL...)
						if hasUnknown {
							protos = append(protos, "unknown")
						}
						emitL7(&l7Profiles, "--filter-udp", portList, false, protos, udpDesyncArgs)
						emitted++
					}
					profilePorts["udp"] = append(profilePorts["udp"], portList)
				}
				if allowTCP && (len(tcpDB) > 0 || len(tcpDL) > 0 || hasUnknown) {
					if scopeDomainBearing {
						if len(tcpDL) > 0 || hasUnknown {
							protos := append([]string{}, tcpDL...)
							if hasUnknown {
								protos = append(protos, "unknown")
							}
							emitL7(&l7Profiles, "--filter-tcp", portList, false, protos, tcpDesyncArgs)
							emitted++
						}
						if len(tcpDB) > 0 {
							emitL7(&scopedL7Profiles, "--filter-tcp", portList, true, tcpDB, tcpDesyncArgs)
							emitted++
						}
					} else {
						protos := append(append([]string{}, tcpDB...), tcpDL...)
						if hasUnknown {
							protos = append(protos, "unknown")
						}
						emitL7(&l7Profiles, "--filter-tcp", portList, false, protos, tcpDesyncArgs)
						emitted++
					}
					profilePorts["tcp"] = append(profilePorts["tcp"], portList)
				}
				if emitted == 0 {
					return Artifacts{}, fmt.Errorf("Rule %s: selected Zapret L7 protocols do not match network %q", r.Name, r.Network)
				}
				dlTCP, dlUDP := domainlessL7Protocols(r.ZapretL7, r.Network)
				emitTrailingTCP := len(ips) == 0 && len(dlTCP) > 0
				emitTrailingUDP := len(ips) == 0 && len(dlUDP) > 0
				if emitTrailingTCP {
					if port == "" {
						trailingAllTCP = true
					} else {
						trailingTCPPorts = append(trailingTCPPorts, port)
					}
				}
				if emitTrailingUDP {
					if port == "" {
						trailingAllUDP = true
					} else {
						trailingUDPPorts = append(trailingUDPPorts, port)
					}
				}
				if len(domains) == 0 && len(ips) == 0 && len(r.Lists) == 0 {
					if emitTrailingTCP || emitTrailingUDP {
						// Defer domainless TCP/UDP to the trailing fallback so it never
						// hijacks later VPN/block rules or creates an L4 barrier. Keep
						// explicit domain-bearing TCP inline if present.
						if allowTCP && len(tcpDB) > 0 {
							network = "tcp"
						} else {
							network = ""
							skipInline = true
						}
					} else if network == "" {
						network = deriveNetworkFromZapretL7(r.ZapretL7)
					}
				}
			} else if len(domains) == 0 && len(ips) == 0 && len(r.Lists) == 0 {
				if allowUDP {
					prof := []string{"--filter-udp=" + portList}
					prof = append(prof, udpDesyncArgs...)
					l4Profiles = append(l4Profiles, prof)
					profilePorts["udp"] = append(profilePorts["udp"], portList)
				}
				if allowTCP {
					prof := []string{"--filter-tcp=" + portList}
					prof = append(prof, tcpDesyncArgs...)
					l4Profiles = append(l4Profiles, prof)
					profilePorts["tcp"] = append(profilePorts["tcp"], portList)
				}
			}
		}
		if key == "outboundTag" && !tags[target] {
			return Artifacts{}, fmt.Errorf("unknown node %q", target)
		}
		pureL4 := !skipInline && len(domains) == 0 && len(ips) == 0 && len(r.Lists) == 0 && (network != "" || port != "")
		if skipInline || (len(domains) == 0 && len(ips) == 0 && !pureL4) {
			continue
		}
		entries = append(entries, compiledEntry{
			ruleIndex: ruleIndex,
			action:    r.Action,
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
				emitSplit(&rules, e, true, true)
			}
			return
		}
		var hoistedDomains, deferredIPs, trailing []any
		for i, e := range seg {
			if i < firstIP {
				emitSplit(&rules, e, true, true)
				continue
			}
			if i > lastProxyDomainAfterIP {
				emitSplit(&trailing, e, true, true)
				continue
			}
			emitSplit(&hoistedDomains, e, true, false)
			emitSplit(&deferredIPs, e, false, true)
		}
		rules = append(rules, hoistedDomains...)
		rules = append(rules, deferredIPs...)
		rules = append(rules, trailing...)
	}

	var ipOnDemandRisk *IPOnDemandRisk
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
			emitPureL4(&rules, e)
			continue
		}
		if earliestIP != nil && ipOnDemandRisk == nil && e.action == "proxy" && len(e.domains) > 0 {
			ipOnDemandRisk = &IPOnDemandRisk{
				IPRule:      earliestIP.ruleIndex + 1,
				IPAction:    earliestIP.action,
				ProxyRule:   e.ruleIndex + 1,
				BarrierRule: firstBarrierRule,
			}
		}
		segment = append(segment, e)
	}
	flushSegment(segment)

	routing := map[string]any{"domainStrategy": "AsIs", "rules": rules}
	if hasIPRules {
		routing["domainStrategy"] = "IPOnDemand"
	}
	config := map[string]any{"log": map[string]string{"loglevel": "warning"}, "inbounds": inbounds, "outbounds": out, "routing": routing}
	addTransparent(config, c)
	if c.Default == "direct" && (trailingAllTCP || len(trailingTCPPorts) > 0 || trailingAllUDP || len(trailingUDPPorts) > 0) {
		routingRules := routing["rules"].([]any)
		emitTrailing := func(proto string, all bool, ports []string) {
			if all {
				routingRules = append(routingRules, map[string]any{"type": "field", "network": proto, "outboundTag": "__nadkop:zapret"})
				return
			}
			for _, spec := range mergePortSpecs(ports) {
				rule := map[string]any{"type": "field", "network": proto, "outboundTag": "__nadkop:zapret"}
				if spec != "*" {
					rule["port"] = spec
				}
				routingRules = append(routingRules, rule)
			}
		}
		switch {
		case trailingAllTCP && trailingAllUDP:
			routingRules = append(routingRules, map[string]any{"type": "field", "network": "tcp,udp", "outboundTag": "__nadkop:zapret"})
		case !trailingAllTCP && !trailingAllUDP && len(trailingTCPPorts) > 0 && len(trailingUDPPorts) > 0:
			tcpSpecs := mergePortSpecs(trailingTCPPorts)
			udpSpecs := mergePortSpecs(trailingUDPPorts)
			if strings.Join(tcpSpecs, ",") == strings.Join(udpSpecs, ",") {
				for _, spec := range tcpSpecs {
					rule := map[string]any{"type": "field", "network": "tcp,udp", "outboundTag": "__nadkop:zapret"}
					if spec != "*" {
						rule["port"] = spec
					}
					routingRules = append(routingRules, rule)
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
		routing["rules"] = routingRules
	}
	var health []byte
	if len(monitor.Groups) > 0 {
		routing["balancers"] = balancers
		config["api"] = map[string]any{"tag": "__nadkop:api", "listen": monitor.API, "services": []string{"RoutingService"}}
		health, _ = json.Marshal(monitor)
	}
	x, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return Artifacts{}, err
	}
	hosts = uniqueStrings(hosts)
	zapretIPs = uniqueStrings(zapretIPs)
	sort.Strings(hosts)
	sort.Strings(zapretIPs)
	hostText := ""
	if len(hosts) > 0 {
		hostText = strings.Join(hosts, "\n") + "\n"
	}
	// In nfqws, first matching profile wins. Emit in exact order:
	// 1) L7 profiles (domainless + pure-L4), 2) hostlist-scoped domain-bearing
	// L7 profiles, 3) --hostlist, 4) --ipset, 5) L4-only profiles.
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
	if len(hosts) > 0 {
		prof := append([]string{"--hostlist=/var/run/nadkop/current/zapret-hosts.txt"}, c.ZapretArgs...)
		appendProfile(prof)
	}
	if len(zapretIPs) > 0 {
		prof := append([]string{"--ipset=/var/run/nadkop/current/zapret-ips.txt"}, c.ZapretArgs...)
		appendProfile(prof)
	}
	for _, prof := range l4Profiles {
		appendProfile(prof)
	}
	ipText := ""
	if len(zapretIPs) > 0 {
		ipText = strings.Join(zapretIPs, "\n") + "\n"
	}
	z, _ := json.MarshalIndent(args, "", "  ")
	hasLegacyZapret := len(hosts)+len(zapretIPs) > 0
	zapret := profileCount > 0
	nft, input := networkNFTWithPlan(c, zapretNFTPlan{enabled: zapret, hasLegacy: hasLegacyZapret, profilePorts: profilePorts})
	runtime, err := json.Marshal(RuntimeSettings{Transparent: c.Transparent, SOCKSPort: c.SOCKSPort, Health: len(monitor.Groups) > 0, Zapret: zapret, WANInterface: c.WANInterface, UpdateIntervalHours: c.UpdateIntervalHours, HasIPRules: hasIPRules, HasDomainRules: hasDomainRules, HasProxyOrBlockDomainRules: hasProxyOrBlockDomainRules, IPOnDemandRisk: ipOnDemandRisk, AutoUpdate: c.Updates.Auto, UpdateCheckHours: c.Updates.IntervalHours, GeoAutoUpdate: c.Geodata.AutoUpdate, GeoUpdateHours: c.Geodata.IntervalHours, RuleListsAutoUpdate: HasAutoUpdateRuleLists(c)})
	if err != nil {
		return Artifacts{}, err
	}
	icmp := []byte{}
	if NeedsICMPDatagram(nodes) {
		icmp = []byte("1\n")
	}
	return Artifacts{ICMP: icmp, Xray: append(x, '\n'), Hosts: []byte(hostText), Zapret: append(z, '\n'), NFT: []byte(nft), Health: health, IPs: []byte(ipText), Input: []byte(input), Runtime: append(runtime, '\n')}, nil
}
