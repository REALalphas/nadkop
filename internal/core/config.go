package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"
)

// Sources use explicit node selection so a provider cannot silently change the exit.
type Source struct {
	Title   string            `json:"title,omitempty"`
	Name    string            `json:"name"`
	URL     string            `json:"url,omitempty"`
	File    string            `json:"file,omitempty"`
	Format  string            `json:"format,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	HWID    *HWIDSettings     `json:"hwid,omitempty"`
}

type SelectionSettings struct {
	Mode string `json:"mode"`
	URL  string `json:"url,omitempty"`
}

type Rule struct {
	Conditions *RuleConditions    `json:"conditions,omitempty"`
	Name       string             `json:"name,omitempty"`
	IPs        []string           `json:"ips,omitempty"`
	Sets       []string           `json:"sets,omitempty"`
	Lists      []string           `json:"lists,omitempty"`
	Domains    []string           `json:"domains"`
	Network    string             `json:"network,omitempty"`
	Ports      []string           `json:"ports,omitempty"`
	ZapretL7   []string           `json:"zapretL7,omitempty"`
	Action     string             `json:"action"`
	Node       string             `json:"node,omitempty"`
	NodeRef    string             `json:"nodeRef,omitempty"`
	NodeRefs   []string           `json:"nodeRefs,omitempty"`
	Selection  *SelectionSettings `json:"selection,omitempty"`
}

type PickerSettings struct {
	Pinned     []string `json:"pinned,omitempty"`
	Order      []string `json:"order,omitempty"`
	EmojiStyle string   `json:"emojiStyle,omitempty"`
}

type Config struct {
	Transparent         TransparentSettings `json:"transparent,omitempty"`
	UpdateIntervalHours int                 `json:"updateIntervalHours,omitempty"`
	Updates             UpdateSettings      `json:"updates,omitempty"`
	Geodata             GeoSettings         `json:"geodata,omitempty"`
	Lists               []RuleList          `json:"lists,omitempty"`
	Sources             []Source            `json:"sources"`
	Rules               []Rule              `json:"rules"`
	Default             string              `json:"default"`
	SOCKSPort           int                 `json:"socksPort"`
	ZapretArgs          []string            `json:"zapretArgs"`
	ZapretUDPArgs       []string            `json:"zapretUdpArgs,omitempty"`
	WANInterface        string              `json:"wanInterface"`
	Picker              PickerSettings      `json:"picker,omitempty"`
}

var namePattern = regexp.MustCompile(`^[\p{L}\p{N}_-]+$`)

func ReadConfig(r io.Reader) (Config, error) {
	var c Config
	body, err := io.ReadAll(io.LimitReader(r, maxSubscription+1))
	if err != nil || len(body) > maxSubscription {
		return c, fmt.Errorf("configuration exceeds 4 MiB or cannot be read")
	}
	if trimmed := bytes.TrimSpace(body); len(trimmed) == 0 || trimmed[0] != '{' {
		return c, fmt.Errorf("expected a JSON configuration object")
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return c, err
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return c, fmt.Errorf("expected exactly one JSON object")
	}
	if c.Default == "" {
		c.Default = "direct"
	}
	if c.Default != "direct" && c.Default != "block" {
		return c, fmt.Errorf("default must be direct or block")
	}
	if c.SOCKSPort == 0 {
		c.SOCKSPort = 1080
	}
	if c.SOCKSPort < 1 || c.SOCKSPort > 65535 {
		return c, fmt.Errorf("invalid socksPort")
	}
	if err := c.normalizeNetwork(); err != nil {
		return c, err
	}
	if len(c.Sources) > 16 || len(c.Rules) > 1024 {
		return c, fmt.Errorf("at most 16 subscriptions and 1024 rules are supported")
	}
	if c.UpdateIntervalHours < 0 || c.UpdateIntervalHours > 168 {
		return c, fmt.Errorf("updateIntervalHours must be between 0 and 168")
	}
	if c.Updates.IntervalHours < 0 || c.Updates.IntervalHours > 168 {
		return c, fmt.Errorf("updates.intervalHours must be between 0 and 168")
	}
	if c.Updates.URL != "" {
		normalized, err := ValidateUpdateURL(c.Updates.URL)
		if err != nil {
			return c, err
		}
		c.Updates.URL = normalized
	}
	seen := map[string]bool{}
	for _, refs := range [][]string{c.Picker.Pinned, c.Picker.Order} {
		if len(refs) > 4096 {
			return c, fmt.Errorf("too many picker references")
		}
		unique := map[string]bool{}
		for _, ref := range refs {
			if !serverRefPattern.MatchString(ref) || unique[ref] {
				return c, fmt.Errorf("invalid or duplicate picker reference")
			}
			unique[ref] = true
		}
	}
	if c.Picker.EmojiStyle != "" && c.Picker.EmojiStyle != "apple" && c.Picker.EmojiStyle != "system" {
		return c, fmt.Errorf("emojiStyle must be apple or system")
	}
	for _, s := range c.Sources {
		if utf8.RuneCountInString(s.Title) > 80 || strings.IndexFunc(s.Title, unicode.IsControl) >= 0 {
			return c, fmt.Errorf("source title must be at most 80 characters without control characters")
		}
		if !namePattern.MatchString(s.Name) || seen[s.Name] {
			return c, fmt.Errorf("invalid or duplicate source name %q", s.Name)
		}
		seen[s.Name] = true
		if (s.URL == "") == (s.File == "") {
			return c, fmt.Errorf("source %s requires exactly one of url/file", s.Name)
		}
		if s.URL != "" {
			u, err := url.Parse(s.URL)
			if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || len(s.URL) > 4096 || strings.ContainsAny(s.URL, "\r\n\t ") {
				return c, fmt.Errorf("source %s requires an HTTPS URL without userinfo or fragment", s.Name)
			}
		}
		if err := s.validateFormat(); err != nil {
			return c, fmt.Errorf("source %s: %w", s.Name, err)
		}
		if err := s.validateHWID(); err != nil {
			return c, fmt.Errorf("source %s: %w", s.Name, err)
		}
	}
	if c.Geodata.IntervalHours < 0 || c.Geodata.IntervalHours > 168 {
		return c, fmt.Errorf("geodata.intervalHours must be between 0 and 168")
	}
	for _, address := range []string{c.Geodata.GeositeURL, c.Geodata.GeoIPURL} {
		if address == "" {
			continue
		}
		u, err := url.Parse(address)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || len(address) > 2048 {
			return c, fmt.Errorf("geodata URL must be HTTPS")
		}
	}
	if len(c.Lists) > MaxRuleLists {
		return c, fmt.Errorf("at most %d rule lists are supported", MaxRuleLists)
	}
	definedLists := map[string]RuleList{}
	for _, list := range c.Lists {
		if !validRuleListName(list.Name) {
			return c, fmt.Errorf("invalid rule list name %q", list.Name)
		}
		if _, exists := definedLists[list.Name]; exists {
			return c, fmt.Errorf("duplicate rule list name %q", list.Name)
		}
		if _, err := validateRuleListURLSyntax(list.URL); err != nil {
			return c, fmt.Errorf("rule list %s: %w", list.Name, err)
		}
		if list.Kind != "domains" && list.Kind != "ips" {
			return c, fmt.Errorf("rule list %s kind must be domains or ips", list.Name)
		}
		if list.IntervalHours < 0 || list.IntervalHours > 168 {
			return c, fmt.Errorf("rule list %s intervalHours must be between 0 and 168", list.Name)
		}
		definedLists[list.Name] = list
	}
	hasZapret := false
	needsZapretArgs := false
	multiGroups := 0
	groupRefs := map[string]bool{}
	for i := range c.Rules {
		stored := &c.Rules[i]
		if len(stored.Domains)+len(stored.IPs) > 16384 || len(stored.Sets) > 64 || len(stored.Lists) > MaxRuleLists || len(stored.Ports) > 64 || len(stored.ZapretL7) > 16 {
			return c, ruleError(i, "matchers", "Too many addresses, sets, lists, ports, or L7 protocols.")
		}
		active := stored.Active()
		r := &active
		r.Name = strings.TrimSpace(r.Name)
		if utf8.RuneCountInString(r.Name) > 80 || strings.IndexFunc(r.Name, unicode.IsControl) >= 0 {
			return c, ruleError(i, "name", "Name must be at most 80 characters without control characters.")
		}
		if r.Network != "" {
			network, err := normalizeNetworkSpec(r.Network)
			if err != nil {
				return c, ruleError(i, "network", "Invalid network \"%s\". Use tcp, udp, or tcp,udp.", r.Network)
			}
			r.Network = network
		}
		if len(r.Ports) > 0 {
			ports, err := normalizePorts(r.Ports)
			if err != nil {
				return c, ruleError(i, "ports", "%s", err.Error())
			}
			r.Ports = ports
		}
		if len(r.ZapretL7) > 0 {
			l7, err := normalizeZapretL7(r.ZapretL7)
			if err != nil {
				return c, ruleError(i, "zapretL7", "%s", err.Error())
			}
			r.ZapretL7 = l7
		}
		hasTransport := r.Network != "" || len(r.Ports) > 0 || len(r.ZapretL7) > 0
		if len(r.Domains)+len(r.IPs)+len(r.Sets)+len(r.Lists) == 0 && !hasTransport {
			return c, ruleError(i, "matchers", "No action target specified. Add a domain, IP/CIDR, set, list, or transport filter - one field is enough.")
		}
		for j, value := range r.IPs {
			v, err := normalizeIP(strings.TrimSpace(value))
			if err != nil {
				return c, ruleError(i, "ips", "Invalid IP/CIDR \"%s\". Examples: 1.1.1.1 or 10.0.0.0/8.", value)
			}
			r.IPs[j] = v
		}
		r.IPs = uniqueStrings(r.IPs)
		for j, set := range r.Sets {
			set = strings.ToLower(strings.TrimSpace(set))
			if !validGeoSelector(set) {
				return c, ruleError(i, "sets", "Invalid set \"%s\". Select a set from the list.", set)
			}
			r.Sets[j] = set
		}
		r.Sets = uniqueStrings(r.Sets)
		for j, listName := range r.Lists {
			listName = strings.TrimSpace(listName)
			if !validRuleListName(listName) {
				return c, ruleError(i, "lists", "Invalid list name \"%s\".", listName)
			}
			if _, ok := definedLists[listName]; !ok {
				return c, ruleError(i, "lists", "List \"%s\" is not defined. Add it in Settings -> Remote lists.", listName)
			}
			r.Lists[j] = listName
		}
		r.Lists = uniqueStrings(r.Lists)
		switch r.Action {
		case "direct", "block", "zapret":
			if r.Action == "zapret" {
				hasZapret = true
				if !isZapretUDPOnlyRule(*r) {
					needsZapretArgs = true
				}
				if len(r.ZapretL7) > 0 && !zapretL7MatchesNetwork(r.ZapretL7, r.Network) {
					return c, ruleError(i, "zapretL7", "Selected L7 protocols do not match network \"%s\".", r.Network)
				}
			}
			// Dormant server bindings are intentionally preserved on non-proxy rules
			// so toggling actions keeps the selection, but stored IDs must stay valid
			// because SyncServers/CheckServerPrune retain every stored reference.
			if err := validateRuleServerRefs(stored.NodeRef, stored.NodeRefs); err != nil {
				return c, ruleError(i, "action", "%s", err.Error())
			}
		case "proxy":
			selectors := 0
			if r.Node != "" {
				selectors++
			}
			if r.NodeRef != "" {
				selectors++
			}
			if len(r.NodeRefs) > 0 {
				selectors++
			}
			if selectors != 1 {
				return c, ruleError(i, "action", "For the \"VPN\" action, select a connection with the \"Select server\" button.")
			}
			if err := validateRuleServerRefs(r.NodeRef, r.NodeRefs); err != nil {
				return c, ruleError(i, "action", "%s", err.Error())
			}
			if len(r.NodeRefs) == 1 {
				r.NodeRef, r.NodeRefs = r.NodeRefs[0], nil
			}
			if len(r.NodeRefs) > 1 {
				multiGroups++
				for _, ref := range r.NodeRefs {
					groupRefs[ref] = true
				}
				if r.Selection == nil {
					r.Selection = &SelectionSettings{Mode: "priority"}
				}
				if r.Selection.Mode == "" {
					r.Selection.Mode = "priority"
				}
				switch r.Selection.Mode {
				case "priority", "ping":
					// Dormant selection.url is intentionally preserved across mode switches
					// and stripped by Rule.Active(); only "url" mode validates and uses it.
				case "url":
					if r.Selection.URL == "" {
						r.Selection.URL = DefaultProbeURL
					}
					u, err := url.Parse(r.Selection.URL)
					if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.Fragment != "" || len(r.Selection.URL) > 2048 || strings.ContainsAny(r.Selection.URL, "\r\n\t ") {
						return c, ruleError(i, "url", "Specify the full probe address starting with http:// or https://.")
					}
				default:
					return c, ruleError(i, "selection", "Select a server probing method.")
				}
			}

		default:
			return c, ruleError(i, "action", "Select a rule action.")
		}
		for j, domain := range r.Domains {
			normalized, ok := normalizeDomain(domain)
			if !ok {
				return c, ruleError(i, "domains", "Invalid domain \"%s\". Specify a site name (e.g. example.com or *.example.com) without a path; use punycode for non-ASCII names.", normalized)
			}
			r.Domains[j] = normalized
		}
		r.Domains = uniqueStrings(r.Domains)
		stored.Name = r.Name
		if stored.Conditions == nil || stored.Conditions.Domains {
			stored.Domains = r.Domains
		}
		if stored.Conditions == nil || stored.Conditions.IPs {
			stored.IPs = r.IPs
		}
		if stored.Conditions == nil || stored.Conditions.Sets {
			stored.Sets = r.Sets
		}
		if stored.Conditions == nil || stored.Conditions.Lists {
			stored.Lists = r.Lists
		}
		if stored.Conditions == nil || stored.Conditions.TransportEnabled() {
			stored.Network = r.Network
			stored.Ports = r.Ports
			if stored.Action == "zapret" {
				stored.ZapretL7 = r.ZapretL7
			}
		}
		if stored.Action == "proxy" {
			stored.Node, stored.NodeRef, stored.NodeRefs = r.Node, r.NodeRef, r.NodeRefs
			if len(r.NodeRefs) > 1 {
				if stored.Selection == nil {
					stored.Selection = r.Selection
				} else if stored.Selection.Mode == "" {
					stored.Selection.Mode = r.Selection.Mode
				}
			}
		}
	}
	if multiGroups > 16 || len(groupRefs) > 64 {
		return c, fmt.Errorf("at most 16 multi-server rules and 64 checked servers are supported")
	}
	if multiGroups > 0 && (c.SOCKSPort == HealthAPIPort || c.SOCKSPort == HealthSOCKSPort) {
		return c, fmt.Errorf("SOCKS port conflicts with server health monitoring")
	}
	if hasZapret && (!regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,15}$`).MatchString(c.WANInterface) || (needsZapretArgs && len(c.ZapretArgs) == 0)) {
		return c, fmt.Errorf("zapret requires wanInterface (Linux device name) and zapretArgs")
	}
	// The marked Zapret outbound preserves ordered domain exceptions.
	if len(c.ZapretArgs) > 64 {
		return c, fmt.Errorf("at most 64 Zapret arguments are supported")
	}
	if len(c.ZapretUDPArgs) > 64 {
		return c, fmt.Errorf("at most 64 Zapret UDP arguments are supported")
	}
	if !hasZapret {
		return c, nil
	}
	filters := map[string]bool{}
	for _, arg := range c.ZapretArgs {
		allowed := strings.HasPrefix(arg, "--filter-tcp=") || strings.HasPrefix(arg, "--filter-udp=") || strings.HasPrefix(arg, "--dpi-desync=") || strings.HasPrefix(arg, "--dpi-desync-")
		if !allowed || len(arg) > 8192 || strings.ContainsAny(arg, "\x00\r\n") || strings.HasPrefix(arg, "--dpi-desync-fwmark") {
			return c, fmt.Errorf("invalid or reserved zapret argument")
		}
		for _, protocol := range []string{"tcp", "udp"} {
			if strings.HasPrefix(arg, "--filter-"+protocol+"=") {
				if filters[protocol] {
					return c, fmt.Errorf("duplicate Zapret port filter")
				}
				filters[protocol] = true
				if _, err := portFilter(strings.TrimPrefix(arg, "--filter-"+protocol+"="), protocol); err != nil {
					return c, err
				}
			}
		}
	}
	if err := validateZapretUDPArgs(c.ZapretUDPArgs); err != nil {
		return c, err
	}
	return c, nil
}

var allowedZapretL7 = map[string]string{
	"http":      "tcp",
	"tls":       "tcp",
	"quic":      "udp",
	"wireguard": "udp",
	"dht":       "udp",
	"discord":   "udp",
	"stun":      "udp",
	"unknown":   "both",
}

// Domainless L7 protocols never carry SNI/Host metadata that Xray can sniff
// for domain-based routing, so raw-IP UDP flows require IP scope or a trailing
// UDP fallback rule.
var domainlessZapretL7 = map[string]bool{
	"wireguard": true,
	"dht":       true,
	"discord":   true,
	"stun":      true,
	"unknown":   true,
}

func domainlessL7Protocols(l7 []string, network string) (tcp, udp []string) {
	allowTCP := network == "" || strings.Contains(network, "tcp")
	allowUDP := network == "" || strings.Contains(network, "udp")
	for _, proto := range l7 {
		if !domainlessZapretL7[proto] {
			continue
		}
		switch allowedZapretL7[proto] {
		case "tcp":
			if allowTCP {
				tcp = append(tcp, proto)
			}
		case "udp":
			if allowUDP {
				udp = append(udp, proto)
			}
		case "both":
			if allowTCP {
				tcp = append(tcp, proto)
			}
			if allowUDP {
				udp = append(udp, proto)
			}
		}
	}
	return tcp, udp
}

func validateDomainlessZapretDefault(defaultAction string, ruleIndex int, r Rule, expandedIPCount int) error {
	if defaultAction != "block" || r.Action != "zapret" || expandedIPCount > 0 {
		return nil
	}
	dlTCP, dlUDP := domainlessL7Protocols(r.ZapretL7, r.Network)
	domainless := uniqueStrings(append(dlTCP, dlUDP...))
	if len(domainless) == 0 {
		return nil
	}
	return ruleError(ruleIndex, "zapretL7", "Domainless Zapret L7 protocol(s) (%s) require explicit destination IP/CIDR or IP sets/lists when default action is \"block\". Add destination IPs/IP sets or switch default action to \"direct\".", strings.Join(domainless, ", "))
}

func defaultZapretUDPArgs() []string {
	return []string{"--dpi-desync=fake", "--dpi-desync-repeats=6"}
}

func normalizeNetworkSpec(raw string) (string, error) {
	cleaned := strings.ToLower(strings.TrimSpace(raw))
	if cleaned == "" {
		return "", nil
	}
	hasTCP, hasUDP := false, false
	for _, part := range strings.Split(cleaned, ",") {
		tok := strings.TrimSpace(part)
		switch tok {
		case "tcp":
			hasTCP = true
		case "udp":
			hasUDP = true
		default:
			return "", fmt.Errorf("invalid network %q", raw)
		}
	}
	switch {
	case hasTCP && hasUDP:
		return "tcp,udp", nil
	case hasTCP:
		return "tcp", nil
	case hasUDP:
		return "udp", nil
	default:
		return "", fmt.Errorf("invalid network %q", raw)
	}
}

func normalizePorts(raw []string) ([]string, error) {
	out := []string{}
	for _, entry := range raw {
		for _, piece := range strings.Split(entry, ",") {
			token := strings.TrimSpace(piece)
			if token == "" {
				continue
			}
			bounds := strings.Split(token, "-")
			if len(bounds) > 2 {
				return nil, fmt.Errorf("Invalid port or range \"%s\". Examples: 443 or 19294-19344.", token)
			}
			start, err := parseStrictPort(bounds[0])
			if err != nil {
				return nil, fmt.Errorf("Invalid port \"%s\". Ports must be between 1 and 65535.", token)
			}
			if len(bounds) == 1 {
				out = append(out, strconv.Itoa(start))
				continue
			}
			end, err := parseStrictPort(bounds[1])
			if err != nil || end < start {
				return nil, fmt.Errorf("Invalid port range \"%s\". Use start-end within 1..65535 with start <= end.", token)
			}
			if start == end {
				out = append(out, strconv.Itoa(start))
			} else {
				out = append(out, strconv.Itoa(start)+"-"+strconv.Itoa(end))
			}
		}
	}
	out = uniqueStrings(out)
	if len(out) > 64 {
		return nil, fmt.Errorf("At most 64 port entries are supported.")
	}
	return out, nil
}

func parseStrictPort(s string) (int, error) {
	s = strings.TrimSpace(s)
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 || strconv.Itoa(p) != s {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return p, nil
}

func normalizeZapretL7(raw []string) ([]string, error) {
	out := []string{}
	for _, entry := range raw {
		for _, piece := range strings.Split(entry, ",") {
			proto := strings.ToLower(strings.TrimSpace(piece))
			if proto == "" {
				continue
			}
			if _, ok := allowedZapretL7[proto]; !ok {
				return nil, fmt.Errorf("Invalid Zapret L7 protocol \"%s\". Allowed: http, tls, quic, wireguard, dht, discord, stun, unknown.", proto)
			}
			out = append(out, proto)
		}
	}
	return uniqueStrings(out), nil
}

func zapretL7MatchesNetwork(l7 []string, network string) bool {
	allowTCP := network == "" || strings.Contains(network, "tcp")
	allowUDP := network == "" || strings.Contains(network, "udp")
	for _, proto := range l7 {
		switch allowedZapretL7[proto] {
		case "tcp":
			if allowTCP {
				return true
			}
		case "udp":
			if allowUDP {
				return true
			}
		case "both":
			if allowTCP || allowUDP {
				return true
			}
		}
	}
	return false
}

func deriveNetworkFromZapretL7(l7 []string) string {
	hasTCP, hasUDP := false, false
	for _, proto := range l7 {
		switch allowedZapretL7[proto] {
		case "tcp":
			hasTCP = true
		case "udp":
			hasUDP = true
		case "both":
			hasTCP, hasUDP = true, true
		}
	}
	switch {
	case hasTCP && hasUDP:
		return "tcp,udp"
	case hasTCP:
		return "tcp"
	case hasUDP:
		return "udp"
	default:
		return ""
	}
}

// resolveInlineZapretL7 computes the effective inline network, whether inline
// rule emission is skipped (deferred to trailing fallback), and whether a rule
// compiles to a pure-L4 barrier. Both compileRoutingPlan and shadowing analysis
// share this helper so their rules stay in sync.
func resolveInlineZapretL7(r Rule, hasDomains, hasIPs bool) (network string, skipInline, pureL4 bool) {
	network = r.Network
	if hasDomains || hasIPs || len(r.Domains) > 0 || len(r.IPs) > 0 || len(r.Sets) > 0 || len(r.Lists) > 0 {
		return network, false, false
	}
	if r.Action == "zapret" && len(r.ZapretL7) > 0 {
		allowTCP := r.Network == "" || strings.Contains(r.Network, "tcp")
		hasDomainBearingTCP := false
		for _, proto := range r.ZapretL7 {
			if allowedZapretL7[proto] == "tcp" && !domainlessZapretL7[proto] {
				hasDomainBearingTCP = true
				break
			}
		}
		dlTCP, dlUDP := domainlessL7Protocols(r.ZapretL7, r.Network)
		if len(dlTCP) > 0 || len(dlUDP) > 0 {
			// Defer domainless TCP/UDP to the trailing fallback so it never
			// hijacks later VPN/block rules or creates an L4 barrier. Keep
			// explicit domain-bearing TCP inline if present.
			if allowTCP && hasDomainBearingTCP {
				network = "tcp"
			} else {
				return "", true, false
			}
		} else if network == "" {
			network = deriveNetworkFromZapretL7(r.ZapretL7)
		}
	}
	port := strings.Join(r.Ports, ",")
	return network, false, network != "" || port != ""
}

func isZapretUDPOnlyRule(r Rule) bool {
	if len(r.Domains)+len(r.IPs)+len(r.Sets)+len(r.Lists) > 0 {
		return false
	}
	if r.Network == "udp" {
		return true
	}
	if r.Network == "" && len(r.ZapretL7) > 0 {
		for _, proto := range r.ZapretL7 {
			if allowedZapretL7[proto] != "udp" {
				return false
			}
		}
		return true
	}
	return false
}

func validateZapretUDPArgs(args []string) error {
	tcpOnlyDesync := map[string]bool{
		"multisplit":    true,
		"multidisorder": true,
		"split":         true,
		"split2":        true,
		"disorder":      true,
		"disorder2":     true,
		"fakedsplit":    true,
		"fakeddisorder": true,
		"hostfakesplit": true,
		"syndata":       true,
	}
	tcpOnlyFooling := map[string]bool{
		"badseq":    true,
		"md5sig":    true,
		"datanoack": true,
		"ts":        true,
	}
	for _, arg := range args {
		allowed := strings.HasPrefix(arg, "--dpi-desync=") || strings.HasPrefix(arg, "--dpi-desync-")
		if !allowed || len(arg) > 8192 || strings.ContainsAny(arg, "\x00\r\n") || strings.HasPrefix(arg, "--dpi-desync-fwmark") {
			return fmt.Errorf("invalid or reserved zapretUdpArgs argument")
		}
		if strings.HasPrefix(arg, "--dpi-desync-split-") || strings.HasPrefix(arg, "--dpi-desync-badseq-") {
			return fmt.Errorf("TCP-only flag %q is not allowed in zapretUdpArgs", arg)
		}
		if strings.HasPrefix(arg, "--dpi-desync=") {
			for _, mode := range strings.Split(strings.TrimPrefix(arg, "--dpi-desync="), ",") {
				if tcpOnlyDesync[strings.TrimSpace(mode)] {
					return fmt.Errorf("TCP-only desync mode %q is not allowed in zapretUdpArgs", mode)
				}
			}
		}
		if strings.HasPrefix(arg, "--dpi-desync-fooling=") {
			for _, mode := range strings.Split(strings.TrimPrefix(arg, "--dpi-desync-fooling="), ",") {
				if tcpOnlyFooling[strings.TrimSpace(mode)] {
					return fmt.Errorf("TCP-only fooling mode %q is not allowed in zapretUdpArgs", mode)
				}
			}
		}
	}
	return nil
}

func zapretNonFilterArgs(args []string) []string {
	out := make([]string, 0, len(args))
	for _, arg := range args {
		if strings.HasPrefix(arg, "--filter-tcp=") || strings.HasPrefix(arg, "--filter-udp=") {
			continue
		}
		out = append(out, arg)
	}
	return out
}

func normalizeDomain(raw string) (string, bool) {
	original := strings.ToLower(strings.TrimSpace(raw))
	domain := original
	switch {
	case strings.HasPrefix(domain, "domain:"):
		domain = strings.TrimPrefix(domain, "domain:")
	case strings.HasPrefix(domain, "*."):
		domain = strings.TrimPrefix(domain, "*.")
	case strings.HasPrefix(domain, "."):
		domain = strings.TrimPrefix(domain, ".")
	}
	domain = strings.TrimSuffix(domain, ".")
	if !validDomain(domain) {
		return original, false
	}
	return domain, true
}

func validateRuleServerRefs(nodeRef string, nodeRefs []string) error {
	if len(nodeRefs) > 16 {
		return errors.New("A single rule can contain at most 16 servers.")
	}
	seenRefs := map[string]bool{}
	for _, ref := range nodeRefs {
		if !serverRefPattern.MatchString(ref) || seenRefs[ref] {
			return errors.New("Server list contains an invalid or duplicate reference. Select servers again.")
		}
		seenRefs[ref] = true
	}
	if nodeRef != "" {
		if !serverRefPattern.MatchString(nodeRef) || seenRefs[nodeRef] {
			return errors.New("Server list contains an invalid or duplicate reference. Select servers again.")
		}
	}
	return nil
}

func validDomain(s string) bool {
	if len(s) > 253 || net.ParseIP(s) != nil {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// ErrInterruptedSave identifies a saved-pair recovery failure under the state lock.
var ErrInterruptedSave = errors.New("configuration recovery required")

// interruptedSaveError carries ErrInterruptedSave for errors.Is without
// leaking the sentinel text into the operator-facing message.
type interruptedSaveError struct{ cause error }

func (e *interruptedSaveError) Error() string   { return e.cause.Error() }
func (e *interruptedSaveError) Unwrap() []error { return []error{e.cause, ErrInterruptedSave} }

// LockConfiguration covers reading config.json through catalogue reconciliation.
// Use a separate inode because saving replaces config.json by rename. The lock
// order is router ui.lock, configuration lock, then catalogue lock; core sync
// never reacquires the configuration lock.
func LockConfiguration(configPath string, nonblocking bool) (func(), error) {
	f, err := os.OpenFile(filepath.Join(filepath.Dir(configPath), ".state.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil, errors.New("configuration lock must be a regular file")
	}
	flags := syscall.LOCK_EX
	if nonblocking {
		flags |= syscall.LOCK_NB
	}
	if err := syscall.Flock(int(f.Fd()), flags); err != nil {
		f.Close()
		return nil, err
	}
	if err := resolveSavedPair(configPath); err != nil {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
		return nil, &interruptedSaveError{cause: err}
	}
	return func() { syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, nil
}
