package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	ListsDataPath                = "/etc/nadkop/lists"
	MaxRuleLists                 = 16
	MaxRuleListFileBytes         = 2 << 20
	MaxRuleListEntries           = 50000
	DefaultRuleListIntervalHours = 24
	maxRuleListURLBytes          = 2048
	maxRuleListRedirects         = 5
)

// RuleList defines a reusable remote plain-text list of domains or IP/CIDR entries.
type RuleList struct {
	Name          string `json:"name"`
	URL           string `json:"url"`
	Kind          string `json:"kind"` // "domains" or "ips"
	AutoUpdate    bool   `json:"autoUpdate,omitempty"`
	IntervalHours int    `json:"intervalHours,omitempty"` // 0 = default 24h, 1..168
}

// RuleListStatus describes the installed state of a configured remote list.
type RuleListStatus struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Count     int    `json:"count"`
	UpdatedAt int64  `json:"updatedAt,omitempty"`
	Available bool   `json:"available"`
	Error     string `json:"error,omitempty"`
}

var blockedFetchPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("fc00::/18"),
	netip.MustParsePrefix("2001:db8::/32"),
}

func RuleListInterval(list RuleList) time.Duration {
	if list.IntervalHours <= 0 {
		return DefaultRuleListIntervalHours * time.Hour
	}
	return time.Duration(list.IntervalHours) * time.Hour
}

func HasAutoUpdateRuleLists(c Config) bool {
	for _, list := range c.Lists {
		if list.AutoUpdate {
			return true
		}
	}
	return false
}

func defaultListsPathForGeo(geoPath string) string {
	if geoPath == "" {
		return ListsDataPath
	}
	return filepath.Join(filepath.Dir(filepath.Clean(geoPath)), "lists")
}

func validRuleListName(name string) bool {
	return name != "" && len(name) <= 64 && namePattern.MatchString(name) && filepath.Base(name) == name
}

func validateRuleListURLSyntax(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || len(raw) > maxRuleListURLBytes || strings.ContainsAny(raw, "\r\n\t ") {
		return nil, errors.New("rule list URL must be HTTPS without userinfo or fragment")
	}
	return u, nil
}

func validateRuleListFetchURL(raw string) (*url.URL, error) {
	u, err := validateRuleListURLSyntax(raw)
	if err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
		if isBlockedFetchIP(ip) {
			return nil, errors.New("rule list target IP is blocked")
		}
	}
	return u, nil
}

func isBlockedFetchIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return true
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() || !ip.IsGlobalUnicast() {
		return true
	}
	for _, prefix := range blockedFetchPrefixes {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func newSafeListHTTPClient() *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 15 * time.Second}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, errors.New("invalid rule list target address")
			}
			var addrs []netip.Addr
			if ip, err := netip.ParseAddr(host); err == nil {
				addrs = []netip.Addr{ip}
			} else {
				addrs, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
				if err != nil || len(addrs) == 0 {
					return nil, errors.New("failed to resolve rule list host")
				}
			}
			// Reject the host if any resolved address is non-public/reserved, and
			// dial the validated IP directly to prevent DNS rebinding TOCTOU.
			for _, ip := range addrs {
				if isBlockedFetchIP(ip) {
					return nil, errors.New("rule list resolved to a blocked IP address")
				}
			}
			var lastErr error
			for _, ip := range addrs {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  10 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
		DisableKeepAlives:      true,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   20 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > maxRuleListRedirects {
				return errors.New("too many rule list redirects")
			}
			if _, err := validateRuleListFetchURL(req.URL.String()); err != nil {
				return errors.New("invalid rule list redirect")
			}
			return nil
		},
	}
}

// ParseRuleList validates and normalizes a plain-text remote rule list.
// Domain lists emit only domain: or full: tokens so they stay Zapret-compatible.
func ParseRuleList(data []byte, kind string) ([]string, error) {
	if kind != "domains" && kind != "ips" {
		return nil, fmt.Errorf("invalid rule list kind %q", kind)
	}
	if len(data) > MaxRuleListFileBytes {
		return nil, errors.New("rule list exceeds 2 MiB size limit")
	}
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		return nil, errors.New("rule list must be valid UTF-8 plain text")
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	lines := strings.Split(text, "\n")
	entries := make([]string, 0, min(len(lines), 1024))
	seen := map[string]bool{}
	rawCount := 0
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		rawCount++
		if rawCount > MaxRuleListEntries {
			return nil, fmt.Errorf("rule list exceeds %d entries limit", MaxRuleListEntries)
		}
		var normalized string
		if kind == "domains" {
			var err error
			normalized, err = normalizeRuleListDomain(line)
			if err != nil {
				return nil, fmt.Errorf("rule list line %d: %w", i+1, err)
			}
		} else {
			var err error
			normalized, err = normalizeIP(line)
			if err != nil {
				return nil, fmt.Errorf("rule list line %d: invalid IP/CIDR", i+1)
			}
		}
		if !seen[normalized] {
			seen[normalized] = true
			entries = append(entries, normalized)
		}
	}
	if len(entries) == 0 {
		return nil, errors.New("rule list contains no entries")
	}
	return entries, nil
}

func normalizeRuleListDomain(line string) (string, error) {
	lower := strings.ToLower(strings.TrimSpace(line))
	switch {
	case strings.HasPrefix(lower, "full:"):
		host := strings.TrimSuffix(strings.TrimPrefix(lower, "full:"), ".")
		if !validDomain(host) {
			return "", errors.New("invalid full domain entry")
		}
		return "full:" + host, nil
	case strings.HasPrefix(lower, "domain:"):
		host := strings.TrimSuffix(strings.TrimPrefix(lower, "domain:"), ".")
		if !validDomain(host) {
			return "", errors.New("invalid domain entry")
		}
		return "domain:" + host, nil
	case strings.HasPrefix(lower, "regexp:") || strings.HasPrefix(lower, "keyword:"):
		return "", errors.New("regexp and keyword entries are not supported")
	default:
		host, ok := normalizeDomain(lower)
		if !ok {
			return "", errors.New("invalid domain entry")
		}
		return "domain:" + host, nil
	}
}

func formatRuleList(entries []string) []byte {
	return []byte(strings.Join(entries, "\n") + "\n")
}

// InstallRuleListFile parses, validates, and atomically writes <listsDir>/<name>.txt.
// Returns (changed, entries, err). On error any existing file is preserved intact.
func InstallRuleListFile(listsDir string, list RuleList, data []byte) (bool, []string, error) {
	if !validRuleListName(list.Name) {
		return false, nil, fmt.Errorf("invalid rule list name %q", list.Name)
	}
	entries, err := ParseRuleList(data, list.Kind)
	if err != nil {
		return false, nil, err
	}
	formatted := formatRuleList(entries)
	if err := os.MkdirAll(listsDir, 0700); err != nil {
		return false, nil, err
	}
	lock, err := os.OpenFile(filepath.Join(listsDir, ".update.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return false, nil, err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return false, nil, err
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	target := filepath.Join(listsDir, list.Name+".txt")
	if existing, err := os.ReadFile(target); err == nil && bytes.Equal(existing, formatted) {
		return false, entries, nil
	}
	tmp, err := os.CreateTemp(listsDir, ".list-*.tmp")
	if err != nil {
		return false, nil, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return false, nil, err
	}
	if _, err := tmp.Write(formatted); err != nil {
		tmp.Close()
		return false, nil, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return false, nil, err
	}
	if err := tmp.Close(); err != nil {
		return false, nil, err
	}
	if err := os.Rename(tmpName, target); err != nil {
		return false, nil, err
	}
	dir, err := os.Open(listsDir)
	if err != nil {
		return true, entries, err
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return true, entries, err
	}
	return true, entries, nil
}

// ReadRuleListFile safely reads and validates <listsDir>/<name>.txt.
func ReadRuleListFile(listsDir string, list RuleList) ([]string, int64, error) {
	if !validRuleListName(list.Name) {
		return nil, 0, fmt.Errorf("invalid rule list name %q", list.Name)
	}
	base, err := os.OpenFile(filepath.Clean(listsDir), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, 0, fmt.Errorf("rule list %q is not downloaded yet; update remote lists in Settings", list.Name)
	}
	defer base.Close()
	fd, err := syscall.Openat(int(base.Fd()), list.Name+".txt", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, 0, fmt.Errorf("rule list %q is missing; update remote lists in Settings", list.Name)
	}
	file := os.NewFile(uintptr(fd), list.Name+".txt")
	defer file.Close()
	st, err := file.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, 0, fmt.Errorf("rule list %q must be a regular file", list.Name)
	}
	data, err := io.ReadAll(io.LimitReader(file, MaxRuleListFileBytes+1))
	if err != nil || len(data) > MaxRuleListFileBytes {
		return nil, 0, fmt.Errorf("rule list %q exceeds 2 MiB size limit or cannot be read", list.Name)
	}
	entries, err := ParseRuleList(data, list.Kind)
	if err != nil {
		return nil, 0, fmt.Errorf("rule list %q is invalid: %w", list.Name, err)
	}
	return entries, st.ModTime().Unix(), nil
}

// RuleListStatuses reports installation state for each configured rule list.
func RuleListStatuses(lists []RuleList, listsDir string) []RuleListStatus {
	statuses := make([]RuleListStatus, 0, len(lists))
	for _, list := range lists {
		st := RuleListStatus{Name: list.Name, Kind: list.Kind}
		entries, updatedAt, err := ReadRuleListFile(listsDir, list)
		if err != nil {
			st.Error = err.Error()
		} else {
			st.Available = true
			st.Count = len(entries)
			st.UpdatedAt = updatedAt
		}
		statuses = append(statuses, st)
	}
	return statuses
}

func fetchRuleList(ctx context.Context, list RuleList, client *http.Client) ([]byte, error) {
	return fetchRuleListWith(ctx, list, client, validateRuleListFetchURL)
}

func fetchRuleListWith(ctx context.Context, list RuleList, client *http.Client, validate func(string) (*url.URL, error)) ([]byte, error) {
	if _, err := validate(list.URL); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "GET", list.URL, nil)
	if err != nil {
		return nil, errors.New("invalid rule list request")
	}
	req.Header.Set("User-Agent", "Nadkop/0.4")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to download rule list %q", list.Name)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("rule list %q download: HTTP %d", list.Name, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxRuleListFileBytes+1))
	if err != nil || len(data) > MaxRuleListFileBytes {
		return nil, fmt.Errorf("rule list %q read error or 2 MiB size limit exceeded", list.Name)
	}
	return data, nil
}

func validateListAgainstRules(c Config, list RuleList, entries []string) error {
	if list.Kind == "domains" {
		for _, r := range c.Rules {
			active := r.Active()
			if active.Action != "zapret" {
				continue
			}
			for _, ref := range active.Lists {
				if ref != list.Name {
					continue
				}
				for _, d := range entries {
					if !strings.HasPrefix(d, "domain:") && !strings.HasPrefix(d, "full:") {
						return fmt.Errorf("list %q contains Zapret-incompatible domain entry", list.Name)
					}
				}
			}
		}
	}
	return nil
}

// UpdateRuleList downloads, validates against active rules, and atomically installs one list.
func UpdateRuleList(ctx context.Context, c Config, listsDir string, list RuleList) (bool, error) {
	return updateRuleListWith(ctx, c, listsDir, list, newSafeListHTTPClient(), validateRuleListFetchURL)
}

func updateRuleListWithClient(ctx context.Context, c Config, listsDir string, list RuleList, client *http.Client) (bool, error) {
	return updateRuleListWith(ctx, c, listsDir, list, client, validateRuleListFetchURL)
}

func updateRuleListWith(ctx context.Context, c Config, listsDir string, list RuleList, client *http.Client, validate func(string) (*url.URL, error)) (bool, error) {
	if !validRuleListName(list.Name) {
		return false, fmt.Errorf("invalid rule list name %q", list.Name)
	}
	data, err := fetchRuleListWith(ctx, list, client, validate)
	if err != nil {
		return false, err
	}
	entries, err := ParseRuleList(data, list.Kind)
	if err != nil {
		return false, fmt.Errorf("list %q was not updated: %w", list.Name, err)
	}
	if err := validateListAgainstRules(c, list, entries); err != nil {
		return false, fmt.Errorf("list %q was not updated: %w", list.Name, err)
	}
	changed, _, err := InstallRuleListFile(listsDir, list, data)
	return changed, err
}

// UpdateRuleLists updates all configured remote lists atomically.
// Failed fetches preserve their previous valid files; returns whether any list changed.
func UpdateRuleLists(ctx context.Context, c Config, listsDir string) (bool, error) {
	return updateRuleListsWithClient(ctx, c, listsDir, newSafeListHTTPClient())
}

func updateRuleListsWithClient(ctx context.Context, c Config, listsDir string, client *http.Client) (bool, error) {
	anyChanged := false
	var firstErr error
	for _, list := range c.Lists {
		if err := ctx.Err(); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			break
		}
		changed, err := updateRuleListWithClient(ctx, c, listsDir, list, client)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		anyChanged = anyChanged || changed
	}
	return anyChanged, firstErr
}
