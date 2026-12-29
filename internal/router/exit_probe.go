package router

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"nadkop/internal/core"
)

const (
	defaultTraceURL     = "https://1.1.1.1/cdn-cgi/trace"
	exitProbeTimeout    = 6 * time.Second
	maxTraceBodyBytes   = 8 << 10
	maxURLProbeBodyRead = 4 << 10
)

var (
	exitProbeFakeDNSPrefixV4 = netip.MustParsePrefix("198.18.0.0/15")
	exitProbeFakeDNSPrefixV6 = netip.MustParsePrefix("fc00::/18")
	exitProbeCGNATPrefix     = netip.MustParsePrefix("100.64.0.0/10")
)

// ExitCheckResult reports the result of an on-demand VPN exit IP/country check
// or custom URL probe through a selected node's Xray outbound.
type ExitCheckResult struct {
	OK          bool   `json:"ok"`
	ExitIP      string `json:"exitIP,omitempty"`
	CountryCode string `json:"countryCode,omitempty"`
	StatusCode  int    `json:"statusCode,omitempty"`
	FinalURL    string `json:"finalURL,omitempty"`
	LatencyMS   int64  `json:"latencyMs"`
	Error       string `json:"error,omitempty"`
}

type exitProbeOptions struct {
	traceURL  string
	timeout   time.Duration
	tlsConfig *tls.Config
}

func (o exitProbeOptions) withDefaults() exitProbeOptions {
	if o.traceURL == "" {
		o.traceURL = defaultTraceURL
	}
	if o.timeout <= 0 {
		o.timeout = exitProbeTimeout
	}
	return o
}

func validateExitCheckRequest(r request) (mode, target string, err error) {
	if len(r.Refs) < 1 || len(r.Refs) > 4 {
		return "", "", errors.New("Check 1 to 4 servers per request")
	}
	seen := map[string]bool{}
	for _, ref := range r.Refs {
		if len(ref) != 36 || !strings.HasPrefix(ref, "srv_") || strings.Trim(ref[4:], "0123456789abcdef") != "" || seen[ref] {
			return "", "", errors.New("Invalid server reference")
		}
		seen[ref] = true
	}
	mode = r.Mode
	if mode == "" {
		mode = "exit"
	}
	switch mode {
	case "exit":
		return "exit", defaultTraceURL, nil
	case "url":
		u, err := validateExitProbeURL(r.URL)
		if err != nil {
			return "", "", err
		}
		return "url", u, nil
	default:
		return "", "", errors.New("Unknown exit check mode")
	}
}

func isDisallowedProbeAddr(addr netip.Addr) bool {
	if addr.Zone() != "" {
		return true
	}
	addr = addr.Unmap()
	return addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		exitProbeCGNATPrefix.Contains(addr) ||
		exitProbeFakeDNSPrefixV4.Contains(addr) ||
		exitProbeFakeDNSPrefixV6.Contains(addr)
}

func validateExitProbeURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 2048 || strings.ContainsAny(raw, "\r\n\t ") {
		return "", errors.New("Specify a valid HTTP or HTTPS URL")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return "", errors.New("URL must not contain control characters")
		}
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.Fragment != "" {
		return "", errors.New("Specify a valid HTTP or HTTPS URL without credentials or fragment")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return "", errors.New("Specify a valid HTTP or HTTPS URL")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".lan") ||
		strings.HasSuffix(host, ".home.arpa") {
		return "", errors.New("Local and LAN hostnames are not allowed")
	}
	if strings.Contains(host, "%") {
		return "", errors.New("IPv6 zone identifiers are not allowed")
	}
	if addr, err := netip.ParseAddr(host); err == nil && isDisallowedProbeAddr(addr) {
		return "", errors.New("Private, loopback, and reserved IP ranges are not allowed")
	}
	return u.String(), nil
}

func parseTraceOutput(body []byte) (exitIP, countryCode string, err error) {
	for _, rawLine := range strings.Split(string(body), "\n") {
		line := strings.TrimSpace(rawLine)
		if key, val, ok := strings.Cut(line, "="); ok {
			val = strings.TrimSpace(val)
			switch key {
			case "ip":
				if addr, parseErr := netip.ParseAddr(val); parseErr == nil {
					exitIP = addr.String()
				}
			case "loc":
				upper := strings.ToUpper(val)
				if len(upper) == 2 && isASCIIAlphaNum(upper[0]) && isASCIIAlphaNum(upper[1]) {
					countryCode = upper
				}
			}
		}
	}
	if exitIP == "" {
		return "", "", errors.New("Trace endpoint did not return an exit IP")
	}
	return exitIP, countryCode, nil
}

func isASCIIAlphaNum(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func newProbeSOCKSClient(manifest core.HealthManifest, member core.HealthMember, opts exitProbeOptions) (*http.Client, *http.Transport) {
	proxy := &url.URL{
		Scheme: "socks5",
		Host:   manifest.SOCKS,
		User:   url.UserPassword(member.ID, manifest.Password),
	}
	transport := &http.Transport{
		Proxy:                  http.ProxyURL(proxy),
		DisableKeepAlives:      true,
		TLSClientConfig:        opts.tlsConfig,
		TLSHandshakeTimeout:    4 * time.Second,
		ResponseHeaderTimeout:  opts.timeout,
		MaxResponseHeaderBytes: 64 << 10,
	}
	client := &http.Client{
		Transport:     transport,
		Timeout:       opts.timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return client, transport
}

func probeErrorReason(err error) string {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "Timed out"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "Timed out"
	}
	return "Connection error"
}

func probeExitTrace(ctx context.Context, manifest core.HealthManifest, member core.HealthMember, opts exitProbeOptions) ExitCheckResult {
	opts = opts.withDefaults()
	if member.Tag == "" {
		return ExitCheckResult{Error: "Not in subscription"}
	}
	client, transport := newProbeSOCKSClient(manifest, member, opts)
	defer transport.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, opts.traceURL, nil)
	if err != nil {
		return ExitCheckResult{Error: "Invalid trace URL"}
	}
	req.Header.Set("User-Agent", "Nadkop/0.5")

	start := time.Now()
	resp, err := client.Do(req)
	latency := time.Since(start).Milliseconds()
	if err != nil {
		return ExitCheckResult{LatencyMS: latency, Error: probeErrorReason(err)}
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ExitCheckResult{StatusCode: resp.StatusCode, LatencyMS: latency, Error: fmt.Sprintf("HTTP %d", resp.StatusCode)}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTraceBodyBytes+1))
	latency = time.Since(start).Milliseconds()
	if err != nil || len(body) > maxTraceBodyBytes {
		return ExitCheckResult{LatencyMS: latency, Error: "Invalid trace response"}
	}
	ip, cc, err := parseTraceOutput(body)
	if err != nil {
		return ExitCheckResult{LatencyMS: latency, Error: err.Error()}
	}
	return ExitCheckResult{OK: true, ExitIP: ip, CountryCode: cc, LatencyMS: latency}
}

func sanitizeFinalURL(raw string) string {
	const maxFinalURLLen = 512
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c < 0x20 || c == 0x7f {
			continue
		}
		if b.Len() >= maxFinalURLLen {
			break
		}
		b.WriteByte(c)
	}
	return b.String()
}

func probeCustomURL(ctx context.Context, manifest core.HealthManifest, member core.HealthMember, target string, opts exitProbeOptions) ExitCheckResult {
	opts = opts.withDefaults()
	if member.Tag == "" {
		return ExitCheckResult{Error: "Not in subscription"}
	}
	client, transport := newProbeSOCKSClient(manifest, member, opts)
	defer transport.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return ExitCheckResult{Error: "Invalid URL"}
	}
	req.Header.Set("User-Agent", "Nadkop/0.5")

	start := time.Now()
	resp, err := client.Do(req)
	latency := time.Since(start).Milliseconds()
	if err != nil {
		return ExitCheckResult{LatencyMS: latency, Error: probeErrorReason(err)}
	}
	defer resp.Body.Close()
	_, _ = io.CopyN(io.Discard, resp.Body, maxURLProbeBodyRead)
	latency = time.Since(start).Milliseconds()

	finalURL := sanitizeFinalURL(target)
	if loc := resp.Header.Get("Location"); loc != "" {
		if resolved, parseErr := req.URL.Parse(loc); parseErr == nil {
			finalURL = sanitizeFinalURL(resolved.String())
		} else {
			finalURL = sanitizeFinalURL(loc)
		}
	}
	ok := resp.StatusCode >= 200 && resp.StatusCode < 400
	result := ExitCheckResult{
		OK:         ok,
		StatusCode: resp.StatusCode,
		FinalURL:   finalURL,
		LatencyMS:  latency,
	}
	if !ok {
		result.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	return result
}

func (b backend) checkExit(ctx context.Context, r request) (any, error) {
	mode, target, err := validateExitCheckRequest(r)
	if err != nil {
		return nil, err
	}
	opts := exitProbeOptions{traceURL: defaultTraceURL, timeout: exitProbeTimeout}
	results := map[string]ExitCheckResult{}
	if err := b.withProbeXray(ctx, r.Refs, func(setup core.ProbeSetup) error {
		var mu sync.Mutex
		var wg sync.WaitGroup
		slots := make(chan struct{}, 4)
		for _, member := range setup.Members {
			wg.Add(1)
			go func(member core.HealthMember) {
				defer wg.Done()
				select {
				case slots <- struct{}{}:
				case <-ctx.Done():
					return
				}
				defer func() { <-slots }()
				var result ExitCheckResult
				if mode == "url" {
					result = probeCustomURL(ctx, setup.Manifest, member, target, opts)
				} else {
					result = probeExitTrace(ctx, setup.Manifest, member, opts)
				}
				mu.Lock()
				results[member.ID] = result
				mu.Unlock()
			}(member)
		}
		wg.Wait()
		if ctx.Err() != nil {
			return errors.New("Probe timed out")
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return map[string]any{"results": results, "mode": mode}, nil
}
