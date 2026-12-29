package router

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"nadkop/internal/core"
)

const (
	defaultLocalDNSAddr = "127.0.0.1:53"
	defaultDNSQueryName = "example.com"
	defaultDNSTimeout   = 4500 * time.Millisecond
	maxDNSResponseBytes = 64 << 10
)

// DNSCheckResult reports the result of an on-demand DNS upstream reachability test.
type DNSCheckResult struct {
	OK           bool   `json:"ok"`
	LatencyMS    int64  `json:"latencyMs"`
	AnswersCount int    `json:"answersCount"`
	Error        string `json:"error,omitempty"`
}

type dnsCheckOptions struct {
	localAddr   string
	upstream    string
	allowIPv6   bool
	ipv6Set     bool
	queryDomain string
	timeout     time.Duration
	tlsConfig   *tls.Config
}

func (o dnsCheckOptions) withDefaults() dnsCheckOptions {
	if o.queryDomain == "" {
		o.queryDomain = defaultDNSQueryName
	}
	if o.timeout <= 0 {
		o.timeout = defaultDNSTimeout
	}
	if !o.ipv6Set {
		o.allowIPv6 = true
	}
	return o
}

func (b backend) testDNS(ctx context.Context, r request) (any, error) {
	opts := dnsCheckOptions{
		upstream: strings.TrimSpace(r.Upstream),
	}
	// Fall back to saved transparent settings when optional params are omitted.
	if rawCfg, err := core.ReadPrivateState(b.config); err == nil {
		if cfg, err := core.ReadConfig(bytes.NewReader(rawCfg)); err == nil && cfg.Transparent.Enabled {
			opts.allowIPv6 = cfg.Transparent.IPv6
			opts.ipv6Set = true
			if opts.upstream == "" {
				opts.upstream = cfg.Transparent.DNSUpstream
			}
		}
	}
	if r.IPv6 != nil {
		opts.allowIPv6 = *r.IPv6
		opts.ipv6Set = true
	}
	return testDNSUpstream(ctx, r.URL, opts), nil
}

func resolveLocalDNSAddr(opts dnsCheckOptions) (addr string, loopback bool, err error) {
	if opts.localAddr != "" {
		return opts.localAddr, true, nil
	}
	raw := strings.TrimSpace(opts.upstream)
	if raw == "" {
		return defaultLocalDNSAddr, true, nil
	}
	ip, parseErr := netip.ParseAddr(raw)
	if parseErr != nil {
		return "", false, errors.New("dnsUpstream must be a literal, reachable DNS server IP")
	}
	if err := core.ValidateLiteralDNSAddr(ip, opts.allowIPv6, "dnsUpstream"); err != nil {
		return "", false, err
	}
	return net.JoinHostPort(ip.String(), "53"), ip.IsLoopback(), nil
}

func testDNSUpstream(ctx context.Context, rawURL string, opts dnsCheckOptions) DNSCheckResult {
	opts = opts.withDefaults()
	raw := strings.TrimSpace(rawURL)

	checkCtx, cancel := context.WithTimeout(ctx, opts.timeout)
	defer cancel()

	if raw == "" {
		target, loopback, err := resolveLocalDNSAddr(opts)
		if err != nil {
			return DNSCheckResult{Error: err.Error()}
		}
		return testDNSUDP(checkCtx, target, opts.queryDomain, loopback)
	}
	normalized, err := core.ValidateDNSUpstreamURL(raw, opts.allowIPv6)
	if err != nil {
		return DNSCheckResult{Error: err.Error()}
	}
	u, err := url.Parse(normalized)
	if err != nil {
		return DNSCheckResult{Error: "Invalid DNS upstream URL"}
	}
	switch u.Scheme {
	case "https+local":
		return testDNSDoH(checkCtx, u, opts)
	case "tls+local":
		return testDNSDoT(checkCtx, u, opts)
	default:
		return DNSCheckResult{Error: "dnsUpstreamURL scheme must be https+local or tls+local"}
	}
}

func buildDNSQuery(domain string) (uint16, []byte, error) {
	var idBuf [2]byte
	if _, err := rand.Read(idBuf[:]); err != nil {
		return 0, nil, errors.New("Failed to generate DNS query ID")
	}
	id := binary.BigEndian.Uint16(idBuf[:])
	trimmed := strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if trimmed == "" {
		return 0, nil, errors.New("Empty DNS query domain")
	}
	var buf bytes.Buffer
	header := make([]byte, 12)
	binary.BigEndian.PutUint16(header[0:2], id)
	binary.BigEndian.PutUint16(header[2:4], 0x0100) // RD=1, standard query
	binary.BigEndian.PutUint16(header[4:6], 1)      // QDCOUNT=1
	buf.Write(header)
	for _, label := range strings.Split(trimmed, ".") {
		if len(label) == 0 || len(label) > 63 {
			return 0, nil, errors.New("Invalid DNS query domain")
		}
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0)
	var trailer [4]byte
	binary.BigEndian.PutUint16(trailer[0:2], 1) // QTYPE=A
	binary.BigEndian.PutUint16(trailer[2:4], 1) // QCLASS=IN
	buf.Write(trailer[:])
	return id, buf.Bytes(), nil
}

func parseDNSResponse(expectedID uint16, pkt []byte) (rcode int, answers int, err error) {
	if len(pkt) < 12 {
		return 0, 0, errors.New("Truncated DNS response")
	}
	id := binary.BigEndian.Uint16(pkt[0:2])
	if id != expectedID {
		return 0, 0, errors.New("DNS response ID mismatch")
	}
	flags := binary.BigEndian.Uint16(pkt[2:4])
	if flags&0x8000 == 0 {
		return 0, 0, errors.New("Invalid DNS response header")
	}
	rcode = int(flags & 0x000F)
	answers = int(binary.BigEndian.Uint16(pkt[6:8]))
	return rcode, answers, nil
}

func dnsRcodeMessage(rcode int) string {
	switch rcode {
	case 1:
		return "DNS error: FORMERR"
	case 2:
		return "DNS error: SERVFAIL"
	case 3:
		return "DNS error: NXDOMAIN"
	case 4:
		return "DNS error: NOTIMP"
	case 5:
		return "DNS error: REFUSED"
	default:
		return fmt.Sprintf("DNS error (RCODE %d)", rcode)
	}
}

func dnsResultFromPacket(id uint16, pkt []byte, latency int64) DNSCheckResult {
	rcode, answers, err := parseDNSResponse(id, pkt)
	if err != nil {
		return DNSCheckResult{LatencyMS: latency, Error: err.Error()}
	}
	if rcode != 0 {
		return DNSCheckResult{LatencyMS: latency, AnswersCount: answers, Error: dnsRcodeMessage(rcode)}
	}
	if answers == 0 {
		return DNSCheckResult{LatencyMS: latency, AnswersCount: 0, Error: "No DNS answers returned"}
	}
	return DNSCheckResult{OK: true, LatencyMS: latency, AnswersCount: answers}
}

func formatDNSTransportError(target string, err error, loopback bool) string {
	if errors.Is(err, context.DeadlineExceeded) {
		if loopback {
			return fmt.Sprintf("Timeout — no response from %s", target)
		}
		return fmt.Sprintf("Timeout — ISP may block %s", target)
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		if loopback {
			return fmt.Sprintf("Timeout — no response from %s", target)
		}
		return fmt.Sprintf("Timeout — ISP may block %s", target)
	}
	msg := err.Error()
	if strings.Contains(strings.ToLower(msg), "connection refused") {
		return fmt.Sprintf("Connection refused (%s)", target)
	}
	if strings.Contains(msg, "x509:") || strings.Contains(strings.ToLower(msg), "tls:") {
		return fmt.Sprintf("TLS error (%s)", target)
	}
	return fmt.Sprintf("Failed to reach %s", target)
}

func targetHostPort(u *url.URL, defaultPort string) string {
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = defaultPort
	}
	return net.JoinHostPort(host, port)
}

func testDNSDoH(ctx context.Context, u *url.URL, opts dnsCheckOptions) DNSCheckResult {
	id, query, err := buildDNSQuery(opts.queryDomain)
	if err != nil {
		return DNSCheckResult{Error: err.Error()}
	}
	target := targetHostPort(u, "443")
	httpsURL := *u
	httpsURL.Scheme = "https"
	if httpsURL.Path == "" {
		httpsURL.Path = "/dns-query"
	}
	transport := &http.Transport{
		Proxy:                  nil,
		DisableKeepAlives:      true,
		TLSClientConfig:        opts.tlsConfig,
		TLSHandshakeTimeout:    opts.timeout,
		ResponseHeaderTimeout:  opts.timeout,
		MaxResponseHeaderBytes: 32 << 10,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport:     transport,
		Timeout:       opts.timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, httpsURL.String(), bytes.NewReader(query))
	if err != nil {
		return DNSCheckResult{Error: "Invalid DoH request URL"}
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	start := time.Now()
	resp, err := client.Do(req)
	latency := time.Since(start).Milliseconds()
	if err != nil {
		return DNSCheckResult{LatencyMS: latency, Error: formatDNSTransportError(target, err, false)}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return DNSCheckResult{LatencyMS: latency, Error: fmt.Sprintf("HTTP %d from %s", resp.StatusCode, target)}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDNSResponseBytes+1))
	latency = time.Since(start).Milliseconds()
	if err != nil || len(body) > maxDNSResponseBytes {
		return DNSCheckResult{LatencyMS: latency, Error: "Invalid DoH response body"}
	}
	return dnsResultFromPacket(id, body, latency)
}

func testDNSDoT(ctx context.Context, u *url.URL, opts dnsCheckOptions) DNSCheckResult {
	id, query, err := buildDNSQuery(opts.queryDomain)
	if err != nil {
		return DNSCheckResult{Error: err.Error()}
	}
	target := targetHostPort(u, "853")
	dialer := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: opts.timeout},
		Config:    opts.tlsConfig,
	}
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		return DNSCheckResult{LatencyMS: time.Since(start).Milliseconds(), Error: formatDNSTransportError(target, err, false)}
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(query)))
	copy(frame[2:], query)
	if _, err := conn.Write(frame); err != nil {
		return DNSCheckResult{LatencyMS: time.Since(start).Milliseconds(), Error: formatDNSTransportError(target, err, false)}
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return DNSCheckResult{LatencyMS: time.Since(start).Milliseconds(), Error: formatDNSTransportError(target, err, false)}
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 || respLen > maxDNSResponseBytes {
		return DNSCheckResult{LatencyMS: time.Since(start).Milliseconds(), Error: "Invalid DoT response length"}
	}
	pkt := make([]byte, respLen)
	if _, err := io.ReadFull(conn, pkt); err != nil {
		return DNSCheckResult{LatencyMS: time.Since(start).Milliseconds(), Error: formatDNSTransportError(target, err, false)}
	}
	return dnsResultFromPacket(id, pkt, time.Since(start).Milliseconds())
}

func testDNSUDP(ctx context.Context, addr, domain string, loopback bool) DNSCheckResult {
	id, query, err := buildDNSQuery(domain)
	if err != nil {
		return DNSCheckResult{Error: err.Error()}
	}
	dialer := net.Dialer{}
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "udp", addr)
	if err != nil {
		return DNSCheckResult{LatencyMS: time.Since(start).Milliseconds(), Error: formatDNSTransportError(addr, err, loopback)}
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err := conn.Write(query); err != nil {
		return DNSCheckResult{LatencyMS: time.Since(start).Milliseconds(), Error: formatDNSTransportError(addr, err, loopback)}
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	latency := time.Since(start).Milliseconds()
	if err != nil {
		return DNSCheckResult{LatencyMS: latency, Error: formatDNSTransportError(addr, err, loopback)}
	}
	return dnsResultFromPacket(id, buf[:n], latency)
}
