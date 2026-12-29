package router

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"nadkop/internal/core"
)

func TestParseTraceOutput(t *testing.T) {
	ip, cc, err := parseTraceOutput([]byte("fl=12f34\nip=203.0.113.42\nts=1700000000\nloc=de\n"))
	if err != nil || ip != "203.0.113.42" || cc != "DE" {
		t.Fatalf("unexpected parse result: ip=%q cc=%q err=%v", ip, cc, err)
	}

	ip, cc, err = parseTraceOutput([]byte("ip=2001:db8::1\nloc=INVALID\n"))
	if err != nil || ip != "2001:db8::1" || cc != "" {
		t.Fatalf("unexpected IPv6 parse result: ip=%q cc=%q err=%v", ip, cc, err)
	}

	for _, bad := range []string{"", "loc=US\n", "ip=not-an-ip\nloc=US\n"} {
		if _, _, err := parseTraceOutput([]byte(bad)); err == nil {
			t.Fatalf("expected parse error for %q", bad)
		}
	}
}

func TestValidateExitProbeURLAndRequest(t *testing.T) {
	ref := "srv_" + strings.Repeat("b", 32)

	// Valid public URLs.
	for _, good := range []string{
		"https://example.com",
		"https://example.com:8443/path?a=1",
		"http://93.184.216.34/status",
		"https://[2606:4700:4700::1111]/cdn-cgi/trace",
	} {
		got, err := validateExitProbeURL(good)
		if err != nil || got != good {
			t.Fatalf("expected valid URL %q, got %q err=%v", good, got, err)
		}
	}

	// Disallowed schemes, SSRF / private / LAN targets, credentials, fragments.
	for _, bad := range []string{
		"",
		"file:///etc/passwd",
		"ftp://example.com/",
		"https://user:pass@example.com/",
		"https://example.com/#frag",
		"https://example.com/a b",
		"http://127.0.0.1/admin",
		"http://10.0.0.1/",
		"http://172.16.0.1/",
		"http://192.168.1.1/",
		"http://169.254.169.254/latest/meta-data/",
		"http://100.64.0.1/",
		"http://198.18.0.1/",
		"http://[::1]/",
		"http://[::ffff:127.0.0.1]/",
		"http://[fc00::1]/",
		"http://[fe80::1]/",
		"http://[fe80::1%25eth0]/",
		"http://localhost/",
		"http://sub.localhost/",
		"http://router.lan/",
		"http://printer.local/",
		"http://box.home.arpa/",
	} {
		if _, err := validateExitProbeURL(bad); err == nil {
			t.Fatalf("expected rejection for %q", bad)
		}
	}

	// Request validation.
	mode, target, err := validateExitCheckRequest(request{Refs: []string{ref}})
	if err != nil || mode != "exit" || target != defaultTraceURL {
		t.Fatalf("unexpected default request result: mode=%q target=%q err=%v", mode, target, err)
	}
	mode, target, err = validateExitCheckRequest(request{Refs: []string{ref}, Mode: "url", URL: "https://example.com/check"})
	if err != nil || mode != "url" || target != "https://example.com/check" {
		t.Fatalf("unexpected url request result: mode=%q target=%q err=%v", mode, target, err)
	}
	for _, bad := range []request{
		{Mode: "exit"},
		{Refs: []string{"bad"}, Mode: "exit"},
		{Refs: []string{ref, ref}, Mode: "exit"},
		{Refs: []string{ref}, Mode: "other"},
		{Refs: []string{ref}, Mode: "url", URL: "http://127.0.0.1:8080/"},
	} {
		if _, _, err := validateExitCheckRequest(bad); err == nil {
			t.Fatalf("expected request rejection for %+v", bad)
		}
	}
}

// startMockSOCKS5 runs a minimal RFC 1928 + RFC 1929 SOCKS5 proxy for testing.
func startMockSOCKS5(t *testing.T, wantUser, wantPass string) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleMockSOCKS5(conn, wantUser, wantPass)
		}
	}()
	return ln.Addr().String()
}

func handleMockSOCKS5(conn net.Conn, wantUser, wantPass string) {
	defer conn.Close()
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	// Select username/password auth (0x02).
	if _, err := conn.Write([]byte{0x05, 0x02}); err != nil {
		return
	}
	authHdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, authHdr); err != nil || authHdr[0] != 0x01 {
		return
	}
	user := make([]byte, authHdr[1])
	if _, err := io.ReadFull(conn, user); err != nil {
		return
	}
	passLen := make([]byte, 1)
	if _, err := io.ReadFull(conn, passLen); err != nil {
		return
	}
	pass := make([]byte, passLen[0])
	if _, err := io.ReadFull(conn, pass); err != nil {
		return
	}
	if string(user) != wantUser || string(pass) != wantPass {
		_, _ = conn.Write([]byte{0x01, 0x01})
		return
	}
	_, _ = conn.Write([]byte{0x01, 0x00})

	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil || req[0] != 0x05 || req[1] != 0x01 {
		return
	}
	var host string
	switch req[3] {
	case 0x01: // IPv4
		addr := make([]byte, 4)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return
		}
		host = net.IP(addr).String()
	case 0x03: // Domain
		n := make([]byte, 1)
		if _, err := io.ReadFull(conn, n); err != nil {
			return
		}
		addr := make([]byte, n[0])
		if _, err := io.ReadFull(conn, addr); err != nil {
			return
		}
		host = string(addr)
	case 0x04: // IPv6
		addr := make([]byte, 16)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return
		}
		host = net.IP(addr).String()
	default:
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	upstream, err := net.DialTimeout("tcp", target, 2*time.Second)
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()
	_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	go func() {
		_, _ = io.Copy(upstream, conn)
		_ = upstream.Close()
	}()
	_, _ = io.Copy(conn, upstream)
}

func TestExitTraceAndCustomURLViaSOCKS5(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cdn-cgi/trace":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("ip=198.51.100.7\nloc=nl\n"))
		case "/bad-trace":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("loc=nl\n"))
		case "/ok":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("hello"))
		case "/forbidden":
			w.WriteHeader(http.StatusForbidden)
		case "/geo":
			w.WriteHeader(http.StatusUnavailableForLegalReasons)
		case "/redir":
			w.Header().Set("Location", "/target?x=1")
			w.WriteHeader(http.StatusFound)
		case "/slow":
			time.Sleep(400 * time.Millisecond)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	member := core.HealthMember{ID: "srv_" + strings.Repeat("c", 32), Tag: "node-nl"}
	socksAddr := startMockSOCKS5(t, member.ID, "secret-token")
	manifest := core.HealthManifest{SOCKS: socksAddr, Password: "secret-token"}
	opts := exitProbeOptions{
		traceURL:  srv.URL + "/cdn-cgi/trace",
		timeout:   2 * time.Second,
		tlsConfig: &tls.Config{InsecureSkipVerify: true},
	}

	// Mode A: trace success.
	res := probeExitTrace(context.Background(), manifest, member, opts)
	if !res.OK || res.ExitIP != "198.51.100.7" || res.CountryCode != "NL" || res.Error != "" {
		t.Fatalf("unexpected trace result: %+v", res)
	}

	// Mode A: missing IP in trace response.
	badOpts := opts
	badOpts.traceURL = srv.URL + "/bad-trace"
	res = probeExitTrace(context.Background(), manifest, member, badOpts)
	if res.OK || !strings.Contains(res.Error, "exit IP") {
		t.Fatalf("expected missing exit IP error, got %+v", res)
	}

	// Mode A: missing tag in subscription.
	res = probeExitTrace(context.Background(), manifest, core.HealthMember{ID: member.ID}, opts)
	if res.OK || !strings.Contains(res.Error, "Not in subscription") {
		t.Fatalf("expected missing tag error, got %+v", res)
	}

	// Mode B: 200 OK.
	res = probeCustomURL(context.Background(), manifest, member, srv.URL+"/ok", opts)
	if !res.OK || res.StatusCode != 200 || res.FinalURL != srv.URL+"/ok" || res.Error != "" {
		t.Fatalf("unexpected 200 result: %+v", res)
	}

	// Mode B: 403 Forbidden and 451 Unavailable For Legal Reasons.
	res = probeCustomURL(context.Background(), manifest, member, srv.URL+"/forbidden", opts)
	if res.OK || res.StatusCode != 403 || res.Error != "HTTP 403" {
		t.Fatalf("unexpected 403 result: %+v", res)
	}
	res = probeCustomURL(context.Background(), manifest, member, srv.URL+"/geo", opts)
	if res.OK || res.StatusCode != 451 || res.Error != "HTTP 451" {
		t.Fatalf("unexpected 451 result: %+v", res)
	}

	// Mode B: 302 redirect reports resolved target as reachable without following.
	res = probeCustomURL(context.Background(), manifest, member, srv.URL+"/redir", opts)
	if !res.OK || res.StatusCode != 302 || res.FinalURL != srv.URL+"/target?x=1" || res.Error != "" {
		t.Fatalf("unexpected 302 result: %+v", res)
	}

	// Sanitize control chars and cap long FinalURL values to 512 chars.
	longURL := "https://example.com/" + strings.Repeat("a", 600)
	sanitized := sanitizeFinalURL("https://example.com/\r\nabc\x7fdef")
	if sanitized != "https://example.com/abcdef" {
		t.Fatalf("unexpected sanitized URL: %q", sanitized)
	}
	if got := sanitizeFinalURL(longURL); len(got) != 512 {
		t.Fatalf("expected sanitized URL length 512, got %d", len(got))
	}

	// Mode B: timeout.
	slowOpts := opts
	slowOpts.timeout = 120 * time.Millisecond
	res = probeCustomURL(context.Background(), manifest, member, srv.URL+"/slow", slowOpts)
	if res.OK || res.Error != "Timed out" {
		t.Fatalf("unexpected timeout result: %+v", res)
	}
}
