package router

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func buildMockDNSAnswer(query []byte, rcode uint16, answers []net.IP) []byte {
	resp := make([]byte, 12)
	copy(resp[0:2], query[0:2])
	binary.BigEndian.PutUint16(resp[2:4], 0x8180|(rcode&0x000F))
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], uint16(len(answers)))
	// Echo question section.
	qend := 12
	for qend < len(query) && query[qend] != 0 {
		qend += 1 + int(query[qend])
	}
	if qend+5 <= len(query) {
		resp = append(resp, query[12:qend+5]...)
	}
	for _, ip := range answers {
		v4 := ip.To4()
		if v4 == nil {
			continue
		}
		// Name pointer to question offset 12, type A, class IN, TTL 60, RDLENGTH 4, IPv4.
		rr := []byte{0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04}
		rr = append(rr, v4...)
		resp = append(resp, rr...)
	}
	return resp
}

func TestDNSWireBuildAndParse(t *testing.T) {
	id, query, err := buildDNSQuery("example.com")
	if err != nil {
		t.Fatalf("buildDNSQuery: %v", err)
	}
	if gotID := binary.BigEndian.Uint16(query[0:2]); gotID != id {
		t.Fatalf("query ID mismatch: got %d want %d", gotID, id)
	}
	okPkt := buildMockDNSAnswer(query, 0, []net.IP{net.ParseIP("93.184.216.34"), net.ParseIP("93.184.216.35")})
	res := dnsResultFromPacket(id, okPkt, 12)
	if !res.OK || res.AnswersCount != 2 || res.Error != "" || res.LatencyMS != 12 {
		t.Fatalf("unexpected ok result: %+v", res)
	}

	if _, _, err := parseDNSResponse(id, okPkt[:6]); err == nil {
		t.Fatal("expected error for truncated packet")
	}
	if _, _, err := parseDNSResponse(id+1, okPkt); err == nil {
		t.Fatal("expected error for ID mismatch")
	}
	if _, _, err := parseDNSResponse(id, query); err == nil {
		t.Fatal("expected error for QR=0 packet")
	}

	servfail := buildMockDNSAnswer(query, 2, nil)
	res = dnsResultFromPacket(id, servfail, 5)
	if res.OK || !strings.Contains(res.Error, "SERVFAIL") {
		t.Fatalf("expected SERVFAIL error, got %+v", res)
	}

	empty := buildMockDNSAnswer(query, 0, nil)
	res = dnsResultFromPacket(id, empty, 5)
	if res.OK || !strings.Contains(res.Error, "No DNS answers") {
		t.Fatalf("expected empty answers error, got %+v", res)
	}
}

func TestDNSUpstreamValidationErrors(t *testing.T) {
	cases := []string{
		"https+local://dns.google/dns-query",
		"https://1.1.1.1/dns-query",
		"tls+local://1.1.1.1/dns-query",
		"https+local://1.1.1.1/dns-query?foo=1",
		"https+local://user:pass@1.1.1.1/dns-query",
		"https+local://198.18.0.1/dns-query",
		"https+local://[fe80::1%25eth0]/dns-query",
		"tls+local://1.1.1.1:99999",
		"invalid url",
	}
	for _, raw := range cases {
		res := testDNSUpstream(context.Background(), raw, dnsCheckOptions{timeout: time.Second})
		if res.OK || res.Error == "" {
			t.Fatalf("expected validation failure for %q, got %+v", raw, res)
		}
	}

	b := fixture(t)
	val, err := b.call(context.Background(), "test_dns", request{URL: "https+local://dns.example/dns-query"})
	if err != nil {
		t.Fatalf("unexpected RPC error: %v", err)
	}
	res, ok := val.(DNSCheckResult)
	if !ok || res.OK || !strings.Contains(res.Error, "literal IP") {
		t.Fatalf("unexpected RPC result: %#v", val)
	}

	// IPv6 literal URL rejected when ipv6=false (matches Save validation).
	ipv6Off := false
	val, err = b.call(context.Background(), "test_dns", request{
		URL:  "https+local://[2606:4700:4700::1111]/dns-query",
		IPv6: &ipv6Off,
	})
	if err != nil {
		t.Fatalf("unexpected RPC error: %v", err)
	}
	res, ok = val.(DNSCheckResult)
	if !ok || res.OK || res.Error == "" {
		t.Fatalf("expected IPv6 rejection when ipv6=false, got %#v", val)
	}

	// Custom dnsUpstream validation and default fallback.
	if addr, loopback, err := resolveLocalDNSAddr(dnsCheckOptions{}); err != nil || addr != "127.0.0.1:53" || !loopback {
		t.Fatalf("unexpected default local DNS addr: %q loopback=%v err=%v", addr, loopback, err)
	}
	if addr, loopback, err := resolveLocalDNSAddr(dnsCheckOptions{upstream: "192.168.1.2"}); err != nil || addr != "192.168.1.2:53" || loopback {
		t.Fatalf("unexpected custom local DNS addr: %q loopback=%v err=%v", addr, loopback, err)
	}
	if _, _, err := resolveLocalDNSAddr(dnsCheckOptions{upstream: "not-an-ip"}); err == nil {
		t.Fatal("expected error for non-literal upstream")
	}
	if _, _, err := resolveLocalDNSAddr(dnsCheckOptions{upstream: "fc00::1", allowIPv6: true, ipv6Set: true}); err == nil {
		t.Fatal("expected error for FakeDNS pool upstream")
	}
	if _, _, err := resolveLocalDNSAddr(dnsCheckOptions{upstream: "::1", allowIPv6: false, ipv6Set: true}); err == nil {
		t.Fatal("expected error for IPv6 upstream when ipv6=false")
	}
}

func TestDNSCheckDoH(t *testing.T) {
	var seenMethod, seenCT, seenAccept string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenMethod = r.Method
		seenCT = r.Header.Get("Content-Type")
		seenAccept = r.Header.Get("Accept")
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case "/dns-query":
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(buildMockDNSAnswer(body, 0, []net.IP{net.ParseIP("93.184.216.34")}))
		case "/blocked":
			w.WriteHeader(http.StatusForbidden)
		case "/slow":
			time.Sleep(400 * time.Millisecond)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg := &tls.Config{InsecureSkipVerify: true}

	res := testDNSUpstream(context.Background(), "https+local://"+u.Host+"/dns-query", dnsCheckOptions{
		timeout:   2 * time.Second,
		tlsConfig: tlsCfg,
	})
	if !res.OK || res.AnswersCount != 1 || res.Error != "" {
		t.Fatalf("expected DoH success, got %+v", res)
	}
	if seenMethod != http.MethodPost || seenCT != "application/dns-message" || seenAccept != "application/dns-message" {
		t.Fatalf("unexpected DoH request headers: method=%q ct=%q accept=%q", seenMethod, seenCT, seenAccept)
	}

	res = testDNSUpstream(context.Background(), "https+local://"+u.Host+"/blocked", dnsCheckOptions{
		timeout:   2 * time.Second,
		tlsConfig: tlsCfg,
	})
	if res.OK || !strings.Contains(res.Error, "HTTP 403") {
		t.Fatalf("expected HTTP 403 error, got %+v", res)
	}

	res = testDNSUpstream(context.Background(), "https+local://"+u.Host+"/slow", dnsCheckOptions{
		timeout:   120 * time.Millisecond,
		tlsConfig: tlsCfg,
	})
	if res.OK || !strings.Contains(res.Error, "Timeout") {
		t.Fatalf("expected timeout error, got %+v", res)
	}
}

func TestDNSCheckDoT(t *testing.T) {
	// Reuse httptest's ephemeral TLS certificate for a local DoT listener.
	certSrv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	cert := certSrv.TLS.Certificates[0]
	certSrv.Close()

	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var rcode uint16
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var lenBuf [2]byte
				if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				var ans []net.IP
				if rcode == 0 {
					ans = []net.IP{net.ParseIP("93.184.216.34")}
				}
				resp := buildMockDNSAnswer(q, rcode, ans)
				frame := make([]byte, 2+len(resp))
				binary.BigEndian.PutUint16(frame[0:2], uint16(len(resp)))
				copy(frame[2:], resp)
				_, _ = c.Write(frame)
			}(conn)
		}
	}()

	target := "tls+local://" + ln.Addr().String()
	tlsCfg := &tls.Config{InsecureSkipVerify: true}
	res := testDNSUpstream(context.Background(), target, dnsCheckOptions{timeout: 2 * time.Second, tlsConfig: tlsCfg})
	if !res.OK || res.AnswersCount != 1 || res.Error != "" {
		t.Fatalf("expected DoT success, got %+v", res)
	}

	rcode = 5 // REFUSED
	res = testDNSUpstream(context.Background(), target, dnsCheckOptions{timeout: 2 * time.Second, tlsConfig: tlsCfg})
	if res.OK || !strings.Contains(res.Error, "REFUSED") {
		t.Fatalf("expected REFUSED error, got %+v", res)
	}
}

func TestDNSCheckUDPDefault(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	go func() {
		buf := make([]byte, 1500)
		n, addr, readErr := pc.ReadFrom(buf)
		if readErr != nil {
			return
		}
		resp := buildMockDNSAnswer(buf[:n], 0, []net.IP{net.ParseIP("93.184.216.34")})
		_, _ = pc.WriteTo(resp, addr)
	}()

	res := testDNSUpstream(context.Background(), "", dnsCheckOptions{
		localAddr: pc.LocalAddr().String(),
		timeout:   2 * time.Second,
	})
	if !res.OK || res.AnswersCount != 1 || res.Error != "" {
		t.Fatalf("expected UDP success, got %+v", res)
	}

	// Timeout against silent UDP socket reports local timeout message.
	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	res = testDNSUpstream(context.Background(), "", dnsCheckOptions{
		localAddr: silent.LocalAddr().String(),
		timeout:   120 * time.Millisecond,
	})
	if res.OK || !strings.Contains(res.Error, fmt.Sprintf("no response from %s", silent.LocalAddr().String())) {
		t.Fatalf("expected local UDP timeout message, got %+v", res)
	}
}
