package router

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"nadkop/internal/core"
)

const procNetHeader = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"

func writeProcNet(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(procNetHeader+body), 0600); err != nil {
		t.Fatal(err)
	}
}

func noUbusService(_ context.Context, _ string, _ ...string) ([]byte, error) {
	return nil, errors.New("not running")
}

func TestOccupiedSocketsUDPFiltering(t *testing.T) {
	t.Run("ipv4 connected and non-listening ignored, bound accepted", func(t *testing.T) {
		body := "" +
			// Connected outbound UDP socket on port 1053 (0x041D), state 01, non-zero remote.
			" 0: 0100007F:041D 01010101:0035 01 00000000:00000000 00:00000000 00000000 0 0 1001 2 0 0\n" +
			// State 01 even with zero remote must not match UDP.
			" 1: 0100007F:041D 00000000:0000 01 00000000:00000000 00:00000000 00000000 0 0 1002 2 0 0\n" +
			// State 07 with non-zero remote must not match UDP.
			" 2: 0100007F:041D 08080808:0035 07 00000000:00000000 00:00000000 00:00000000 0 0 1003 2 0 0\n" +
			// State 07 with zero IP but non-zero remote port must not match UDP.
			" 3: 0100007F:041D 00000000:0035 07 00000000:00000000 00:00000000 00000000 0 0 1004 2 0 0\n" +
			// TCP_LISTEN state 0A must not match UDP.
			" 4: 0100007F:041D 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 1005 2 0 0\n" +
			// Unconnected/bound UDP socket on port 1053 (0x041D), state 07, zero remote.
			" 5: 00000000:041D 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 1006 2 0 0\n" +
			// Unconnected/bound UDP socket on a different port (0x0035 = 53).
			" 6: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 1007 2 0 0\n"
		got := occupiedSockets([]byte(procNetHeader+body), false, map[int]bool{1053: true})
		if !reflect.DeepEqual(got, []string{"1006"}) {
			t.Fatalf("got %v, want [1006]", got)
		}
	})

	t.Run("ipv6 connected ignored, bound accepted", func(t *testing.T) {
		body := "" +
			// Connected IPv6 UDP socket on port 12345 (0x3039), state 01.
			" 0: 00000000000000000000000001000000:3039 0000000000000000FFFF000001010101:0035 01 00000000:00000000 00:00000000 00000000 0 0 2001 2 0 0\n" +
			// Unconnected/bound IPv6 UDP socket on port 12345 (0x3039), state 07, all-zero remote.
			" 1: 00000000000000000000000000000000:3039 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 2002 2 0 0\n"
		got := occupiedSockets([]byte(procNetHeader+body), false, map[int]bool{12345: true})
		if !reflect.DeepEqual(got, []string{"2002"}) {
			t.Fatalf("got %v, want [2002]", got)
		}
	})
}

func TestListenerPortsByProtocol(t *testing.T) {
	plan := core.RuntimeSettings{
		SOCKSPort: 1080,
		Health:    true,
		Transparent: core.TransparentSettings{
			Enabled: true,
			Port:    12345,
			DNSPort: 1053,
		},
	}
	tcpPorts, udpPorts := listenerPorts(plan)

	wantTCP := map[int]bool{
		1080:                 true,
		core.HealthAPIPort:   true,
		core.HealthSOCKSPort: true,
		12345:                true,
		1053:                 true,
	}
	wantUDP := map[int]bool{
		1080:  true,
		12345: true,
		1053:  true,
	}
	if !reflect.DeepEqual(tcpPorts, wantTCP) {
		t.Fatalf("tcpPorts = %v, want %v", tcpPorts, wantTCP)
	}
	if !reflect.DeepEqual(udpPorts, wantUDP) {
		t.Fatalf("udpPorts = %v, want %v", udpPorts, wantUDP)
	}

	// Zero ports should not be added.
	emptyTCP, emptyUDP := listenerPorts(core.RuntimeSettings{})
	if len(emptyTCP) != 0 || len(emptyUDP) != 0 {
		t.Fatalf("empty plan produced tcp=%v udp=%v", emptyTCP, emptyUDP)
	}
}

func TestCheckListenersWith(t *testing.T) {
	ctx := context.Background()
	basePlan := core.RuntimeSettings{
		SOCKSPort: 1080,
		Health:    true,
		Transparent: core.TransparentSettings{
			Enabled: true,
			Port:    12345,
			DNSPort: 1053,
		},
	}

	t.Run("ignores bound UDP on TCP-only health ports", func(t *testing.T) {
		dir := t.TempDir()
		writeProcNet(t, dir, "udp", fmt.Sprintf(
			" 0: 00000000:%04X 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 3001 2 0 0\n"+
				" 1: 00000000:%04X 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 3002 2 0 0\n",
			core.HealthAPIPort, core.HealthSOCKSPort,
		))
		writeProcNet(t, dir, "udp6", fmt.Sprintf(
			" 0: 00000000000000000000000000000000:%04X 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 3003 2 0 0\n",
			core.HealthAPIPort,
		))
		if err := checkListenersWith(ctx, basePlan, noUbusService, dir); err != nil {
			t.Fatalf("unexpected conflict on TCP-only health ports: %v", err)
		}
	})

	t.Run("still reports TCP conflict on health ports", func(t *testing.T) {
		for _, port := range []int{core.HealthAPIPort, core.HealthSOCKSPort} {
			dir := t.TempDir()
			writeProcNet(t, dir, "tcp", fmt.Sprintf(
				" 0: 0100007F:%04X 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 4001 1 0 0\n",
				port,
			))
			if err := checkListenersWith(ctx, basePlan, noUbusService, dir); err == nil {
				t.Fatalf("expected TCP conflict for health port %d", port)
			}
		}
	})

	t.Run("ignores connected ephemeral UDP sockets on UDP-enabled ports", func(t *testing.T) {
		dir := t.TempDir()
		writeProcNet(t, dir, "udp", ""+
			// SOCKSPort 1080 (0x0438), connected.
			" 0: 0100007F:0438 01010101:0035 01 00000000:00000000 00:00000000 00000000 0 0 5001 2 0 0\n"+
			// Transparent Port 12345 (0x3039), connected.
			" 1: 017AA8C0:3039 08080808:01BB 01 00000000:00000000 00:00000000 00000000 0 0 5002 2 0 0\n"+
			// Transparent DNSPort 1053 (0x041D), connected.
			" 2: 017AA8C0:041D 01010101:0035 01 00000000:00000000 00:00000000 00000000 0 0 5003 2 0 0\n")
		writeProcNet(t, dir, "udp6", ""+
			" 0: 00000000000000000000000001000000:041D 0000000000000000FFFF000001010101:0035 01 00000000:00000000 00:00000000 00000000 0 0 5004 2 0 0\n")
		if err := checkListenersWith(ctx, basePlan, noUbusService, dir); err != nil {
			t.Fatalf("unexpected conflict for connected UDP sockets: %v", err)
		}
	})

	t.Run("reports conflict for bound UDP socket on UDP-enabled ports", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			file string
			body string
		}{
			{
				name: "socks ipv4",
				file: "udp",
				body: " 0: 0100007F:0438 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 6001 2 0 0\n",
			},
			{
				name: "tproxy ipv4",
				file: "udp",
				body: " 0: 00000000:3039 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 6002 2 0 0\n",
			},
			{
				name: "dns ipv6",
				file: "udp6",
				body: " 0: 00000000000000000000000000000000:041D 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 6003 2 0 0\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				writeProcNet(t, dir, tc.file, tc.body)
				if err := checkListenersWith(ctx, basePlan, noUbusService, dir); err == nil {
					t.Fatalf("expected UDP conflict for %s", tc.name)
				}
			})
		}
	})
}
