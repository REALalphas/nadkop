package router

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"nadkop/internal/core"
)

func isZeroRemote(addr string) bool {
	host, port, ok := strings.Cut(addr, ":")
	return ok && port == "0000" && len(host) > 0 && strings.Trim(host, "0") == ""
}

func occupiedSockets(data []byte, tcp bool, ports map[int]bool) []string {
	sockets := []string{}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		if tcp {
			if fields[3] != "0A" {
				continue
			}
		} else if fields[3] != "07" || !isZeroRemote(fields[2]) {
			// In /proc/net/udp*, unconnected/bound sockets use state 07 (TCP_CLOSE)
			// with a zero remote address; state 01 (TCP_ESTABLISHED) marks connected
			// outbound sockets that should not trigger listener conflicts.
			continue
		}
		_, text, ok := strings.Cut(fields[1], ":")
		port, err := strconv.ParseUint(text, 16, 16)
		if ok && err == nil && ports[int(port)] {
			sockets = append(sockets, fields[9])
		}
	}
	return sockets
}

func listenerPorts(plan core.RuntimeSettings) (tcpPorts, udpPorts map[int]bool) {
	tcpPorts = map[int]bool{}
	udpPorts = map[int]bool{}
	if plan.SOCKSPort > 0 {
		// Main SOCKS inbound sets "udp": true, so check UDP too (legacy Xray binds it on SOCKSPort).
		tcpPorts[plan.SOCKSPort] = true
		udpPorts[plan.SOCKSPort] = true
	}
	if plan.Health {
		// Health API (gRPC) and probe SOCKS inbound ("udp": false) are TCP-only.
		tcpPorts[core.HealthAPIPort] = true
		tcpPorts[core.HealthSOCKSPort] = true
	}
	if plan.Transparent.Enabled {
		// Transparent tproxy and DNS dokodemo-door inbounds both set network "tcp,udp".
		if plan.Transparent.Port > 0 {
			tcpPorts[plan.Transparent.Port] = true
			udpPorts[plan.Transparent.Port] = true
		}
		if plan.Transparent.DNSPort > 0 {
			tcpPorts[plan.Transparent.DNSPort] = true
			udpPorts[plan.Transparent.DNSPort] = true
		}
	}
	return tcpPorts, udpPorts
}

func checkListeners(ctx context.Context, plan core.RuntimeSettings, run commandRunner) error {
	return checkListenersWith(ctx, plan, run, "/proc/net")
}

func checkListenersWith(ctx context.Context, plan core.RuntimeSettings, run commandRunner, procNetDir string) error {
	tcpPorts, udpPorts := listenerPorts(plan)
	owned := map[string]bool{}
	data, err := run(ctx, "/bin/ubus", "call", "service", "list", `{"name":"nadkop"}`)
	if err == nil {
		var services map[string]struct {
			Instances map[string]struct {
				PID int `json:"pid"`
			} `json:"instances"`
		}
		if json.Unmarshal(data, &services) == nil {
			instance := services["nadkop"].Instances["xray"]
			if instance.PID > 0 {
				fds, _ := filepath.Glob(fmt.Sprintf("/proc/%d/fd/*", instance.PID))
				for _, fd := range fds {
					target, _ := os.Readlink(fd)
					owned[target] = true
				}
			}
		}
	}
	checks := []struct {
		kind  string
		tcp   bool
		ports map[int]bool
	}{
		{kind: "tcp", tcp: true, ports: tcpPorts},
		{kind: "tcp6", tcp: true, ports: tcpPorts},
		{kind: "udp", tcp: false, ports: udpPorts},
		{kind: "udp6", tcp: false, ports: udpPorts},
	}
	for _, check := range checks {
		if len(check.ports) == 0 {
			continue
		}
		data, err := os.ReadFile(filepath.Join(procNetDir, check.kind))
		if err != nil {
			continue
		}
		for _, inode := range occupiedSockets(data, check.tcp, check.ports) {
			if !owned["socket:["+inode+"]"] {
				return fmt.Errorf("A Nadkop listener port is already used by another process; disable the separate Xray/DNS service or change ports")
			}
		}
	}
	return nil
}
