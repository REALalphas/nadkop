package router

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
)

// TrafficCounter stores aggregated nftables packet and byte counters for a tagged Nadkop rule group.
type TrafficCounter struct {
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

func readNFTCounters(ctx context.Context, run commandRunner) map[string]TrafficCounter {
	out, err := run(ctx, "/usr/sbin/nft", "-j", "-t", "list", "table", "inet", "nadkop")
	if err != nil || len(bytes.TrimSpace(out)) == 0 {
		return nil
	}
	return parseNFTCounters(out)
}

func parseNFTCounters(data []byte) map[string]TrafficCounter {
	var doc struct {
		NFTables []struct {
			Rule *struct {
				Comment string            `json:"comment"`
				Expr    []json.RawMessage `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil
	}
	var counters map[string]TrafficCounter
	for _, entry := range doc.NFTables {
		if entry.Rule == nil {
			continue
		}
		tag, ok := strings.CutPrefix(entry.Rule.Comment, "nadkop:")
		if !ok || tag == "" {
			continue
		}
		var packets, numBytes uint64
		found := false
		for _, raw := range entry.Rule.Expr {
			var stmt struct {
				Counter *struct {
					Packets uint64 `json:"packets"`
					Bytes   uint64 `json:"bytes"`
				} `json:"counter"`
			}
			if json.Unmarshal(raw, &stmt) == nil && stmt.Counter != nil {
				packets += stmt.Counter.Packets
				numBytes += stmt.Counter.Bytes
				found = true
			}
		}
		if !found {
			continue
		}
		if counters == nil {
			counters = map[string]TrafficCounter{}
		}
		cur := counters[tag]
		cur.Packets += packets
		cur.Bytes += numBytes
		counters[tag] = cur
	}
	return counters
}
