package router

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"nadkop/internal/core"
)

func geoBytes(field int, value []byte) []byte {
	out := binary.AppendUvarint(nil, uint64(field<<3|2))
	out = binary.AppendUvarint(out, uint64(len(value)))
	return append(out, value...)
}
func TestProductGeoRPCUsesConfigurationDirectory(t *testing.T) {
	b := fixture(t)
	empty := b.geoCatalogue()
	if empty["message"] == nil {
		t.Fatal("missing datasets not explained")
	}
	domain := append([]byte{8, 2}, geoBytes(2, []byte("example.test"))...)
	site := geoBytes(1, append(geoBytes(1, []byte("service")), geoBytes(2, domain)...))
	cidr := append(geoBytes(1, []byte{127, 0, 0, 1}), []byte{16, 32}...)
	ip := geoBytes(1, append(geoBytes(1, []byte("service")), geoBytes(2, cidr)...))
	if err := core.InstallGeoFiles(b.geoRoot(), site, ip); err != nil {
		t.Fatal(err)
	}
	catalogue := b.geoCatalogue()
	items := catalogue["items"].([]core.GeoItem)
	if len(items) != 3 || catalogue["updatedAt"] == nil {
		t.Fatal(catalogue)
	}
	_, _, rev, _ := b.read()
	cfg := []byte(`{"sources":[],"rules":[{"action":"block","sets":["mixed:service"]}]}`)
	if _, err := b.call(context.Background(), "save", request{Config: cfg, Nodes: []byte(`[]`), Revision: rev}); err != nil {
		t.Fatal("save used a global dataset instead of this config's dataset", err)
	}
	before, _ := os.Readlink(filepath.Join(b.geoRoot(), "current"))
	if _, err := b.updateGeo(context.Background(), &core.GeoSettings{GeositeURL: "http://invalid.test/site", GeoIPURL: "http://invalid.test/ip"}); err == nil {
		t.Fatal("invalid geo URLs accepted")
	}
	after, _ := os.Readlink(filepath.Join(b.geoRoot(), "current"))
	if before != after {
		t.Fatal("failed update lost installed data")
	}
}
func TestProductUpdaterHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Updater(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestProductGeoPreviewSizesAndAutoUpdate(t *testing.T) {
	b := fixture(t)
	domain := append([]byte{8, 2}, geoBytes(2, []byte("discord.com"))...)
	site := geoBytes(1, append(geoBytes(1, []byte("discord")), geoBytes(2, domain)...))
	cidr := append(geoBytes(1, []byte{66, 22, 192, 0}), []byte{16, 18}...)
	ip := geoBytes(1, append(geoBytes(1, []byte("discord")), geoBytes(2, cidr)...))
	if err := core.InstallGeoFiles(b.geoRoot(), site, ip); err != nil {
		t.Fatal(err)
	}
	catalogue := b.geoCatalogue()
	if catalogue["geositeBytes"].(int64) != int64(len(site)) || catalogue["geoipBytes"].(int64) != int64(len(ip)) {
		t.Fatalf("missing geodatabase file sizes: %+v", catalogue)
	}
	rawPreview, err := b.call(context.Background(), "geodata", request{Set: "mixed:discord", Query: "discord", Offset: 0, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	preview := rawPreview.(core.GeoPreview)
	if preview.Total != 2 || preview.Filtered != 1 || len(preview.Entries) != 1 || preview.Entries[0].Value != "discord.com" {
		t.Fatalf("unexpected preview RPC response: %+v", preview)
	}

	// Scheduled update refreshes active set rules and records geo-update-status.json.
	_, _, rev, _ := b.read()
	cfg := []byte(`{"sources":[],"rules":[{"action":"block","sets":["geosite:discord"]}],"geodata":{"autoUpdate":true,"intervalHours":6}}`)
	if _, err := b.call(context.Background(), "save", request{Config: cfg, Nodes: []byte(`[]`), Revision: rev}); err != nil {
		t.Fatal(err)
	}
	parsedCfg, err := core.ReadConfig(bytes.NewReader(cfg))
	if err != nil {
		t.Fatal(err)
	}
	publishTestGeneration(t, b, parsedCfg, nil)
	fetched, refreshed := 0, 0
	if err := b.updateGeoScheduledWith(context.Background(), func(_ context.Context, c core.Config, root string) error {
		fetched++
		if !c.Geodata.AutoUpdate || c.Geodata.IntervalHours != 6 || root != b.geoRoot() {
			t.Fatalf("unexpected scheduled geo config: %+v root=%s", c.Geodata, root)
		}
		return nil
	}, func(_ context.Context) error {
		refreshed++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if fetched != 1 || refreshed != 1 {
		t.Fatalf("expected fetch=1 refresh=1, got fetch=%d refresh=%d", fetched, refreshed)
	}
	if b.lastGeoUpdateTime().IsZero() {
		t.Fatal("expected non-zero lastGeoUpdateTime after successful update")
	}
	status, err := core.ReadActionStatus(b.geoStatusPath())
	if err != nil || !status.OK || status.State != "ok" {
		t.Fatalf("unexpected geo update status: %+v err=%v", status, err)
	}
	updatedCat := b.geoCatalogue()
	if updatedCat["lastUpdate"] == nil {
		t.Fatalf("catalogue missing lastUpdate: %+v", updatedCat)
	}

	// Runtime diagnostics report runtime-geo-updater status based on updater process.
	run := func(_ context.Context, _ string, _ ...string) ([]byte, error) { return []byte(`{}`), nil }
	checksRunning := b.runtimeChecks(context.Background(), run, map[string]any{"updater": map[string]any{"running": true, "pid": os.Getpid()}}, false, false, filepath.Join(b.runtime, "missing"))
	var foundOK, foundLast bool
	for _, ch := range checksRunning {
		if ch.ID == "runtime-geo-updater" && ch.State == "ok" {
			foundOK = true
		}
		if ch.ID == "runtime-geo-updater-action" && ch.Title == "Last geodatabase update" && ch.State == "success" {
			foundLast = true
		}
	}
	if !foundOK || !foundLast {
		t.Fatalf("expected runtime-geo-updater ok and last update check success, got %+v", checksRunning)
	}
	// Failed scheduled update writes an allowlisted error summary readable by ReadActionStatus.
	if err := b.updateGeoScheduledWith(context.Background(), func(_ context.Context, _ core.Config, _ string) error {
		return context.DeadlineExceeded
	}, func(_ context.Context) error { return nil }); err == nil {
		t.Fatal("expected scheduled update failure")
	}
	errStatus, err := core.ReadActionStatus(b.geoStatusPath())
	if err != nil || errStatus.OK || errStatus.State != "error" || errStatus.Error == "" {
		t.Fatalf("unexpected failed geo update status: %+v err=%v", errStatus, err)
	}
	checksStopped := b.runtimeChecks(context.Background(), run, map[string]any{}, false, false, filepath.Join(b.runtime, "missing"))
	var foundErr bool
	for _, ch := range checksStopped {
		if ch.ID == "runtime-geo-updater" && ch.State == "error" {
			foundErr = true
		}
	}
	if !foundErr {
		t.Fatalf("expected runtime-geo-updater error when updater stopped, got %+v", checksStopped)
	}
}
