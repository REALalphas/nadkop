package router

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"nadkop/internal/core"
)

func TestParseAndVerifySHA256(t *testing.T) {
	payload := []byte("nadkop-package-bytes")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])
	sums := parseSHA256Sums([]byte(hexSum + "  nadkop-0.3.0-r7-x86_64.apk\n" + hexSum + " *install-openwrt.sh\nbad line\n"))
	if err := verifySHA256("nadkop-0.3.0-r7-x86_64.apk", payload, sums); err != nil {
		t.Fatal(err)
	}
	if err := verifySHA256("install-openwrt.sh", payload, sums); err != nil {
		t.Fatal(err)
	}
	if err := verifySHA256("missing.apk", payload, sums); err == nil {
		t.Fatal("expected missing checksum error")
	}
	if err := verifySHA256("nadkop-0.3.0-r7-x86_64.apk", []byte("tampered"), sums); err == nil {
		t.Fatal("expected checksum mismatch error")
	}
}

func TestSelfUpdateStatusHandlesDeadAndStartingWorkers(t *testing.T) {
	dir := t.TempDir()
	b := backend{config: filepath.Join(dir, "config.json"), nodes: filepath.Join(dir, "nodes.json"), runtime: filepath.Join(dir, "run")}
	_ = b.writeSelfUpdateState(selfUpdateState{
		State:      "downloading",
		StartedAt:  time.Now().Unix() - 10,
		WorkerPID:  999999999,
		WorkerTick: "123",
	})
	st := b.selfUpdateStatus(context.Background())
	if st.State != "failed" || st.WorkerPID != 0 || st.WorkerTick != "" {
		t.Fatalf("expected failed public state for dead worker, got %+v", st)
	}
	_ = b.writeSelfUpdateState(selfUpdateState{
		State:     "checking",
		StartedAt: time.Now().Unix(),
	})
	st = b.selfUpdateStatus(context.Background())
	if st.State != "checking" {
		t.Fatalf("expected checking state during startup handoff, got %+v", st)
	}
}

func TestCheckSelfUpdateTransitions(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	_ = os.WriteFile(cfgPath, []byte(`{"updates":{"url":"https://mirror.example/nadkop"}}`), 0600)
	b := backend{config: cfgPath, nodes: filepath.Join(dir, "nodes.json"), runtime: filepath.Join(dir, "run")}

	manifest := core.UpdateManifest{
		Tag:     "v0.3.0-r14",
		Core:    "0.3.0-r7",
		UI:      "0.3.0-r14",
		NFQWS:   "2026.11.01-r1",
		BaseURL: "https://mirror.example/nadkop/releases/v0.3.0-r14",
	}
	st, err := b.checkSelfUpdate(context.Background(), func(context.Context, string) (core.UpdateManifest, error) {
		return manifest, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if st.State != "up_to_date" || st.SourceURL != "https://mirror.example/nadkop" || st.Latest == nil || st.Latest.Tag != "v0.3.0-r14" {
		t.Fatalf("unexpected status: %+v", st)
	}
	// Failure updates error state without hiding sourceURL or last check time.
	st, err = b.checkSelfUpdate(context.Background(), func(context.Context, string) (core.UpdateManifest, error) {
		return core.UpdateManifest{}, errors.New("network down")
	})
	if err == nil || st.State != "failed" || st.Error != "network down" {
		t.Fatalf("expected failed status, got %+v err=%v", st, err)
	}
}

func TestRPCUpdateRejectsUnknownAction(t *testing.T) {
	var out bytes.Buffer
	if err := Run([]string{"call", "update"}, bytes.NewBufferString(`{"action":"invalid"}`), &out); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(out.Bytes(), []byte("Unknown update action")) {
		t.Fatalf("unexpected response: %s", out.String())
	}
}

func TestRuntimeDiagnosticsAutoUpdate(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "current")
	_ = os.MkdirAll(current, 0700)
	_ = os.WriteFile(filepath.Join(current, "runtime.json"), []byte(`{"transparent":{"enabled":false},"socksPort":1080,"updateIntervalHours":0,"autoUpdate":true}`), 0600)
	b := backend{runtime: dir}
	run := func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("unused") }
	checks := b.runtimeChecks(context.Background(), run, map[string]any{"updater": map[string]any{"running": true}}, false, true, filepath.Join(dir, "queue"))
	found := false
	for _, c := range checks {
		if c.ID == "runtime-self-update" && c.State == "ok" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected ok runtime-self-update check, got %+v", checks)
	}
	checks = b.runtimeChecks(context.Background(), run, map[string]any{}, false, true, filepath.Join(dir, "queue"))
	found = false
	for _, c := range checks {
		if c.ID == "runtime-self-update" && c.State == "error" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected error runtime-self-update check when updater stopped, got %+v", checks)
	}
}
