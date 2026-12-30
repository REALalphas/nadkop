package router

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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

func TestSelfUpdateZombieWorkerDoesNotStickOrBlock(t *testing.T) {
	dir := t.TempDir()
	b := backend{
		config:  filepath.Join(dir, "config.json"),
		nodes:   filepath.Join(dir, "nodes.json"),
		runtime: filepath.Join(dir, "run"),
	}

	cmd := exec.Command("/bin/sh", "-c", "read _")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	reaped := false
	defer func() {
		_ = stdin.Close()
		if !reaped {
			_ = cmd.Wait()
		}
	}()

	tick := core.ProcessStart(pid)
	if tick == "" {
		t.Fatalf("expected live start tick for child %d", pid)
	}
	if !selfUpdateProcessAlive(pid, tick) {
		t.Fatalf("expected live child %d to be reported alive", pid)
	}

	// Transition child to zombie state Z without reaping it yet.
	_ = stdin.Close()
	statPath := fmt.Sprintf("/proc/%d/stat", pid)
	deadline := time.Now().Add(5 * time.Second)
	isZombie := false
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(statPath)
		if err == nil {
			if end := bytes.LastIndexByte(data, ')'); end >= 0 {
				fields := strings.Fields(string(data[end+1:]))
				if len(fields) >= 20 && fields[0] == "Z" {
					isZombie = true
					break
				}
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !isZombie {
		t.Fatalf("child process %d did not reach zombie state Z", pid)
	}

	if selfUpdateProcessAlive(pid, tick) {
		t.Fatalf("expected zombie worker %d not to be reported alive", pid)
	}

	// Active state pointing at the zombie worker must transition to failed even within startup window.
	stuck := selfUpdateState{
		State:      "installing",
		Message:    "Installing release…",
		StartedAt:  time.Now().Unix(),
		WorkerPID:  pid,
		WorkerTick: tick,
	}
	if err := b.writeSelfUpdateState(stuck); err != nil {
		t.Fatal(err)
	}
	st := b.selfUpdateStatus(context.Background())
	if st.State != "failed" || st.WorkerPID != 0 || st.WorkerTick != "" {
		t.Fatalf("expected failed state for zombie worker, got %+v", st)
	}
	if persisted := b.readSelfUpdateState(); persisted.State != "failed" {
		t.Fatalf("expected persisted failed state after zombie cleanup, got %+v", persisted)
	}

	// Starting a new update while state still references the zombie must not be blocked.
	if err := b.writeSelfUpdateState(stuck); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", t.TempDir())
	_, err = b.startSelfUpdateWorker(context.Background())
	if err == nil || strings.Contains(err.Error(), "already in progress") {
		t.Fatalf("expected startSelfUpdateWorker to bypass zombie worker, got err=%v", err)
	}

	reaped = true
	_ = cmd.Wait()
}

func TestStartAndReapReapsExitedChild(t *testing.T) {
	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer devNull.Close()

	cmd := exec.Command("/bin/sh", "-c", "exit 0")
	cmd.Stdin = devNull
	cmd.Stdout = devNull
	cmd.Stderr = devNull
	if err := startAndReap(cmd); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	procPath := fmt.Sprintf("/proc/%d", pid)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(procPath); os.IsNotExist(err) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	data, _ := os.ReadFile(procPath + "/stat")
	t.Fatalf("child process %d was not reaped (stat: %s)", pid, strings.TrimSpace(string(data)))
}

