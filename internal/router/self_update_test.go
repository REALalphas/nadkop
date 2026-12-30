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
	"sync"
	"sync/atomic"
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

func newTestSelfUpdateBackend(t *testing.T) backend {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"updates":{"url":"https://mirror.example/nadkop"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	return backend{config: cfgPath, nodes: filepath.Join(dir, "nodes.json"), runtime: filepath.Join(dir, "run")}
}

func setupFakeAPKPath(t *testing.T) {
	t.Helper()
	binDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(binDir, "apk"), []byte("#!/bin/sh\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func fakeAPKRunner(_ context.Context, name string, args ...string) ([]byte, error) {
	if name == "uname" {
		return []byte("x86_64\n"), nil
	}
	if name == "apk" && len(args) >= 4 {
		switch args[3] {
		case "nadkop":
			return []byte("nadkop-0.3.0-r7\n"), nil
		case "luci-app-nadkop":
			return []byte("luci-app-nadkop-0.3.0-r14\n"), nil
		case "nadkop-nfqws":
			return []byte("nadkop-nfqws-2026.11.01-r1\n"), nil
		}
	}
	return nil, errors.New("unexpected command")
}

func TestCheckSelfUpdatePreservesActiveInstall(t *testing.T) {
	manifest := core.UpdateManifest{
		Tag:     "v0.3.1-r1",
		Core:    "0.3.1-r1",
		UI:      "0.3.1-r1",
		NFQWS:   "2026.11.01-r1",
		BaseURL: "https://mirror.example/nadkop/releases/v0.3.1-r1",
	}
	pid := os.Getpid()
	tick := core.ProcessStart(pid)
	if tick == "" {
		t.Skip("cannot read /proc start tick for current process")
	}

	t.Run("already active before check", func(t *testing.T) {
		b := newTestSelfUpdateBackend(t)
		active := selfUpdateState{
			State:      "downloading",
			Message:    "Downloading release v0.3.1-r1…",
			Available:  true,
			StartedAt:  time.Now().Unix(),
			WorkerPID:  pid,
			WorkerTick: tick,
		}
		if err := b.saveSelfUpdateState(active); err != nil {
			t.Fatal(err)
		}
		fetched := false
		st, err := b.checkSelfUpdate(context.Background(), func(context.Context, string) (core.UpdateManifest, error) {
			fetched = true
			return manifest, nil
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if fetched {
			t.Fatal("expected fetch not to run while installation is active")
		}
		if st.State != "downloading" || st.Message != active.Message || st.WorkerPID != 0 || st.WorkerTick != "" {
			t.Fatalf("unexpected public status: %+v", st)
		}
		disk := b.readSelfUpdateState()
		if disk.State != "downloading" || disk.WorkerPID != pid || disk.WorkerTick != tick || disk.Message != active.Message {
			t.Fatalf("active state on disk was overwritten: %+v", disk)
		}
	})

	t.Run("lock held before disk state becomes active", func(t *testing.T) {
		b := newTestSelfUpdateBackend(t)
		initial := selfUpdateState{State: "available", Message: "Update available", Available: true}
		if err := b.saveSelfUpdateState(initial); err != nil {
			t.Fatal(err)
		}
		unlock, err := b.lockSelfUpdate()
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()
		fetched := false
		st, err := b.checkSelfUpdate(context.Background(), func(context.Context, string) (core.UpdateManifest, error) {
			fetched = true
			return manifest, nil
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if fetched {
			t.Fatal("expected fetch not to run while self-update.lock is held")
		}
		if !st.active() {
			t.Fatalf("expected active state when lock is held, got %+v", st)
		}
		disk := b.readSelfUpdateState()
		if disk.State != initial.State || disk.Message != initial.Message {
			t.Fatalf("disk state was unexpectedly modified while lock held: %+v", disk)
		}
	})

	for _, tc := range []struct {
		name     string
		fetchErr error
	}{
		{name: "install starts during fetch success", fetchErr: nil},
		{name: "install starts during fetch error", fetchErr: errors.New("network down")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newTestSelfUpdateBackend(t)
			active := selfUpdateState{
				State:      "installing",
				Message:    "Installing release v0.3.1-r1…",
				Available:  true,
				StartedAt:  time.Now().Unix(),
				WorkerPID:  pid,
				WorkerTick: tick,
			}
			st, err := b.checkSelfUpdate(context.Background(), func(context.Context, string) (core.UpdateManifest, error) {
				if err := b.saveSelfUpdateState(active); err != nil {
					t.Fatalf("failed to write active state: %v", err)
				}
				return manifest, tc.fetchErr
			})
			if tc.fetchErr == nil && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.fetchErr != nil && !errors.Is(err, tc.fetchErr) {
				t.Fatalf("expected error %v, got %v", tc.fetchErr, err)
			}
			if st.State != "installing" || st.Message != active.Message || st.WorkerPID != 0 || st.WorkerTick != "" {
				t.Fatalf("unexpected returned status: %+v", st)
			}
			disk := b.readSelfUpdateState()
			if disk.State != "installing" || disk.WorkerPID != pid || disk.WorkerTick != tick || disk.Message != active.Message {
				t.Fatalf("active state on disk was overwritten: %+v", disk)
			}
		})
	}
}

func TestSelfUpdateStatusRespectsHeldLock(t *testing.T) {
	b := newTestSelfUpdateBackend(t)
	if err := b.saveSelfUpdateState(selfUpdateState{
		State:     "checking",
		Message:   "Checking…",
		StartedAt: time.Now().Unix() - 10,
	}); err != nil {
		t.Fatal(err)
	}
	unlock, err := b.lockSelfUpdate()
	if err != nil {
		t.Fatal(err)
	}
	st := b.selfUpdateStatus(context.Background())
	if st.State != "checking" {
		unlock()
		t.Fatalf("expected checking state while self-update.lock is held, got %+v", st)
	}
	unlock()
	st = b.selfUpdateStatus(context.Background())
	if st.State != "failed" {
		t.Fatalf("expected failed state after self-update.lock released for dead worker, got %+v", st)
	}
}

func TestStartSelfUpdateWorkerConcurrent(t *testing.T) {
	setupFakeAPKPath(t)
	b := newTestSelfUpdateBackend(t)
	pid := os.Getpid()
	tick := core.ProcessStart(pid)
	if tick == "" {
		t.Skip("cannot read /proc start tick for current process")
	}
	var starts atomic.Int32
	var successes atomic.Int32
	var busy atomic.Int32
	const callers = 16
	startBarrier := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, callers)
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startBarrier
			st, err := b.startSelfUpdateWorkerWith(context.Background(), fakeAPKRunner, func(string) (int, string, error) {
				starts.Add(1)
				time.Sleep(25 * time.Millisecond)
				return pid, tick, nil
			})
			if err == nil {
				successes.Add(1)
				if st.State != "checking" || st.WorkerPID != 0 || st.WorkerTick != "" {
					errs <- errors.New("unexpected started public state")
				}
				return
			}
			if err.Error() == "An update is already in progress" {
				busy.Add(1)
				return
			}
			errs <- err
		}()
	}
	close(startBarrier)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if starts.Load() != 1 || successes.Load() != 1 || busy.Load() != callers-1 {
		t.Fatalf("expected 1 start, 1 success, %d busy; got starts=%d successes=%d busy=%d", callers-1, starts.Load(), successes.Load(), busy.Load())
	}
	disk := b.readSelfUpdateState()
	if disk.State != "checking" || disk.WorkerPID != pid || disk.WorkerTick != tick {
		t.Fatalf("unexpected persisted worker state: %+v", disk)
	}
}

func TestStartSelfUpdateWorkerRejectsHeldLockAndGraceWindow(t *testing.T) {
	setupFakeAPKPath(t)

	t.Run("held lock", func(t *testing.T) {
		b := newTestSelfUpdateBackend(t)
		initial := selfUpdateState{State: "available", Message: "Update available", Available: true}
		if err := b.saveSelfUpdateState(initial); err != nil {
			t.Fatal(err)
		}
		unlock, err := b.lockSelfUpdate()
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()
		called := false
		_, err = b.startSelfUpdateWorkerWith(context.Background(), fakeAPKRunner, func(string) (int, string, error) {
			called = true
			return os.Getpid(), core.ProcessStart(os.Getpid()), nil
		})
		if err == nil || err.Error() != "An update is already in progress" || called {
			t.Fatalf("expected busy rejection without spawning worker, got called=%v err=%v", called, err)
		}
		disk := b.readSelfUpdateState()
		if disk.State != initial.State || disk.Message != initial.Message {
			t.Fatalf("disk state was overwritten: %+v", disk)
		}
	})

	t.Run("starting worker grace window", func(t *testing.T) {
		b := newTestSelfUpdateBackend(t)
		initial := selfUpdateState{State: "checking", Message: "Starting update check…", StartedAt: time.Now().Unix()}
		if err := b.saveSelfUpdateState(initial); err != nil {
			t.Fatal(err)
		}
		called := false
		_, err := b.startSelfUpdateWorkerWith(context.Background(), fakeAPKRunner, func(string) (int, string, error) {
			called = true
			return os.Getpid(), core.ProcessStart(os.Getpid()), nil
		})
		if err == nil || err.Error() != "An update is already in progress" || called {
			t.Fatalf("expected busy rejection during startup grace window, got called=%v err=%v", called, err)
		}
		disk := b.readSelfUpdateState()
		if disk.State != initial.State || disk.Message != initial.Message || disk.StartedAt != initial.StartedAt {
			t.Fatalf("disk state was overwritten: %+v", disk)
		}
	})
}

func TestCheckSelfUpdateConcurrentWithWorkerStart(t *testing.T) {
	setupFakeAPKPath(t)
	manifest := core.UpdateManifest{
		Tag:     "v0.3.1-r1",
		Core:    "0.3.1-r1",
		UI:      "0.3.1-r1",
		NFQWS:   "2026.11.01-r1",
		BaseURL: "https://mirror.example/nadkop/releases/v0.3.1-r1",
	}
	pid := os.Getpid()
	tick := core.ProcessStart(pid)
	if tick == "" {
		t.Skip("cannot read /proc start tick for current process")
	}

	for _, tc := range []struct {
		name     string
		fetchErr error
	}{
		{name: "fetch succeeds while worker starts", fetchErr: nil},
		{name: "fetch fails while worker starts", fetchErr: errors.New("network down")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newTestSelfUpdateBackend(t)
			inFetch := make(chan struct{})
			workerStarted := make(chan struct{})

			type checkResult struct {
				st  selfUpdateState
				err error
			}
			checkDone := make(chan checkResult, 1)
			go func() {
				st, err := b.checkSelfUpdate(context.Background(), func(context.Context, string) (core.UpdateManifest, error) {
					close(inFetch)
					<-workerStarted
					return manifest, tc.fetchErr
				})
				checkDone <- checkResult{st: st, err: err}
			}()

			// Wait until checkSelfUpdate is inside fetch, then start the worker in
			// another goroutine. This also proves fetch does not hold state lock.
			select {
			case <-inFetch:
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for checkSelfUpdate to enter fetch")
			}

			type workerResult struct {
				st  selfUpdateState
				err error
			}
			workerDone := make(chan workerResult, 1)
			go func() {
				st, err := b.startSelfUpdateWorkerWith(context.Background(), fakeAPKRunner, func(string) (int, string, error) {
					return pid, tick, nil
				})
				workerDone <- workerResult{st: st, err: err}
			}()

			var wr workerResult
			select {
			case wr = <-workerDone:
			case <-time.After(5 * time.Second):
				t.Fatal("startSelfUpdateWorkerWith blocked while checkSelfUpdate was in fetch")
			}
			if wr.err != nil {
				t.Fatalf("startSelfUpdateWorkerWith failed: %v", wr.err)
			}
			if wr.st.State != "checking" {
				t.Fatalf("unexpected worker start state: %+v", wr.st)
			}

			close(workerStarted)

			var cr checkResult
			select {
			case cr = <-checkDone:
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for checkSelfUpdate to finish")
			}
			if tc.fetchErr == nil && cr.err != nil {
				t.Fatalf("unexpected check error: %v", cr.err)
			}
			if tc.fetchErr != nil && !errors.Is(cr.err, tc.fetchErr) {
				t.Fatalf("expected check error %v, got %v", tc.fetchErr, cr.err)
			}
			if cr.st.State != "checking" || cr.st.WorkerPID != 0 || cr.st.WorkerTick != "" {
				t.Fatalf("expected active public state from checkSelfUpdate, got %+v", cr.st)
			}
			disk := b.readSelfUpdateState()
			if disk.State != "checking" || disk.WorkerPID != pid || disk.WorkerTick != tick {
				t.Fatalf("active worker state on disk was overwritten: %+v", disk)
			}
		})
	}
}

func TestLockSelfUpdateForApplySurvivesConcurrentProbes(t *testing.T) {
	setupFakeAPKPath(t)
	b := newTestSelfUpdateBackend(t)
	if err := b.saveSelfUpdateState(selfUpdateState{State: "available", Message: "Update available", Available: true}); err != nil {
		t.Fatal(err)
	}
	// Ensure self-update.lock exists so direct selfUpdateLockBusy() probes actually flock it.
	initUnlock, err := b.lockSelfUpdate()
	if err != nil {
		t.Fatal(err)
	}
	initUnlock()

	stop := make(chan struct{})
	var wg sync.WaitGroup
	probeErrs := make(chan error, 16)

	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_ = b.selfUpdateStatus(context.Background())
				}
			}
		}()
	}
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_, _ = b.checkSelfUpdate(context.Background(), func(context.Context, string) (core.UpdateManifest, error) {
						return core.UpdateManifest{}, errors.New("offline")
					})
				}
			}
		}()
	}
	// Direct uncoordinated selfUpdateLockBusy probes exercise the bounded retry path.
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					if _, err := b.selfUpdateLockBusy(); err != nil {
						select {
						case probeErrs <- err:
						default:
						}
						return
					}
				}
			}
		}()
	}

	const attempts = 50
	for i := 0; i < attempts; i++ {
		unlock, err := b.lockSelfUpdateForApply(context.Background())
		if err != nil {
			close(stop)
			wg.Wait()
			t.Fatalf("attempt %d: unexpected lockSelfUpdateForApply error under concurrent probes: %v", i, err)
		}
		unlock()
	}
	close(stop)
	wg.Wait()
	close(probeErrs)
	for err := range probeErrs {
		t.Fatalf("unexpected probe error: %v", err)
	}

	// Real held lock must still be rejected with errSelfUpdateBusy.
	holdUnlock, err := b.lockSelfUpdate()
	if err != nil {
		t.Fatal(err)
	}
	defer holdUnlock()

	start := time.Now()
	if _, err := b.lockSelfUpdateForApply(context.Background()); !errors.Is(err, errSelfUpdateBusy) {
		t.Fatalf("expected errSelfUpdateBusy for held lock, got %v", err)
	}
	if elapsed := time.Since(start); elapsed < selfUpdateLockRetryTimeout/2 || elapsed > 2*time.Second {
		t.Fatalf("unexpected retry duration for held lock: %v", elapsed)
	}

	// Canceled context must abort promptly.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start = time.Now()
	if _, err := b.lockSelfUpdateForApply(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("canceled lockSelfUpdateForApply took too long: %v", elapsed)
	}
}

func TestSelfUpdateLockBusyAndStatusDoNotCreateLockFile(t *testing.T) {
	b := newTestSelfUpdateBackend(t)

	busy, err := b.selfUpdateLockBusy()
	if err != nil || busy {
		t.Fatalf("expected (false, nil) for missing lock file, got (%v, %v)", busy, err)
	}
	if _, err := os.Stat(b.selfUpdateLockPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("selfUpdateLockBusy created %s: err=%v", b.selfUpdateLockPath(), err)
	}
	if _, err := os.Stat(b.runtime); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("selfUpdateLockBusy created runtime dir %s: err=%v", b.runtime, err)
	}

	st := b.selfUpdateStatus(context.Background())
	if st.State != "idle" {
		t.Fatalf("expected idle state, got %+v", st)
	}
	if _, err := os.Stat(b.selfUpdateLockPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("selfUpdateStatus created %s: err=%v", b.selfUpdateLockPath(), err)
	}
}

func TestSelfUpdateStatusNormalizesNonActiveHeldLock(t *testing.T) {
	b := newTestSelfUpdateBackend(t)
	initial := selfUpdateState{State: "failed", Error: "old failure", Message: "old failure"}
	if err := b.saveSelfUpdateState(initial); err != nil {
		t.Fatal(err)
	}
	unlock, err := b.lockSelfUpdate()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()

	st := b.selfUpdateStatus(context.Background())
	if st.State != "checking" || st.Message != errSelfUpdateBusy.Error() || st.Error != "" {
		t.Fatalf("expected normalized active status when lock held, got %+v", st)
	}
	disk := b.readSelfUpdateState()
	if disk.State != initial.State || disk.Error != initial.Error || disk.Message != initial.Message {
		t.Fatalf("selfUpdateStatus should not persist synthetic checking state, got %+v", disk)
	}
}
