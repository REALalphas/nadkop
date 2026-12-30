package router

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"nadkop/internal/core"
)

const (
	selfUpdateStateFile         = "self-update.json"
	selfUpdateLockFile          = "self-update.lock"
	selfUpdateStateLockFile     = "self-update-state.lock"
	maxManifestBytes            = 65536
	maxChecksumsBytes           = 65536
	maxPackageBytes             = 64 << 20
	updateHTTPTimeout           = 60 * time.Second
	updateCheckTimeout          = 15 * time.Second
	updateInstallTime           = 5 * time.Minute
	selfUpdateLockRetryTimeout  = 250 * time.Millisecond
	selfUpdateLockRetryInterval = 2 * time.Millisecond
)

var errSelfUpdateBusy = errors.New("An update operation is already running")

type selfUpdateState struct {
	State       string               `json:"state"`
	Message     string               `json:"message,omitempty"`
	Error       string               `json:"error,omitempty"`
	Installed   core.PackageVersions `json:"installed"`
	Latest      *core.UpdateManifest `json:"latest,omitempty"`
	Upgradable  []string             `json:"upgradable,omitempty"`
	Available   bool                 `json:"available"`
	Downgrade   bool                 `json:"downgrade,omitempty"`
	UIUpdated   bool                 `json:"uiUpdated,omitempty"`
	PkgType     string               `json:"pkgType,omitempty"`
	Arch        string               `json:"arch,omitempty"`
	SourceURL   string               `json:"sourceURL,omitempty"`
	LastCheckAt int64                `json:"lastCheckAt,omitempty"`
	StartedAt   int64                `json:"startedAt,omitempty"`
	FinishedAt  int64                `json:"finishedAt,omitempty"`
	// Private process identity; cleared in public() before returning over RPC.
	WorkerPID  int    `json:"workerPID,omitempty"`
	WorkerTick string `json:"workerTick,omitempty"`
}

func (s selfUpdateState) active() bool {
	return s.State == "checking" || s.State == "downloading" || s.State == "installing"
}

func (s selfUpdateState) running(now int64) bool {
	if !s.active() {
		return false
	}
	if s.WorkerPID == 0 && s.StartedAt > 0 && now >= s.StartedAt && now-s.StartedAt < 5 {
		return true
	}
	return selfUpdateProcessAlive(s.WorkerPID, s.WorkerTick)
}

func (s selfUpdateState) public() selfUpdateState {
	s.WorkerPID = 0
	s.WorkerTick = ""
	if s.Upgradable == nil {
		s.Upgradable = []string{}
	}
	return s
}

func (b backend) selfUpdateStatePath() string {
	return filepath.Join(b.runtime, selfUpdateStateFile)
}

func (b backend) selfUpdateLockPath() string {
	return filepath.Join(b.runtime, selfUpdateLockFile)
}

func (b backend) selfUpdateStateLockPath() string {
	return filepath.Join(b.runtime, selfUpdateStateLockFile)
}

func (b backend) lockSelfUpdate() (func(), error) {
	if err := os.MkdirAll(b.runtime, 0711); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(b.selfUpdateLockPath(), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, errSelfUpdateBusy
		}
		return nil, err
	}
	return func() {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}

// lockSelfUpdateState serializes read-modify-write access to self-update.json.
// Lock ordering: always acquire self-update.lock (outer) before
// self-update-state.lock (inner), or only attempt self-update.lock
// non-blocking (LOCK_NB) while holding self-update-state.lock.
func (b backend) lockSelfUpdateState() (func(), error) {
	if err := os.MkdirAll(b.runtime, 0711); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(b.selfUpdateStateLockPath(), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			f.Close()
			return nil, err
		}
		break
	}
	return func() {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}

// selfUpdateLockBusy probes self-update.lock without creating it or its parent
// directory when absent. Callers hold self-update-state.lock to serialize
// probes against tryLockSelfUpdate.
func (b backend) selfUpdateLockBusy() (bool, error) {
	f, err := os.OpenFile(b.selfUpdateLockPath(), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return true, nil
		}
		return false, err
	}
	syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return false, nil
}

// tryLockSelfUpdate acquires self-update-state.lock around a non-blocking
// self-update.lock attempt so in-process probes from selfUpdateStatus or
// checkSelfUpdate cannot cause a spurious errSelfUpdateBusy for applySelfUpdate.
func (b backend) tryLockSelfUpdate() (func(), error) {
	unlockState, err := b.lockSelfUpdateState()
	if err != nil {
		return nil, err
	}
	defer unlockState()
	return b.lockSelfUpdate()
}

// lockSelfUpdateForApply acquires self-update.lock for an update worker or CLI
// apply, retrying briefly on errSelfUpdateBusy to ride out transient probes
// (e.g. from external processes) while still failing fast when a real worker
// holds the lock.
func (b backend) lockSelfUpdateForApply(ctx context.Context) (func(), error) {
	deadline := time.Now().Add(selfUpdateLockRetryTimeout)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		unlock, err := b.tryLockSelfUpdate()
		if err == nil || !errors.Is(err, errSelfUpdateBusy) {
			return unlock, err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, errSelfUpdateBusy
		}
		wait := selfUpdateLockRetryInterval
		if remaining < wait {
			wait = remaining
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func (s selfUpdateState) withBusyLock() selfUpdateState {
	if !s.active() {
		s.State = "checking"
		s.Message = errSelfUpdateBusy.Error()
		s.Error = ""
	}
	return s
}

func (b backend) activeSelfUpdateState() (*selfUpdateState, error) {
	unlockState, err := b.lockSelfUpdateState()
	if err != nil {
		return nil, err
	}
	defer unlockState()
	return b.activeSelfUpdateStateLocked()
}

func (b backend) activeSelfUpdateStateLocked() (*selfUpdateState, error) {
	current := b.readSelfUpdateState()
	busy, err := b.selfUpdateLockBusy()
	if err != nil {
		return nil, err
	}
	if busy {
		current = current.withBusyLock()
		return &current, nil
	}
	if current.running(time.Now().Unix()) {
		return &current, nil
	}
	return nil, nil
}

func (b backend) saveSelfUpdateState(s selfUpdateState) error {
	unlockState, err := b.lockSelfUpdateState()
	if err != nil {
		return err
	}
	defer unlockState()
	return b.writeSelfUpdateState(s)
}

func (b backend) readSelfUpdateState() selfUpdateState {
	s := selfUpdateState{State: "idle", Upgradable: []string{}}
	f, err := os.OpenFile(b.selfUpdateStatePath(), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return s
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 16384 {
		return s
	}
	data, err := io.ReadAll(io.LimitReader(f, 16385))
	if err != nil || len(data) > 16384 {
		return s
	}
	var parsed selfUpdateState
	if json.Unmarshal(data, &parsed) != nil || parsed.State == "" {
		return s
	}
	if parsed.Upgradable == nil {
		parsed.Upgradable = []string{}
	}
	return parsed
}

func (b backend) writeSelfUpdateState(s selfUpdateState) error {
	if err := os.MkdirAll(b.runtime, 0711); err != nil {
		return err
	}
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(b.runtime, ".self-update-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := f.Chmod(0600); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), b.selfUpdateStatePath())
}

func selfUpdateProcessAlive(pid int, tick string) bool {
	if pid <= 0 || tick == "" {
		return false
	}
	return core.ProcessStart(pid) == tick
}

func (b backend) detectPackageEnv(ctx context.Context, run commandRunner) (string, string, core.PackageVersions) {
	var versions core.PackageVersions
	pkgType := ""
	arch := ""
	if out, err := run(ctx, "uname", "-m"); err == nil {
		arch = strings.TrimSpace(string(out))
	}
	if _, err := exec.LookPath("apk"); err == nil {
		pkgType = "apk"
		for _, item := range []struct {
			name string
			dst  *string
		}{
			{"nadkop", &versions.Core},
			{"luci-app-nadkop", &versions.UI},
			{"nadkop-nfqws", &versions.NFQWS},
		} {
			out, err := run(ctx, "apk", "info", "-e", "-v", item.name)
			if err != nil {
				continue
			}
			line := strings.TrimSpace(string(out))
			if strings.HasPrefix(line, item.name+"-") {
				if v, ok := core.NormalizePackageVersion(strings.TrimPrefix(line, item.name+"-")); ok {
					*item.dst = v
				}
			}
		}
	} else if _, err := exec.LookPath("opkg"); err == nil {
		pkgType = "opkg"
		for _, item := range []struct {
			name string
			dst  *string
		}{
			{"nadkop", &versions.Core},
			{"luci-app-nadkop", &versions.UI},
			{"nadkop-nfqws", &versions.NFQWS},
		} {
			out, err := run(ctx, "opkg", "list-installed", item.name)
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(out), "\n") {
				prefix := item.name + " - "
				if strings.HasPrefix(line, prefix) {
					if v, ok := core.NormalizePackageVersion(strings.TrimPrefix(line, prefix)); ok {
						*item.dst = v
					}
					break
				}
			}
		}
	}
	return pkgType, arch, versions
}

func (b backend) readUpdateConfig() core.Config {
	data, err := os.ReadFile(b.config)
	if err != nil {
		return core.Config{}
	}
	c, err := core.ReadConfig(bytes.NewReader(data))
	if err != nil {
		return core.Config{}
	}
	return c
}

func newUpdateHTTPClient(sourceURL string, timeout time.Duration) *http.Client {
	src, _ := url.Parse(sourceURL)
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" || len(via) > 5 {
				return errors.New("invalid update redirect")
			}
			if src != nil && !strings.EqualFold(req.URL.Host, src.Host) {
				return errors.New("update redirect changed host")
			}
			return nil
		},
	}
}

func fetchUpdateBytes(ctx context.Context, client *http.Client, rawURL string, limit int64) ([]byte, int, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, 0, errors.New("Update URL must use HTTPS")
	}
	req, err := http.NewRequestWithContext(ctx, "GET", rawURL, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "Nadkop-Updater")
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, errors.New("Failed to reach update server")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, fmt.Errorf("Update server returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, resp.StatusCode, errors.New("Downloaded update file exceeds size limit or failed to read")
	}
	return data, resp.StatusCode, nil
}

func fetchUpdateManifest(ctx context.Context, sourceURL string) (core.UpdateManifest, error) {
	base, err := core.ValidateUpdateURL(sourceURL)
	if err != nil || base == "" {
		return core.UpdateManifest{}, errors.New("Invalid update server URL")
	}
	client := newUpdateHTTPClient(base, updateCheckTimeout)
	data, status, err := fetchUpdateBytes(ctx, client, base+"/latest.json", maxManifestBytes)
	if err == nil {
		return core.ParseUpdateManifest(data, base)
	}
	if status != http.StatusNotFound {
		return core.UpdateManifest{}, err
	}
	script, _, err := fetchUpdateBytes(ctx, client, base+"/get-nadkop.sh", maxManifestBytes)
	if err != nil {
		return core.UpdateManifest{}, err
	}
	return core.ParseGetScriptManifest(script, base)
}

func parseSHA256Sums(data []byte) map[string]string {
	sums := map[string]string{}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 2 {
			continue
		}
		digest := strings.ToLower(fields[0])
		name := strings.TrimPrefix(fields[1], "*")
		if len(digest) != 64 {
			continue
		}
		if _, err := hex.DecodeString(digest); err != nil {
			continue
		}
		sums[name] = digest
	}
	return sums
}

func verifySHA256(name string, data []byte, sums map[string]string) error {
	want, ok := sums[name]
	if !ok {
		return fmt.Errorf("Checksum entry missing for %s", name)
	}
	got := sha256.Sum256(data)
	if hex.EncodeToString(got[:]) != want {
		return fmt.Errorf("Checksum mismatch for %s", name)
	}
	return nil
}

func (b backend) selfUpdateStatus(ctx context.Context) selfUpdateState {
	pkgType, arch, installed := b.detectPackageEnv(ctx, command)
	sourceURL := core.UpdateBaseURL(b.readUpdateConfig())
	now := time.Now().Unix()

	var s selfUpdateState
	if unlockState, err := b.lockSelfUpdateState(); err == nil {
		s = b.readSelfUpdateState()
		busy, lockErr := b.selfUpdateLockBusy()
		s.Installed = installed
		s.PkgType = pkgType
		s.Arch = arch
		s.SourceURL = sourceURL
		if lockErr == nil {
			if busy {
				s = s.withBusyLock()
			} else if s.active() && !s.running(now) {
				s.State = "failed"
				s.Error = "Update process stopped before finishing; inspect installed versions and service status"
				s.Message = s.Error
				s.WorkerPID = 0
				s.WorkerTick = ""
				if s.FinishedAt == 0 {
					s.FinishedAt = now
				}
				_ = b.writeSelfUpdateState(s)
			}
		}
		unlockState()
	} else {
		s = b.readSelfUpdateState()
		s.Installed = installed
		s.PkgType = pkgType
		s.Arch = arch
		s.SourceURL = sourceURL
	}
	if s.Latest != nil {
		if upgradable, downgrade, err := core.PlanUpdate(installed, *s.Latest); err == nil {
			s.Upgradable = upgradable
			s.Available = len(upgradable) > 0 && !downgrade
			s.Downgrade = downgrade
		}
	}
	return s.public()
}

func (b backend) checkSelfUpdate(ctx context.Context, fetch func(context.Context, string) (core.UpdateManifest, error)) (selfUpdateState, error) {
	if fetch == nil {
		fetch = fetchUpdateManifest
	}
	if active, err := b.activeSelfUpdateState(); err != nil {
		return b.readSelfUpdateState().public(), err
	} else if active != nil {
		return active.public(), nil
	}
	cfg := b.readUpdateConfig()
	sourceURL := core.UpdateBaseURL(cfg)
	pkgType, arch, installed := b.detectPackageEnv(ctx, command)
	manifest, err := fetch(ctx, sourceURL)
	now := time.Now().Unix()

	unlockState, lockErr := b.lockSelfUpdateState()
	if lockErr != nil {
		if err != nil {
			return b.readSelfUpdateState().public(), err
		}
		return b.readSelfUpdateState().public(), lockErr
	}
	defer unlockState()
	if active, activeErr := b.activeSelfUpdateStateLocked(); activeErr != nil {
		if err != nil {
			return b.readSelfUpdateState().public(), err
		}
		return b.readSelfUpdateState().public(), activeErr
	} else if active != nil {
		if err != nil {
			return active.public(), err
		}
		return active.public(), nil
	}
	if err != nil {
		s := b.readSelfUpdateState()
		s.State = "failed"
		s.Error = err.Error()
		s.Message = err.Error()
		s.FinishedAt = now
		s.WorkerPID = 0
		s.WorkerTick = ""
		s.Installed = installed
		s.PkgType = pkgType
		s.Arch = arch
		s.SourceURL = sourceURL
		s.LastCheckAt = now
		_ = b.writeSelfUpdateState(s)
		return s.public(), err
	}
	upgradable, downgrade, planErr := core.PlanUpdate(installed, manifest)
	s := selfUpdateState{
		Installed:   installed,
		Latest:      &manifest,
		Upgradable:  upgradable,
		Available:   planErr == nil && len(upgradable) > 0 && !downgrade,
		Downgrade:   downgrade,
		PkgType:     pkgType,
		Arch:        arch,
		SourceURL:   sourceURL,
		LastCheckAt: now,
		FinishedAt:  now,
	}
	if planErr != nil {
		s.State = "failed"
		s.Error = planErr.Error()
		s.Message = planErr.Error()
	} else if downgrade {
		s.State = "up_to_date"
		s.Message = fmt.Sprintf("Installed version is newer than release %s; downgrade skipped", manifest.Tag)
	} else if len(upgradable) > 0 {
		s.State = "available"
		s.Message = fmt.Sprintf("Update %s is available (%s)", manifest.Tag, strings.Join(upgradable, ", "))
	} else {
		s.State = "up_to_date"
		s.Message = fmt.Sprintf("Nadkop is up to date (%s)", manifest.Tag)
	}
	_ = b.writeSelfUpdateState(s)
	return s.public(), planErr
}

func startDetachedUpdateWorker(exe string) (int, string, error) {
	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return 0, "", err
	}
	defer devNull.Close()
	cmd := exec.Command(exe, "update-worker")
	cmd.Stdin = devNull
	cmd.Stdout = devNull
	cmd.Stderr = devNull
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return 0, "", err
	}
	pid := cmd.Process.Pid
	tick := core.ProcessStart(pid)
	go func() { _ = cmd.Wait() }()
	return pid, tick, nil
}

func (b backend) startSelfUpdateWorker(ctx context.Context) (selfUpdateState, error) {
	return b.startSelfUpdateWorkerWith(ctx, command, startDetachedUpdateWorker)
}

func (b backend) startSelfUpdateWorkerWith(
	ctx context.Context,
	run commandRunner,
	start func(exe string) (int, string, error),
) (selfUpdateState, error) {
	if active, err := b.activeSelfUpdateState(); err != nil {
		return b.readSelfUpdateState().public(), err
	} else if active != nil {
		return active.public(), errors.New("An update is already in progress")
	}
	pkgType, arch, installed := b.detectPackageEnv(ctx, run)
	if pkgType == "" {
		return selfUpdateState{}, errors.New("Automatic installation requires OpenWrt with apk or opkg")
	}
	if arch != "x86_64" && arch != "aarch64" {
		return selfUpdateState{}, fmt.Errorf("Unsupported release architecture: %s", arch)
	}
	exe, err := os.Executable()
	if err != nil {
		exe = "/usr/bin/nadkop"
	}
	sourceURL := core.UpdateBaseURL(b.readUpdateConfig())

	unlockState, err := b.lockSelfUpdateState()
	if err != nil {
		return selfUpdateState{}, errors.New("Cannot record update state")
	}
	defer unlockState()
	if active, err := b.activeSelfUpdateStateLocked(); err != nil {
		return b.readSelfUpdateState().public(), err
	} else if active != nil {
		return active.public(), errors.New("An update is already in progress")
	}
	current := b.readSelfUpdateState()
	s := selfUpdateState{
		State:       "checking",
		Message:     "Starting update check…",
		Installed:   installed,
		Latest:      current.Latest,
		Upgradable:  current.Upgradable,
		Available:   current.Available,
		PkgType:     pkgType,
		Arch:        arch,
		SourceURL:   sourceURL,
		LastCheckAt: current.LastCheckAt,
		StartedAt:   time.Now().Unix(),
	}
	if err := b.writeSelfUpdateState(s); err != nil {
		return selfUpdateState{}, errors.New("Cannot record update state")
	}
	pid, tick, err := start(exe)
	if err != nil {
		s.State = "failed"
		s.Error = "Cannot start update worker"
		s.Message = s.Error
		s.FinishedAt = time.Now().Unix()
		s.WorkerPID = 0
		s.WorkerTick = ""
		_ = b.writeSelfUpdateState(s)
		return selfUpdateState{}, errors.New(s.Error)
	}
	s.WorkerPID = pid
	s.WorkerTick = tick
	_ = b.writeSelfUpdateState(s)
	return s.public(), nil
}

func startAndReap(cmd *exec.Cmd) error {
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

// RunSelfUpdate performs a full check, download, SHA256 verification, and
// install-openwrt.sh invocation. Used by `nadkop update apply` and `update-worker`.
func RunSelfUpdate(ctx context.Context) error {
	b := backend{configPath, nodesPath, runPath}
	_, err := b.applySelfUpdate(ctx, fetchUpdateManifest, command)
	return err
}

// CheckSelfUpdateCLI checks for updates against the configured update server.
func CheckSelfUpdateCLI(ctx context.Context) (selfUpdateState, error) {
	b := backend{configPath, nodesPath, runPath}
	return b.checkSelfUpdate(ctx, fetchUpdateManifest)
}

// SelfUpdateStatusCLI returns the current self-update status without mutating config.
func SelfUpdateStatusCLI(ctx context.Context) selfUpdateState {
	b := backend{configPath, nodesPath, runPath}
	return b.selfUpdateStatus(ctx)
}

func (b backend) applySelfUpdate(
	ctx context.Context,
	fetch func(context.Context, string) (core.UpdateManifest, error),
	run commandRunner,
) (selfUpdateState, error) {
	unlock, err := b.lockSelfUpdateForApply(ctx)
	if err != nil {
		return b.selfUpdateStatus(ctx), err
	}
	defer unlock()
	if fetch == nil {
		fetch = fetchUpdateManifest
	}
	if _, err := os.Stat("/etc/openwrt_release"); err != nil {
		return b.selfUpdateStatus(ctx), errors.New("Run updates inside OpenWrt as root")
	}
	if os.Geteuid() != 0 {
		return b.selfUpdateStatus(ctx), errors.New("Run updates as root")
	}
	cfg := b.readUpdateConfig()
	sourceURL := core.UpdateBaseURL(cfg)
	pkgType, arch, installed := b.detectPackageEnv(ctx, run)
	now := time.Now().Unix()
	pid := os.Getpid()
	tick := core.ProcessStart(pid)
	s := selfUpdateState{
		State:       "checking",
		Message:     "Checking for updates…",
		Installed:   installed,
		Upgradable:  []string{},
		PkgType:     pkgType,
		Arch:        arch,
		SourceURL:   sourceURL,
		LastCheckAt: now,
		StartedAt:   now,
		WorkerPID:   pid,
		WorkerTick:  tick,
	}
	unlockState, err := b.lockSelfUpdateState()
	if err != nil {
		return b.readSelfUpdateState().public(), err
	}
	current := b.readSelfUpdateState()
	if current.running(now) && current.WorkerPID != 0 && current.WorkerPID != pid {
		unlockState()
		return current.public(), errSelfUpdateBusy
	}
	_ = b.writeSelfUpdateState(s)
	unlockState()

	fail := func(err error) (selfUpdateState, error) {
		s.State = "failed"
		s.Error = err.Error()
		s.Message = err.Error()
		s.FinishedAt = time.Now().Unix()
		s.WorkerPID = 0
		s.WorkerTick = ""
		_ = b.saveSelfUpdateState(s)
		return s.public(), err
	}

	if pkgType == "" {
		return fail(errors.New("Neither apk nor opkg is available"))
	}
	if arch != "x86_64" && arch != "aarch64" {
		return fail(fmt.Errorf("Unsupported release architecture: %s", arch))
	}
	manifest, err := fetch(ctx, sourceURL)
	if err != nil {
		return fail(err)
	}
	s.Latest = &manifest
	upgradable, downgrade, err := core.PlanUpdate(installed, manifest)
	if err != nil {
		return fail(err)
	}
	s.Upgradable = upgradable
	s.Downgrade = downgrade
	if downgrade {
		s.State = "up_to_date"
		s.Message = fmt.Sprintf("Installed version is newer than release %s; downgrade skipped", manifest.Tag)
		s.FinishedAt = time.Now().Unix()
		s.WorkerPID = 0
		s.WorkerTick = ""
		_ = b.saveSelfUpdateState(s)
		return s.public(), nil
	}
	if len(upgradable) == 0 {
		s.State = "up_to_date"
		s.Message = fmt.Sprintf("Nadkop is up to date (%s)", manifest.Tag)
		s.FinishedAt = time.Now().Unix()
		s.WorkerPID = 0
		s.WorkerTick = ""
		_ = b.saveSelfUpdateState(s)
		return s.public(), nil
	}

	files, err := core.PackageFiles(manifest, pkgType, arch)
	if err != nil {
		return fail(err)
	}
	// Headless routers without luci-app-nadkop only install nfqws + core.
	if installed.UI == "" {
		files = files[:2]
	}

	s.State = "downloading"
	s.Available = true
	s.Message = fmt.Sprintf("Downloading release %s…", manifest.Tag)
	_ = b.saveSelfUpdateState(s)

	client := newUpdateHTTPClient(manifest.BaseURL, updateHTTPTimeout)
	sumsBytes, _, err := fetchUpdateBytes(ctx, client, manifest.BaseURL+"/sha256sums", maxChecksumsBytes)
	if err != nil {
		return fail(err)
	}
	sums := parseSHA256Sums(sumsBytes)

	dlDir, err := os.MkdirTemp("/tmp", "nadkop-update-")
	if err != nil {
		return fail(errors.New("Cannot create temporary download directory"))
	}
	defer os.RemoveAll(dlDir)
	if err := os.Chmod(dlDir, 0700); err != nil {
		return fail(errors.New("Cannot secure temporary download directory"))
	}

	installerBytes, _, err := fetchUpdateBytes(ctx, client, manifest.BaseURL+"/install-openwrt.sh", maxManifestBytes)
	if err != nil {
		return fail(err)
	}
	if err := verifySHA256("install-openwrt.sh", installerBytes, sums); err != nil {
		return fail(err)
	}
	installerPath := filepath.Join(dlDir, "install-openwrt.sh")
	if err := os.WriteFile(installerPath, installerBytes, 0700); err != nil {
		return fail(errors.New("Cannot save installer script"))
	}

	args := []string{installerPath}
	for _, name := range files {
		data, _, err := fetchUpdateBytes(ctx, client, manifest.BaseURL+"/"+name, maxPackageBytes)
		if err != nil {
			return fail(err)
		}
		if err := verifySHA256(name, data, sums); err != nil {
			return fail(err)
		}
		dst := filepath.Join(dlDir, name)
		if err := os.WriteFile(dst, data, 0600); err != nil {
			return fail(fmt.Errorf("Cannot save package %s", name))
		}
		args = append(args, dst)
	}

	s.State = "installing"
	s.Message = fmt.Sprintf("Installing release %s…", manifest.Tag)
	_ = b.saveSelfUpdateState(s)

	installCtx, cancel := context.WithTimeout(ctx, updateInstallTime)
	defer cancel()
	if _, err := run(installCtx, "/bin/sh", args...); err != nil {
		return fail(errors.New("Package installation failed; inspect router logs and installed versions"))
	}

	_, _, afterInstalled := b.detectPackageEnv(ctx, run)
	uiUpdated := false
	for _, name := range upgradable {
		if name == "luci-app-nadkop" {
			uiUpdated = true
			break
		}
	}
	s.State = "completed"
	s.Installed = afterInstalled
	s.Upgradable = []string{}
	s.Available = false
	s.Downgrade = false
	s.UIUpdated = uiUpdated
	s.Error = ""
	if uiUpdated {
		s.Message = fmt.Sprintf("Updated to %s. Reload the LuCI page to load the new interface.", manifest.Tag)
	} else {
		s.Message = fmt.Sprintf("Updated to %s.", manifest.Tag)
	}
	s.FinishedAt = time.Now().Unix()
	s.WorkerPID = 0
	s.WorkerTick = ""
	_ = b.saveSelfUpdateState(s)
	return s.public(), nil
}
