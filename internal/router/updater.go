package router

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"nadkop/internal/core"
)

func Apply(ctx context.Context) error {
	_, err := (backend{configPath, nodesPath, runPath}).call(ctx, "service", request{Action: "restart"})
	return err
}

// procd keeps this command identical across generations. A successful refresh
// cannot terminate the updater halfway through publishing the next generation.
func Updater(ctx context.Context) error {
	b := backend{configPath, nodesPath, runPath}
	started := time.Now()
	last := started
	lastListAttempt := b.initialListAttempts()
	lastAutoCheck := time.Unix(b.readSelfUpdateState().LastCheckAt, 0)
	lastGeoUpdate := b.lastGeoUpdateTime()
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case now := <-ticker.C:
			data, err := os.ReadFile(configPath)
			if err != nil {
				continue
			}
			c, err := core.ReadConfig(bytes.NewReader(data))
			if err != nil {
				continue
			}
			if c.UpdateIntervalHours > 0 && now.Sub(last) >= time.Duration(c.UpdateIntervalHours)*time.Hour {
				last = now
				refreshCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
				err = b.updateOnce(refreshCtx, b.refresh)
				cancel()
				if err != nil {
					fmt.Fprintln(os.Stderr, "nadkop: automatic refresh failed; inspect service status and configuration diagnostics")
				}
			}
			if c.Geodata.AutoUpdate && now.Sub(started) >= 5*time.Minute && now.Sub(lastGeoUpdate) >= core.GeoUpdateInterval(c) {
				lastGeoUpdate = now
				geoCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
				if err := b.updateGeoScheduled(geoCtx); err != nil {
					fmt.Fprintln(os.Stderr, "nadkop: automatic geodatabase update failed; inspect service status and configuration diagnostics")
				}
				cancel()
			}
			if now.Sub(started) >= 5*time.Minute {
				if due := listsDueForUpdate(c.Lists, lastListAttempt, now); len(due) > 0 {
					listCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
					changed, err := b.updateRuleLists(listCtx, c, due, lastListAttempt, now, core.UpdateRuleList)
					cancel()
					if err != nil {
						fmt.Fprintln(os.Stderr, "nadkop: automatic rule list update failed:", err)
					}
					if changed {
						refreshCtx, refreshCancel := context.WithTimeout(ctx, 90*time.Second)
						err = b.updateOnce(refreshCtx, b.refresh)
						refreshCancel()
						if err != nil {
							fmt.Fprintln(os.Stderr, "nadkop: automatic refresh after rule list update failed; inspect service status and configuration diagnostics")
						}
					}
				}
			}
			// Give a freshly booted router time to bring up WAN/DNS/NTP before checking for releases.
			if c.Updates.Auto && now.Sub(started) >= 5*time.Minute && now.Sub(lastAutoCheck) >= core.UpdateInterval(c) {
				lastAutoCheck = now
				checkCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
				status, err := b.checkSelfUpdate(checkCtx, fetchUpdateManifest)
				cancel()
				if err != nil {
					fmt.Fprintln(os.Stderr, "nadkop: automatic update check failed:", err)
				} else if !status.active() && status.Available && !status.Downgrade {
					startCtx, startCancel := context.WithTimeout(ctx, 15*time.Second)
					if _, err := b.startSelfUpdateWorker(startCtx); err != nil {
						fmt.Fprintln(os.Stderr, "nadkop: automatic update launch failed:", err)
					}
					startCancel()
				}
			}
		}
	}
}

const listRetryInterval = 15 * time.Minute

func (b backend) initialListAttempts() map[string]time.Time {
	attempts := map[string]time.Time{}
	data, err := os.ReadFile(b.config)
	if err != nil {
		return attempts
	}
	c, err := core.ReadConfig(bytes.NewReader(data))
	if err != nil {
		return attempts
	}
	for _, list := range c.Lists {
		if !list.AutoUpdate {
			continue
		}
		if _, modTime, err := core.ReadRuleListFile(b.listsRoot(), list); err == nil && modTime > 0 {
			attempts[list.Name] = time.Unix(modTime, 0)
		}
	}
	return attempts
}

func listsDueForUpdate(lists []core.RuleList, lastAttempt map[string]time.Time, now time.Time) []core.RuleList {
	var due []core.RuleList
	for _, list := range lists {
		if !list.AutoUpdate {
			continue
		}
		last, seen := lastAttempt[list.Name]
		if !seen || !now.Before(last) {
			if !seen || now.Sub(last) >= core.RuleListInterval(list) {
				due = append(due, list)
			}
		}
	}
	return due
}

func (b backend) updateRuleLists(
	ctx context.Context,
	c core.Config,
	due []core.RuleList,
	lastAttempt map[string]time.Time,
	now time.Time,
	updateFn func(context.Context, core.Config, string, core.RuleList) (bool, error),
) (bool, error) {
	anyChanged := false
	var firstErr error
	for _, list := range due {
		changed, err := updateFn(ctx, c, b.listsRoot(), list)
		if err != nil {
			// Retry failed updates after a shorter cooldown while preserving the interval on success.
			lastAttempt[list.Name] = now.Add(listRetryInterval - core.RuleListInterval(list))
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		lastAttempt[list.Name] = now
		anyChanged = anyChanged || changed
	}
	return anyChanged, firstErr
}

func (b backend) refresh(ctx context.Context) error {
	return b.refreshWith(ctx, core.LoadContext, command, startPreparedService)
}

func (b backend) refreshWith(
	ctx context.Context,
	load func(context.Context, core.Source) ([]core.Node, error),
	run commandRunner,
	start func(context.Context, string) error,
) error {
	unlock, err := b.lock()
	if err != nil {
		return err
	}
	defer unlock()
	c, nodes, err := b.loadWith(ctx, load)
	if err != nil {
		return err
	}
	dir, err := b.prepareSteps(ctx, c, nodes, run, nil)
	if err != nil {
		return err
	}
	defer func() {
		if dir != "" {
			os.RemoveAll(dir)
		}
	}()
	// Avoid restarting Xray on no-op periodic subscription refreshes so its
	// in-memory FakeDNS mappings and active client connections stay intact.
	if b.canSkipRestart(ctx, dir, run) {
		return nil
	}
	if err := start(ctx, dir); err != nil {
		return err
	}
	dir = ""
	return nil
}

func (b backend) canSkipRestart(ctx context.Context, candidateDir string, run commandRunner) bool {
	if _, err := os.Stat(b.networkJournal()); !os.IsNotExist(err) {
		return false
	}
	currentDir, err := filepath.EvalSymlinks(filepath.Join(b.runtime, "current"))
	if err != nil {
		return false
	}
	info, err := os.Stat(currentDir)
	if err != nil || !info.IsDir() {
		return false
	}
	if !sameGeneration(currentDir, candidateDir) {
		return false
	}
	plan, err := readRuntime(candidateDir)
	if err != nil {
		return false
	}
	if !instancesHealthy(ctx, plan, currentDir, run) {
		return false
	}
	if plan.Transparent.Enabled {
		if _, err := run(ctx, "/usr/sbin/nft", "list", "chain", "inet", "nadkop", "prerouting"); err != nil {
			return false
		}
		if plan.Transparent.KillSwitchEnabled() {
			if _, err := run(ctx, "/usr/sbin/nft", "list", "chain", "inet", "nadkop", "forward_guard"); err != nil {
				return false
			}
		}
		for _, family := range []string{"-4", "-6"} {
			if family == "-6" && !plan.Transparent.IPv6 {
				continue
			}
			rule, route, err := policyState(ctx, family, run)
			if err != nil || !rule || !route {
				return false
			}
		}
		chain, err := run(ctx, "/usr/sbin/nft", "list", "chain", "inet", "fw4", "input")
		if err != nil || !strings.Contains(string(chain), `comment "nadkop-tproxy"`) {
			return false
		}
	}
	if plan.Zapret {
		if _, err := run(ctx, "/usr/sbin/nft", "list", "chain", "inet", "nadkop", "postrouting"); err != nil {
			return false
		}
	}
	return true
}

func instancesHealthy(ctx context.Context, plan core.RuntimeSettings, currentDir string, run commandRunner) bool {
	data, err := run(ctx, "/bin/ubus", "call", "service", "list", `{"name":"nadkop"}`)
	if err != nil {
		return false
	}
	var services map[string]struct {
		Instances map[string]struct {
			Running bool     `json:"running"`
			Command []string `json:"command"`
		} `json:"instances"`
	}
	if json.Unmarshal(data, &services) != nil {
		return false
	}
	instances := services["nadkop"].Instances
	required := []string{"xray"}
	if plan.Health {
		required = append(required, "monitor")
	}
	if plan.Zapret {
		required = append(required, "nfqws")
	}
	for _, name := range required {
		instance, ok := instances[name]
		if !ok || !instance.Running || !instanceUsesGeneration(name, instance.Command, currentDir) {
			return false
		}
	}
	return true
}

func instanceUsesGeneration(name string, command []string, currentDir string) bool {
	if len(command) == 0 {
		return true
	}
	switch name {
	case "xray":
		return flagDirMatches(command, "-config", currentDir)
	case "monitor":
		return flagDirMatches(command, "-manifest", currentDir)
	case "nfqws":
		return nfqwsUsesGeneration(command, currentDir)
	default:
		return true
	}
}

func nfqwsUsesGeneration(command []string, currentDir string) bool {
	data, err := os.ReadFile(filepath.Join(currentDir, "nfqws-args.json"))
	if err != nil {
		return false
	}
	var args []string
	if json.Unmarshal(data, &args) != nil || len(args) == 0 {
		return false
	}
	if len(command) != len(args)+1 || command[0] != "/usr/sbin/nfqws" {
		return false
	}
	for i, arg := range args {
		got := command[i+1]
		if arg == "--hostlist=/var/run/nadkop/current/zapret-hosts.txt" || arg == "--ipset=/var/run/nadkop/current/zapret-ips.txt" {
			prefix, expPath, _ := strings.Cut(arg, "=")
			prefix += "="
			if !strings.HasPrefix(got, prefix) {
				return false
			}
			gotPath := strings.TrimPrefix(got, prefix)
			resolvedDir, err := filepath.EvalSymlinks(filepath.Dir(gotPath))
			if err != nil || resolvedDir != currentDir || filepath.Base(gotPath) != filepath.Base(expPath) {
				return false
			}
			continue
		}
		if got != arg {
			return false
		}
	}
	return true
}

func flagDirMatches(command []string, flagName, currentDir string) bool {
	for i := 0; i < len(command)-1; i++ {
		if command[i] == flagName {
			resolved, err := filepath.EvalSymlinks(filepath.Dir(command[i+1]))
			return err == nil && resolved == currentDir
		}
	}
	return false
}

func sameGeneration(currentDir, candidateDir string) bool {
	for name := range (core.Artifacts{}).Files() {
		if name == "xray.json" || name == "health.json" {
			continue
		}
		currentData, err := os.ReadFile(filepath.Join(currentDir, name))
		if err != nil {
			return false
		}
		candidateData, err := os.ReadFile(filepath.Join(candidateDir, name))
		if err != nil {
			return false
		}
		if !bytes.Equal(currentData, candidateData) {
			return false
		}
	}
	curHealth, err := os.ReadFile(filepath.Join(currentDir, "health.json"))
	if err != nil {
		return false
	}
	candHealth, err := os.ReadFile(filepath.Join(candidateDir, "health.json"))
	if err != nil {
		return false
	}
	curXray, err := os.ReadFile(filepath.Join(currentDir, "xray.json"))
	if err != nil {
		return false
	}
	candXray, err := os.ReadFile(filepath.Join(candidateDir, "xray.json"))
	if err != nil {
		return false
	}
	if len(curHealth) == 0 && len(candHealth) == 0 {
		return bytes.Equal(curXray, candXray)
	}
	if len(curHealth) == 0 || len(candHealth) == 0 {
		return false
	}
	// Multi-server configs mint a fresh random probe password per compile.
	// Compare health.json and xray.json after blanking only that probe token.
	curHealthNorm, curPass, ok := normalizeHealthJSON(curHealth)
	if !ok {
		return false
	}
	candHealthNorm, candPass, ok := normalizeHealthJSON(candHealth)
	if !ok || !bytes.Equal(curHealthNorm, candHealthNorm) {
		return false
	}
	curXrayNorm, ok := normalizeProbeXray(curXray, curPass)
	if !ok {
		return false
	}
	candXrayNorm, ok := normalizeProbeXray(candXray, candPass)
	if !ok {
		return false
	}
	return bytes.Equal(curXrayNorm, candXrayNorm)
}

func decodeJSONMap(raw []byte) (map[string]any, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil || doc == nil {
		return nil, false
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return nil, false
	}
	return doc, true
}

func normalizeHealthJSON(raw []byte) ([]byte, string, bool) {
	doc, ok := decodeJSONMap(raw)
	if !ok {
		return nil, "", false
	}
	password, ok := doc["password"].(string)
	if !ok || password == "" {
		return nil, "", false
	}
	doc["password"] = ""
	normalized, err := json.Marshal(doc)
	if err != nil {
		return nil, "", false
	}
	return normalized, password, true
}

func normalizeProbeXray(raw []byte, password string) ([]byte, bool) {
	doc, ok := decodeJSONMap(raw)
	if !ok {
		return nil, false
	}
	inbounds, ok := doc["inbounds"].([]any)
	if !ok {
		return nil, false
	}
	found := 0
	for _, item := range inbounds {
		inbound, ok := item.(map[string]any)
		if !ok || inbound["tag"] != "__nadkop:probe" {
			continue
		}
		found++
		settings, ok := inbound["settings"].(map[string]any)
		if !ok {
			return nil, false
		}
		accounts, ok := settings["accounts"].([]any)
		if !ok || len(accounts) == 0 {
			return nil, false
		}
		for _, entry := range accounts {
			account, ok := entry.(map[string]any)
			if !ok {
				return nil, false
			}
			pass, ok := account["pass"].(string)
			if !ok || pass != password {
				return nil, false
			}
			account["pass"] = ""
		}
	}
	if found != 1 {
		return nil, false
	}
	normalized, err := json.Marshal(doc)
	if err != nil {
		return nil, false
	}
	return normalized, true
}

func (b backend) updateOnce(ctx context.Context, refresh func(context.Context) error) error {
	generation, _ := filepath.EvalSymlinks(filepath.Join(b.runtime, "current"))
	s := core.ActionStatus{Generation: generation, PID: os.Getpid(), ProcessStart: core.ProcessStart(os.Getpid()), State: "running", StartedAt: time.Now().Unix(), Total: 1}
	path := filepath.Join(b.runtime, "update-status.json")
	publish := func() {
		if core.WriteActionStatus(path, s) != nil {
			_ = os.Remove(path)
		}
	}
	publish()
	err := refresh(ctx)
	s.Generation, _ = filepath.EvalSymlinks(filepath.Join(b.runtime, "current"))
	s.Completed, s.FinishedAt, s.OK, s.State = 1, time.Now().Unix(), err == nil, "ok"
	if err != nil {
		s.State, s.Failed = "error", 1
		s.Error = "Automatic refresh failed; inspect service status"
	}
	publish()
	return err
}
