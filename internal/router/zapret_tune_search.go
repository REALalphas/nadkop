package router

import (
	"context"
	"errors"
	"hash/fnv"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type tuneSearchOps struct {
	begin   func(context.Context, tuneStrategy) error
	control func(context.Context) error
	end     func() error
	probe   func(context.Context, string, string, string, string, int, bool) tuneProbe
	persist func() error
}

type tuneProbeTarget struct{ host, protocol string }

func tuneProbeOrder(j *tuneJob, stage, strategy string, n int) []tuneProbeTarget {
	order := make([]tuneProbeTarget, 0, len(j.Targets)*len(j.Protocols))
	for _, host := range j.Targets {
		for _, protocol := range j.Protocols {
			order = append(order, tuneProbeTarget{host: host, protocol: protocol})
		}
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(j.ID + "|" + stage + "|" + strategy + "|" + strconv.Itoa(n)))
	random := rand.New(rand.NewSource(int64(h.Sum64())))
	random.Shuffle(len(order), func(i, k int) { order[i], order[k] = order[k], order[i] })
	return order
}

func tuneStageQueued(j *tuneJob, stage string, round int) bool {
	found := false
	for _, result := range j.Results {
		if result.Stage != stage || result.Round != round {
			continue
		}
		found = true
		if !result.Queued {
			return false
		}
	}
	return found
}

func searchTune(ctx context.Context, j *tuneJob, ops tuneSearchOps) error {
	round := func(stage, strategy string, n int, candidate bool) (map[string]bool, error) {
		if !candidate && ops.control != nil {
			if err := ops.control(ctx); err != nil {
				return nil, err
			}
		}
		good := map[string]bool{}
		for _, target := range tuneProbeOrder(j, stage, strategy, n) {
			host, protocol := target.host, target.protocol
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			r := ops.probe(ctx, host, protocol, stage, strategy, n, candidate)
			if !r.Queued {
				r.OK = false
				if r.Code == "" {
					r.Code = "queue_not_used"
				}
			}
			good[host+"/"+protocol] = r.OK
			j.Results = append(j.Results, r)
			j.Completed++
			if err := ops.persist(); err != nil {
				return nil, errors.New("Failed to save check results")
			}
			if r.Code == "table_lost" {
				return nil, errors.New(tuneTableLostMessage)
			}
		}
		return good, nil
	}
	all := func(good map[string]bool) bool {
		for _, ok := range good {
			if !ok {
				return false
			}
		}
		return len(good) > 0
	}
	j.Message = "Check without strategy"
	baseline, err := round("baseline", "", 1, false)
	if err != nil {
		if ops.control != nil {
			_ = ops.end()
		}
		return err
	}
	if ops.control != nil {
		if err := ops.end(); err != nil {
			return err
		}
	}
	if ops.control != nil && !tuneStageQueued(j, "baseline", 1) {
		j.Outcome, j.Message = "inconclusive", "The control probes did not pass through the temporary NFQUEUE. The comparison is invalid; repeat tuning."
		return nil
	}
	if all(baseline) {
		j.Outcome, j.Message = "unneeded", "All selected sites are reachable without a strategy. No improvement confirmed."
		return nil
	}
	for _, r := range j.Results {
		if r.Stage == "baseline" && !r.OK && (r.Code == "tls_certificate" || r.Code == "http_status_or_body") {
			j.Outcome, j.Message = "inconclusive", "Got an HTTP or TLS certificate error without a strategy. It does not confirm DPI blocking; check the site and repeat tuning."
			return nil
		}
	}
	for _, strategy := range j.Strategies {
		if err := ctx.Err(); err != nil {
			return err
		}
		j.Message = "Checking: " + strategy.Title
		if err := ops.begin(ctx, strategy); err != nil {
			return err
		}
		good, err := round("strategy", strategy.ID, 1, true)
		if err != nil {
			_ = ops.end()
			return err
		}
		if !all(good) {
			if err := ops.end(); err != nil {
				return err
			}
			continue
		}
		j.Message = "Control check without strategy between attempts"
		control, err := round("baseline_recheck", "", 1, false)
		if err != nil {
			_ = ops.end()
			return err
		}
		if ops.control != nil && !tuneStageQueued(j, "baseline_recheck", 1) {
			if err := ops.end(); err != nil {
				return err
			}
			j.Outcome, j.Message = "inconclusive", "The control recheck did not pass through the temporary NFQUEUE. The comparison is invalid; repeat tuning."
			return nil
		}
		if err := ops.begin(ctx, strategy); err != nil {
			return err
		}
		good, err = round("strategy", strategy.ID, 2, true)
		stopErr := ops.end()
		if err != nil {
			return err
		}
		if stopErr != nil {
			return stopErr
		}
		if !all(good) {
			continue
		}
		j.Message = "Repeat comparison without strategy"
		recheck, err := round("baseline_recheck", "", 2, false)
		if err != nil {
			if ops.control != nil {
				_ = ops.end()
			}
			return err
		}
		if ops.control != nil {
			if err := ops.end(); err != nil {
				return err
			}
		}
		if ops.control != nil && !tuneStageQueued(j, "baseline_recheck", 2) {
			j.Outcome, j.Message = "inconclusive", "The final control recheck did not pass through the temporary NFQUEUE. The comparison is invalid; repeat tuning."
			return nil
		}
		stable := true
		for key, wasOK := range baseline {
			if control[key] != wasOK || recheck[key] != wasOK {
				stable = false
			}
		}
		for _, r := range j.Results {
			if r.Stage == "baseline_recheck" && (r.Code == "tls_certificate" || r.Code == "http_status_or_body") {
				stable = false
			}
		}
		if !stable {
			j.Outcome, j.Message = "inconclusive", "Access without a strategy changed during the check. Result is unconfirmed; repeat tuning."
			return nil
		}
		j.Winner, j.Outcome, j.Message = strategy.ID, "completed", "Strategy passed two checks of all sites interleaved with same-path control requests without a strategy. This is the result of the selected probes, not a guarantee of bypassing any DPI."
		return nil
	}
	j.Outcome, j.Message = "no_strategy", tuneNoStrategyMessage(j, baseline)
	return nil
}

func tuneNoStrategyMessage(j *tuneJob, baseline map[string]bool) string {
	reached := map[string]bool{}
	for _, r := range j.Results {
		if r.Stage == "strategy" && r.OK && r.Queued {
			reached[r.Host+"/"+r.Protocol] = true
		}
	}
	var improved, failed []string
	for _, host := range j.Targets {
		for _, protocol := range j.Protocols {
			key := host + "/" + protocol
			label := host + " (" + strings.ToUpper(protocol) + ")"
			switch {
			case !reached[key]:
				failed = append(failed, label)
			case !baseline[key]:
				improved = append(improved, label)
			}
		}
	}
	message := "No strategy passed the check of all sites and protocols."
	if len(improved) > 0 {
		message += " At least one strategy reached " + strings.Join(improved, ", ") + " after the initial check without a strategy failed. Run tuning for those sites and protocols separately to confirm the result."
	}
	if len(failed) > 0 {
		message += " Every strategy failed for " + strings.Join(failed, ", ") + "."
	}
	return message
}

func (b backend) tuneRun(ctx context.Context, j *tuneJob) error {
	if err := tunePreflight(ctx, *j, command); err != nil {
		return err
	}
	addresses, err := resolveTune(ctx, j.Targets, netLookupTune)
	if err != nil {
		return err
	}
	j.Addresses = addresses
	if err := tuneCheckRoutes(ctx, *j, command); err != nil {
		return err
	}
	if err := b.writeTune(*j); err != nil {
		return errors.New("Failed to save probe addresses")
	}
	var engine *exec.Cmd
	var done chan struct{}
	stop := func() error {
		if engine == nil {
			return nil
		}
		_ = engine.Process.Kill()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			return errors.New("Failed to stop temporary nfqws")
		}
		engine = nil
		j.EnginePID, j.EngineTick = 0, ""
		return nil
	}
	defer stop()
	installed := false
	checkTable := func() error {
		owned, err := tuneOwnsTable(ctx, j.ID, command)
		if err != nil {
			return err
		}
		if !owned {
			return errors.New(tuneTableLostMessage)
		}
		return nil
	}
	end := func() error {
		tableErr := checkTable()
		return errors.Join(tableErr, stop())
	}
	launch := func(ctx context.Context, rawArgs []string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := stop(); err != nil {
			return err
		}
		args := append([]string{"--qnum=201", "--uid=2147483647:2147483647", "--dpi-desync-fwmark=0x40000000", "--comment=nadkop-tune-" + j.ID}, rawArgs...)
		if _, err := command(ctx, "/usr/sbin/nfqws", append([]string{"--dry-run"}, args...)...); err != nil {
			return errors.New("nfqws does not support the strategy from the check set")
		}
		// Never steal an existing queue consumer, including a process outside Nadkop.
		present, _, _, err := tuneQueueStats("/proc/net/netfilter/nfnetlink_queue")
		if err != nil || present {
			return errors.New("Temporary queue 201 is busy or unavailable")
		}
		engine = exec.Command("/usr/sbin/nfqws", args...)
		engine.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
		if err := engine.Start(); err != nil {
			engine = nil
			return errors.New("Failed to start temporary nfqws")
		}
		j.EnginePID, j.EngineTick = engine.Process.Pid, processTick(engine.Process.Pid)
		cmd := engine
		done = make(chan struct{})
		waitDone := done
		go func() { cmd.Wait(); close(waitDone) }()
		if err := b.writeTune(*j); err != nil {
			return errors.New("Failed to write nfqws state")
		}
		deadline := time.NewTimer(2 * time.Second)
		defer deadline.Stop()
		for {
			present, _, _, err := tuneQueueStats("/proc/net/netfilter/nfnetlink_queue")
			if err == nil && present && tuneQueueOwned("/proc/net/netfilter/nfnetlink_queue", j.EnginePID) && tuneAlive(j.EnginePID, j.EngineTick) {
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-done:
				return errors.New("Temporary nfqws exited before the check started")
			case <-deadline.C:
				return errors.New("nfqws did not attach to the temporary queue")
			case <-time.After(30 * time.Millisecond):
			}
		}
		if !installed {
			path := filepath.Join(b.tuneDir(j.ID), "rules.nft")
			if err := os.WriteFile(path, []byte(tuneNft(*j)), 0600); err != nil {
				return errors.New("Failed to prepare temporary rules")
			}
			if _, err := command(ctx, "/usr/sbin/nft", "-c", "-f", path); err != nil {
				return errors.New("nftables rejected the temporary rules")
			}
			if err := atomicWrite(filepath.Join(b.tuneDir(j.ID), "owns-table"), []byte(j.ID)); err != nil {
				return errors.New("Failed to write the temporary rules journal")
			}
			if _, err := command(ctx, "/usr/sbin/nft", "-f", path); err != nil {
				return errors.New("Failed to install temporary rules")
			}
			installed = true
		}
		return checkTable()
	}
	begin := func(ctx context.Context, s tuneStrategy) error {
		return launch(ctx, s.Args)
	}
	control := func(ctx context.Context) error {
		// Baseline uses the same queue, mark, WAN, addresses, and ports. With
		// no desync profile nfqws forwards the packets without changing them.
		return launch(ctx, []string{"--filter-tcp=80,443"})
	}
	probe := func(ctx context.Context, host, protocol, stage, strategy string, round int, candidate bool) tuneProbe {
		_, before, dropsBefore, beforeErr := tuneQueueStats("/proc/net/netfilter/nfnetlink_queue")
		ownedBefore := tuneQueueOwned("/proc/net/netfilter/nfnetlink_queue", j.EnginePID)
		r := tuneHTTP(ctx, *j, host, protocol, stage, strategy, round, candidate)
		present, after, dropsAfter, err := tuneQueueStats("/proc/net/netfilter/nfnetlink_queue")
		queued, code := tuneCandidateVerdict(tuneQueueObservation{
			present: present, ownedBefore: ownedBefore,
			ownedAfter: tuneQueueOwned("/proc/net/netfilter/nfnetlink_queue", j.EnginePID),
			alive:      tuneAlive(j.EnginePID, j.EngineTick),
			before:     before, after: after, dropsBefore: dropsBefore, dropsAfter: dropsAfter,
			beforeErr: beforeErr, afterErr: err,
		}, func() (bool, error) { return tuneOwnsTable(ctx, j.ID, command) })
		r.Queued = queued
		if !r.Queued {
			r.OK, r.Code = false, code
		}
		return r
	}
	return searchTune(ctx, j, tuneSearchOps{begin: begin, control: control, end: end, probe: probe, persist: func() error { return b.writeTune(*j) }})
}
