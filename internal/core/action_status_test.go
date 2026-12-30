package core

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestParseProcessStartRejectsZombieAndMalformed(t *testing.T) {
	// Fields after ")": state, ppid, pgrp, session, tty_nr, tpgid, flags,
	// minflt, cminflt, majflt, cmajflt, utime, stime, cutime, cstime,
	// priority, nice, num_threads, itrealvalue, starttime (index 19).
	statLine := func(comm, state, start string) []byte {
		return []byte(fmt.Sprintf("42 (%s) %s 1 42 42 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 %s 0 0", comm, state, start))
	}

	cases := []struct {
		name string
		data []byte
		want string
	}{
		{"running", statLine("nadkop", "R", "123456"), "123456"},
		{"sleeping", statLine("nadkop", "S", "987654"), "987654"},
		{"zombie", statLine("nadkop", "Z", "123456"), ""},
		{"comm with parens sleeping", statLine("nadkop (worker)", "S", "55555"), "55555"},
		{"comm with parens zombie", statLine("nadkop (worker)", "Z", "55555"), ""},
		{"missing closing paren", []byte("42 (nadkop S 1 2 3"), ""},
		{"too few fields", []byte("42 (nadkop) S 1 2 3 4 5"), ""},
		{"non-numeric starttime", statLine("nadkop", "S", "abc"), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseProcessStart(tc.data); got != tc.want {
				t.Fatalf("parseProcessStart(%q) = %q, want %q", string(tc.data), got, tc.want)
			}
		})
	}
	if got := ProcessStart(0); got != "" {
		t.Fatalf("ProcessStart(0) = %q, want empty", got)
	}
	if got := ProcessStart(-1); got != "" {
		t.Fatalf("ProcessStart(-1) = %q, want empty", got)
	}
	if got := ProcessStart(os.Getpid()); got == "" {
		t.Fatal("expected non-empty ProcessStart for current process")
	} else if _, err := strconv.ParseUint(got, 10, 64); err != nil {
		t.Fatalf("expected numeric start tick, got %q: %v", got, err)
	}
}

func TestProcessStartRejectsRealZombie(t *testing.T) {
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

	if tick := ProcessStart(pid); tick == "" {
		t.Fatalf("expected non-empty ProcessStart for running child %d", pid)
	}

	_ = stdin.Close()
	statPath := fmt.Sprintf("/proc/%d/stat", pid)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(statPath)
		if err == nil {
			if end := bytes.LastIndexByte(data, ')'); end >= 0 {
				fields := strings.Fields(string(data[end+1:]))
				if len(fields) >= 20 && fields[0] == "Z" {
					if _, err := strconv.ParseUint(fields[19], 10, 64); err != nil {
						t.Fatalf("expected valid starttime on zombie stat, got %q", fields[19])
					}
					if got := ProcessStart(pid); got != "" {
						t.Fatalf("expected empty ProcessStart for zombie pid %d, got %q", pid, got)
					}
					reaped = true
					_ = cmd.Wait()
					return
				}
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("child process %d did not reach zombie state Z", pid)
}
