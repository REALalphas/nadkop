package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func invoke(t *testing.T, args ...string) error {
	t.Helper()
	saved := os.Args
	os.Args = append([]string{"nadkop"}, args...)
	defer func() { os.Args = saved }()
	return run()
}
func TestProductCLICommandBoundaries(t *testing.T) {
	for _, args := range [][]string{nil, {"unknown"}, {"validate", "-unknown"}, {"validate", "extra"}, {"monitor", "extra"}, {"apply", "extra"}, {"updater", "extra"}, {"network"}, {"network", "check", "extra"}, {"rpc", "unknown"}, {"zapret-worker"}, {"zapret-worker", "../bad"}, {"zapret-guard", "not-a-job"}} {
		t.Run("invalid", func(t *testing.T) {
			if err := invoke(t, args...); err == nil {
				t.Fatal("invalid invocation accepted", args)
			}
		})
	}
	if err := invoke(t, "validate", "-config", filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing config passed")
	}
}
func TestProductCLIGenerationIsCompleteAndPrivate(t *testing.T) {
	root := t.TempDir()
	nodes := filepath.Join(root, "nodes.json")
	config := filepath.Join(root, "config.json")
	if err := os.WriteFile(nodes, []byte(`[{"tag":"exit","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":2080}]}}]`), 0600); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(map[string]any{"sources": []map[string]string{{"name": "lab", "file": nodes}}, "rules": []map[string]any{{"domains": []string{"proxy.test"}, "action": "proxy", "node": "lab/exit"}}})
	os.WriteFile(config, data, 0600)
	if err := invoke(t, "validate", "-config", config); err != nil {
		t.Fatal(err)
	}
	if err := invoke(t, "nodes", "-config", config); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(root, "generation")
	if err := invoke(t, "generate", "-config", config, "-output", output); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(output)
	if err != nil || len(files) != 10 {
		t.Fatal(len(files), err)
	}
	for _, file := range files {
		info, _ := file.Info()
		if info.Mode().Perm() != 0600 {
			t.Fatal(file.Name(), info.Mode())
		}
	}
	if info, _ := os.Stat(output); info.Mode().Perm() != 0700 {
		t.Fatal("generation directory permissions", info.Mode())
	}
	before, _ := os.ReadFile(filepath.Join(output, "xray.json"))
	if err := invoke(t, "generate", "-config", config, "-output", output); err == nil {
		t.Fatal("existing generation replaced")
	}
	after, _ := os.ReadFile(filepath.Join(output, "xray.json"))
	if string(after) != string(before) {
		t.Fatal("existing generation modified")
	}
	os.WriteFile(config, []byte(`{"rules":[{"domains":["proxy.test"],"action":"proxy","nodeRef":"srv_00000000000000000000000000000000"}]}`), 0600)
	bad := filepath.Join(root, "rejected")
	if err := invoke(t, "generate", "-config", config, "-output", bad); err == nil {
		t.Fatal("missing selected server accepted")
	}
	if _, err := os.Stat(bad); !os.IsNotExist(err) {
		t.Fatal("partial generation published")
	}
}

func TestProductCLIGenerateOutputTrailingSlash(t *testing.T) {
	root := t.TempDir()
	nodes := filepath.Join(root, "nodes.json")
	config := filepath.Join(root, "config.json")
	if err := os.WriteFile(nodes, []byte(`[{"tag":"exit","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":2080}]}}]`), 0600); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(map[string]any{
		"sources": []map[string]string{{"name": "lab", "file": nodes}},
		"rules":   []map[string]any{{"domains": []string{"proxy.test"}, "action": "proxy", "node": "lab/exit"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, data, 0600); err != nil {
		t.Fatal(err)
	}

	// Trailing slash on a new directory path publishes cleanly.
	single := filepath.Join(root, "gen-slash")
	if err := invoke(t, "generate", "-config", config, "-output", single+"/"); err != nil {
		t.Fatalf("generate with trailing slash failed: %v", err)
	}
	files, err := os.ReadDir(single)
	if err != nil || len(files) != 10 {
		t.Fatalf("expected 10 generated files, got %d (err=%v)", len(files), err)
	}
	if info, err := os.Stat(single); err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("unexpected generation dir mode: %v (err=%v)", info, err)
	}

	// Multiple trailing slashes with a missing parent directory publish cleanly.
	multi := filepath.Join(root, "nested", "gen-multi")
	if err := invoke(t, "generate", "-config", config, "-output", multi+"///"); err != nil {
		t.Fatalf("generate with multiple trailing slashes failed: %v", err)
	}
	if files, err := os.ReadDir(multi); err != nil || len(files) != 10 {
		t.Fatalf("expected 10 generated files in nested dir, got %d (err=%v)", len(files), err)
	}

	// Existing generation directory with trailing slash must not be overwritten.
	before, err := os.ReadFile(filepath.Join(single, "xray.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := invoke(t, "generate", "-config", config, "-output", single+"/"); err == nil {
		t.Fatal("existing generation with trailing slash replaced")
	}
	after, err := os.ReadFile(filepath.Join(single, "xray.json"))
	if err != nil || string(after) != string(before) {
		t.Fatalf("existing generation modified (err=%v)", err)
	}

	// Existing file with trailing slash must be rejected without modifying it.
	existingFile := filepath.Join(root, "existing-file")
	if err := os.WriteFile(existingFile, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := invoke(t, "generate", "-config", config, "-output", existingFile+"/"); err == nil {
		t.Fatal("existing file with trailing slash accepted")
	}
	if got, err := os.ReadFile(existingFile); err != nil || string(got) != "keep" {
		t.Fatalf("existing file modified: %q (err=%v)", got, err)
	}

	// Dangling symlink with trailing slash must be rejected without creating target.
	target := filepath.Join(root, "symlink-target")
	link := filepath.Join(root, "dangling")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := invoke(t, "generate", "-config", config, "-output", link+"/"); err == nil {
		t.Fatal("dangling symlink with trailing slash accepted")
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Fatalf("dangling symlink target was created (err=%v)", err)
	}

	// Empty and root/dot output paths must be rejected.
	for _, out := range []string{"", "/", "."} {
		if err := invoke(t, "generate", "-config", config, "-output", out); err == nil {
			t.Fatalf("invalid output %q accepted", out)
		}
	}
}
