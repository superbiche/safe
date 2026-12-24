package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/superbiche/safe/internal/roots"
)

func TestRunConfigUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"start", "relative", "data"}, {"unknown", t.TempDir(), "x"}} {
		var out strings.Builder
		if rc := runConfig(args, nil, &out); rc != 2 || out.Len() != 0 {
			t.Errorf("%v: %d %q", args, rc, out.String())
		}
	}
}

func TestRunConfigSigners(t *testing.T) {
	args := []string{"signers"}
	for _, tc := range []struct {
		input string
		rc    int
		want  string
	}{
		{"{}\x00end\x00", 0, "signers\x00[]\x00end\x00"},
		{"{}\x00end", 3, ""}, {"{}\x00{}\x00end\x00", 3, ""}, {"end\x00", 3, ""},
		{`{"follow":{"signers":["invalid"]}}` + "\x00end\x00", 1, ""},
	} {
		var out strings.Builder
		if code := runConfig(args, strings.NewReader(tc.input), &out); code != tc.rc || out.String() != tc.want {
			t.Fatalf("%q: %d %q", tc.input, code, out.String())
		}
	}
	if runConfig(args, strings.NewReader("{}\x00end\x00"), failedDiscoveryWriter{}) != 3 {
		t.Fatal("write error")
	}
}

func TestRetiredSignerEdit(t *testing.T) {
	dir := t.TempDir()
	prev := loadRoots
	loadRoots = func() (roots.Roots, error) {
		t.Fatal("looked up roots for retired signer edit")
		return roots.Roots{}, os.ErrInvalid
	}
	t.Cleanup(func() { loadRoots = prev })
	fp := strings.Repeat("A", 40)
	snapshot := `{"follow":{"signers":["` + fp + `"]}}`
	if err := os.WriteFile(dir+"/snapshot", []byte(snapshot), 0600); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"add", "remove"} {
		in := strings.NewReader(fp + "\x00end\x00")
		size := in.Len()
		var out, diag strings.Builder
		if rc := run([]string{"run-config", "signer-edit", dir, action}, in, &out, &diag); rc != 2 || in.Len() != size || out.Len() != 0 || diag.Len() != 0 {
			t.Fatalf("%s: rc=%d, remaining=%d, stdout=%q, stderr=%q", action, rc, in.Len(), out.String(), diag.String())
		}
		if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
			t.Fatal(files, err)
		}
		if raw, err := os.ReadFile(dir + "/snapshot"); err != nil || string(raw) != snapshot {
			t.Fatal("snapshot changed", err)
		}
	}
}

func TestRunConfigStartup(t *testing.T) {
	home := t.TempDir()
	useRoots(t, home)
	cfg, data := home+"/.config/safe/run", home+"/.local/share/safe/run"
	check := func(step, configDir, dataDir string, want int) {
		t.Helper()
		var out strings.Builder
		in := strings.NewReader("caller")
		rc := runConfig([]string{step, configDir, dataDir}, in, &out)
		body := ""
		if want == 0 {
			body = strings.Join([]string{step, "ready", cfg, data, "end", ""}, "\x00")
		}
		if rc != want || out.String() != body || in.Len() != 6 {
			t.Fatalf("%s: rc=%d output=%q input left=%d", step, rc, out.String(), in.Len())
		}
	}
	check("init", cfg, data, 2)
	check("start", cfg+"/other", data, 3)
	check("start", cfg, data+"/other", 3)
	check("verify", cfg, data, 3)
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatal("unexpected startup writes", entries, err)
	}
	check("start", cfg, data, 0)
	check("verify", cfg, data, 0)
	// Even a complete layout is unacceptable after a record change.
	useRoots(t, t.TempDir())
	check("verify", cfg, data, 3)
	useRoots(t, home)
	if err := os.Remove(cfg + "/blocked.json"); err != nil {
		t.Fatal(err)
	}
	check("verify", cfg, data, 3)
	if _, err := os.Stat(cfg + "/blocked.json"); !os.IsNotExist(err) {
		t.Fatal("verification recreated a removed store", err)
	}
	check("start", cfg, data, 0)
	for _, step := range []string{"start", "verify"} {
		if rc := runConfig([]string{step, cfg, data}, nil, failedDiscoveryWriter{}); rc != 3 {
			t.Fatal("lost response", step, rc)
		}
	}
}

func TestRetiredLimitRequests(t *testing.T) {
	file := t.TempDir() + "/config.json"
	const frame = "limits\x002\x00pids_limit\x00256\x00256\x00memory\x002g\x002g\x00cpus\x002\x002\x00ulimit_nofile\x001024:1024\x001024:1024\x00timeout_seconds\x00300\x00300\x00end\x00"
	for _, cmd := range []string{"run-config", "run-config-check"} {
		in := strings.NewReader(frame)
		var out, diag strings.Builder
		if rc := run([]string{cmd, "limits", file, "2"}, in, &out, &diag); rc != 2 || in.Len() != len(frame) || out.Len() != 0 || diag.Len() != 0 {
			t.Fatal(cmd, rc, in.Len(), out.String(), diag.String())
		}
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("unexpected configuration", err)
	}
}

func TestRetiredSettingRequests(t *testing.T) {
	file := t.TempDir() + "/config.json"
	const config = `{"runners":{"npx_real":"first\nsecond","uvx_real":"end"},"follow":{"signing_key":"private-marker","auto_export":false},"warn_env_files":false}`
	if err := os.WriteFile(file, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	for key, value := range map[string]string{"npx": "first\nsecond", "bunx": "", "uvx": "end", "pipx": "", "signing-key": "private-marker", "auto-export": "false", "warn-env": "true"} {
		frame := "setting\x00" + key + "\x00" + value + "\x00end\x00"
		for _, cmd := range []string{"run-config", "run-config-check"} {
			in := strings.NewReader(frame)
			var out, diag strings.Builder
			if rc := run([]string{cmd, "setting", file, key}, in, &out, &diag); rc != 2 || in.Len() != len(frame) || out.Len() != 0 || diag.Len() != 0 {
				t.Errorf("%s %s: rc=%d remaining=%d out=%q diag=%q", cmd, key, rc, in.Len(), out.String(), diag.String())
			}
		}
	}
}

func TestRunConfigVerifyEdit(t *testing.T) {
	home := t.TempDir()
	useRoots(t, home)
	dir := home + "/.config/safe/run"
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	file, candidate := dir+"/config.json", dir+"/candidate"
	const raw = `{"unrelated":"private-marker"}`
	const proposed = `{"runners":{"uvx_real":"a\nb.original"},"unrelated":"private-marker"}`
	write := func(path, data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"verify-edit", candidate, "save"}
	const input = "uvx\x00a\nb.original\x00end\x00"
	check := func(body string, valid bool) {
		t.Helper()
		var out strings.Builder
		rc := runConfig(args, strings.NewReader(body), &out)
		want := strings.Join([]string{"verified-edit/1", "save", "uvx", file, fmt.Sprintf("%x", sha256.Sum256([]byte(raw))), fmt.Sprintf("%x", sha256.Sum256([]byte(proposed))), "end", ""}, "\x00")
		if valid && (rc != 0 || out.String() != want) || !valid && (rc != 3 || out.Len() != 0) {
			t.Fatalf("rc=%d out=%q", rc, out.String())
		}
	}
	write(candidate, proposed)
	check(input, false)
	write(file, raw)
	check(input, true)
	for _, body := range []string{"", input + "extra\x00", input[:len(input)-1], "uvx\x00end\x00", "npx\x00a\nb.original\x00end\x00"} {
		check(body, false)
	}
	if runConfig(args, strings.NewReader(input), failedDiscoveryWriter{}) != 3 {
		t.Fatal("receipt failure")
	}
	write(file, "{}")
	check(input, false)
	write(file, raw)
	if err := os.Rename(candidate, candidate+".saved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(candidate+".saved", candidate); err != nil {
		t.Fatal(err)
	}
	check(input, false)
	if err := os.Remove(candidate); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(candidate, 0600); err != nil {
		t.Fatal(err)
	}
	check(input, false)
	for path, expected := range map[string]string{file: raw, candidate + ".saved": proposed} {
		if b, err := os.ReadFile(path); err != nil || string(b) != expected {
			t.Fatal("modified file", path, err)
		}
	}
}
