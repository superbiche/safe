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

func TestRunConfig(t *testing.T) {
	dir := t.TempDir()
	file := dir + "/config.json"
	for _, c := range []struct {
		args []string
		rc   int
		want string
	}{
		{nil, 2, ""},
		{[]string{"setting", "relative", "npx"}, 2, ""},
		{[]string{"unknown", dir, "x"}, 2, ""},
		{[]string{"setting", file, "auto-export"}, 0, "setting|auto-export|true|end|"},
		{[]string{"setting", file, "npx"}, 0, "setting|npx||end|"},
		{[]string{"setting", file, "unrelated"}, 3, ""},
	} {
		var out strings.Builder
		rc := runConfig(c.args, nil, &out)
		if rc != c.rc || out.String() != strings.ReplaceAll(c.want, "|", "\x00") {
			t.Errorf("%v: %d %q", c.args, rc, out.String())
		}
	}
	if err := os.WriteFile(file, []byte(`{"follow":{"signing_key":"marker"},"runners":{"npx_real":"end"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if runConfig([]string{"setting", file, "npx"}, nil, &out) != 0 || out.String() != "setting\x00npx\x00end\x00end\x00" {
		t.Error("selector mismatch")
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

func TestRunConfigCheck(t *testing.T) {
	file := t.TempDir() + "/config.json"
	write := func(raw string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	selectFrame := func(args []string) string {
		t.Helper()
		var frame strings.Builder
		if runConfig(args, nil, &frame) != 0 {
			t.Fatal(args)
		}
		return frame.String()
	}
	check := func(args []string, frame string, code int) {
		t.Helper()
		var out, stderr strings.Builder
		rc := run(append([]string{"run-config-check"}, args...), strings.NewReader(frame), &out, &stderr)
		expected := ""
		if code == 0 {
			expected = "run-config-check/1\x00" + args[0] + "\x00" + args[2] + "\x00end\x00"
		}
		if rc != code || out.String() != expected || stderr.Len() != 0 {
			t.Fatalf("%v: rc=%d out=%q stderr=%q", args, rc, out.String(), stderr.String())
		}
	}
	setting := []string{"setting", file, "npx"}
	cold := selectFrame(setting)
	check(setting, cold, 0)
	check([]string{"init", file, file}, cold, 2)
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("seeded on read")
	}
	const config = `{"runners":{"npx_real":"first\nsecond","uvx_real":"end"},"follow":{"signing_key":"private-marker","auto_export":false},"warn_env_files":false,"sandbox":{"pids_limit":"018","memory":"512M","cpus":"0.5","ulimit_nofile":128,"timeout_seconds":"030"}}`
	write(config)
	for _, key := range []string{"npx", "bunx", "uvx", "pipx", "signing-key", "auto-export", "warn-env"} {
		args := []string{"setting", file, key}
		frame := selectFrame(args)
		check(args, frame, 0)
		check(args, frame[:len(frame)-1], 3)
		check(args, frame+"end\x00", 3)
		check([]string{"setting", file, "other"}, frame, 3)
		if checkRunConfig(args, strings.NewReader(frame), failedDiscoveryWriter{}) != 3 {
			t.Fatal("failed receipt")
		}
	}
	frame := selectFrame(setting)
	check(setting, frame, 0)
	check(setting, cold, 3)
	fields := strings.Split(frame, "\x00")
	for i := range fields {
		old := fields[i]
		fields[i] = "private-marker"
		check(setting, strings.Join(fields, "\x00"), 3)
		fields[i] = old
	}
	key := []string{"setting", file, "signing-key"}
	selector := selectFrame(key)
	write(`{"follow":{"signing_key":"private-marker"},"sandbox":{"cpus":5,"memory":"255m"}}`)
	check(key, selector, 0) // An unrelated edit is harmless.
	write(`{}`)
	check(key, selector, 3)
	write(`{"follow":{},"follow":{}}`)
	check(key, selector, 3)
	check(setting, cold, 3)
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
