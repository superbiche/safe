package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"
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
		{[]string{"init", dir, "relative"}, 2, ""},
		{[]string{"setting", "relative", "npx"}, 2, ""},
		{[]string{"unknown", dir, "x"}, 2, ""},
		{[]string{"setting", file, "auto-export"}, 0, "setting|auto-export|true|end|"},
		{[]string{"init", dir, dir + "/data"}, 0, "init|ready|end|"},
		{[]string{"setting", file, "npx"}, 0, "setting|npx||end|"},
		{[]string{"limits", file, "2"}, 0, "limits|2|pids_limit|256|256|memory|2g|2g|cpus|2|2|ulimit_nofile|1024:1024|1024:1024|timeout_seconds|300|300|end|"},
		{[]string{"limits", file, "0"}, 2, ""},
		{[]string{"limits", file, "01"}, 2, ""},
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

func TestRunConfigSignerEdit(t *testing.T) {
	dir := t.TempDir()
	fp := strings.Repeat("A", 40)
	frame := fp + "\x00end\x00"
	args := []string{"signer-edit", dir, "add"}
	snapshot, candidate := dir+"/snapshot", dir+"/candidate"
	var out strings.Builder
	check := func(argv []string, body string, want int) {
		t.Helper()
		out.Reset()
		if rc := runConfig(argv, strings.NewReader(body), &out); rc != want || (want != 0 && out.Len() != 0) {
			t.Fatalf("rc=%d out=%q", rc, out.String())
		}
	}
	check([]string{"signer-edit", "relative", "add"}, frame, 2)
	check([]string{"signer-edit", dir, "other"}, frame, 2)
	check(args, frame, 3)
	if err := os.WriteFile(snapshot, []byte("{} {}"), 0600); err != nil {
		t.Fatal(err)
	}
	check(args, frame, 1)
	if err := os.WriteFile(snapshot, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	check(args, "x\x00end\x00", 1)
	check(args, frame+"extra", 3)
	check(args, "other\x00"+frame, 3)
	if _, err := os.Lstat(candidate); !os.IsNotExist(err) {
		t.Fatal("candidate on failure")
	}
	check(args, frame, 0)
	if out.String() != "signer-edit\x00add\x00"+fp+"\x00end\x00" {
		t.Fatal(out.String())
	}
	if info, err := os.Stat(candidate); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
	if raw, err := os.ReadFile(candidate); err != nil || !strings.Contains(string(raw), fp) {
		t.Fatal(string(raw), err)
	}
	check(args, frame, 3)
	if err := os.Remove(candidate); err != nil {
		t.Fatal(err)
	}
	if rc := runConfig(args, strings.NewReader(frame), failedDiscoveryWriter{}); rc != 3 {
		t.Fatal("receipt failure", rc)
	}
	if raw, err := os.ReadFile(snapshot); err != nil || string(raw) != "{}" {
		t.Fatal("changed snapshot")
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
	check := func(args []string, frame string, code int, diagnostic string) {
		t.Helper()
		var out, stderr strings.Builder
		rc := run(append([]string{"run-config-check"}, args...), strings.NewReader(frame), &out, &stderr)
		expected := ""
		if code == 0 {
			expected = "run-config-check/1\x00" + args[0] + "\x00" + args[2] + "\x00end\x00"
		}
		if rc != code || out.String() != expected || stderr.String() != diagnostic {
			t.Fatalf("%v: rc=%d out=%q stderr=%q", args, rc, out.String(), stderr.String())
		}
	}
	limits := []string{"limits", file, "4"}
	cold := selectFrame(limits)
	check(limits, cold, 0, "")
	check([]string{"init", file, file}, cold, 2, "")
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("seeded on read")
	}
	const config = `{"runners":{"npx_real":"first\nsecond","uvx_real":"end"},"follow":{"signing_key":"private-marker","auto_export":false},"warn_env_files":false,"sandbox":{"pids_limit":"018","memory":"512M","cpus":"0.5","ulimit_nofile":128,"timeout_seconds":"030"}}`
	write(config)
	for _, key := range []string{"npx", "bunx", "uvx", "pipx", "signing-key", "auto-export", "warn-env"} {
		args := []string{"setting", file, key}
		frame := selectFrame(args)
		check(args, frame, 0, "")
		check(args, frame[:len(frame)-1], 3, "")
		check(args, frame+"end\x00", 3, "")
		check([]string{"setting", file, "other"}, frame, 3, "")
		if checkRunConfig(args, strings.NewReader(frame), failedDiscoveryWriter{}, &strings.Builder{}) != 3 {
			t.Fatal("failed receipt")
		}
	}
	frame := selectFrame(limits)
	check(limits, frame, 0, "")
	check(limits, cold, 3, "")
	check(limits, strings.Replace(frame, "512M\x00512m", "8g\x008g", 1), 3, "")
	check([]string{"limits", file, "3"}, frame, 3, "")
	fields := strings.Split(frame, "\x00")
	for i := range fields {
		old := fields[i]
		fields[i] = "private-marker"
		check(limits, strings.Join(fields, "\x00"), 3, "")
		fields[i] = old
	}
	key := []string{"setting", file, "signing-key"}
	selector := selectFrame(key)
	write(`{"follow":{"signing_key":"private-marker"},"sandbox":{"cpus":5,"memory":"255m"}}`)
	check(key, selector, 0, "") // An unrelated edit is harmless.
	check(limits, frame, 3, "")
	check(limits, selectFrame(limits), 0, runWarning+"invalid sandbox.memory=255m; using default 2g\n"+runWarning+"invalid sandbox.cpus=5; using default 2\n")
	write(`{}`)
	check(key, selector, 3, "")
	write(`{"follow":{},"follow":{}}`)
	check(key, selector, 3, "")
	check(limits, cold, 3, "")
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
