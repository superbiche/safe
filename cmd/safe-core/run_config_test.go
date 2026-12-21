package main

import (
	"os"
	"strings"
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
