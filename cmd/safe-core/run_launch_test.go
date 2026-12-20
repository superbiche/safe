package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestLocalLaunch(t *testing.T) {
	// Execute the replacement in a subprocess so the test observes its PID.
	if os.Getenv("SAFE_TEST_LOCAL_EXEC") == "1" {
		cwd, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		useRoots(t, cwd)
		os.Exit(runLaunch([]string{"local", cwd + "/node_modules/.bin/fixture", "bun", "fixture", "latest", "0", "1", "", "two words"}, os.Stdin, os.Stdout, os.Stderr))
	}
	d := t.TempDir()
	path := d + "/node_modules/.bin/fixture"
	putLaunchFile(t, path, `#!/usr/bin/bash
[[ $PATH == "$PWD/node_modules/.bin:/missing" && $# == 2 && $1 == "" && $2 == "two words" ]] || exit 1
read -r word
printf '%s %s' "$$" "$word"
exit 19
`)
	cmd := exec.Command(os.Args[0], "-test.run=^TestLocalLaunch$")
	cmd.Dir = d
	cmd.Env = append(os.Environ(), "SAFE_TEST_LOCAL_EXEC=1", "PATH=/gate")
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if _, err := writer.WriteString("PATH=/missing\x00run-launch/1\x00"); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	cmd.ExtraFiles = []*os.File{reader}
	cmd.Stdin = strings.NewReader("caller\n")
	out, err := cmd.CombinedOutput()
	if err == nil || cmd.ProcessState.ExitCode() != 19 || string(out) != strconv.Itoa(cmd.Process.Pid)+" caller" {
		t.Fatal(err, string(out))
	}
	raw, err := os.ReadFile(d + "/.local/share/safe/run/audit.log")
	if err != nil || !strings.Contains(string(raw), "bunx | fixture@local | LOCAL_BIN | non-tty | OK | bin="+path) {
		t.Fatal(err, string(raw))
	}
}

func putLaunchFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0700); err != nil {
		t.Fatal(err)
	}
}

func TestHostLaunch(t *testing.T) {
	for _, tc := range []struct {
		name string
		rc   int
	}{
		{"linked", 17}, {"mise", 17}, {"signal", 143}, {"new runner", 100}, {"revoked", 100}, {"blocked", 100}, {"failed lookup", 1}, {"wrong pin", 100}, {"forged local", 100}, {"relative", 100}, {"bad config", 100}, {"audit failure", 1}, {"execution log failure", 17},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			t.Chdir(d)
			useRoots(t, d)
			r, _ := loadRoots()
			cfg := r.Config + "/run"
			pin := cfg + "/host-allow.json"
			settings := cfg + "/config.json"
			log := r.Data + "/audit/host-allow-log.jsonl"
			bin := d + "/installs/node/24/bin/npx"
			putLaunchFile(t, pin, `{"packages":{"@org/fixture":{"version":"1.0.0"}}}`)
			putLaunchFile(t, bin, `#!/usr/bin/bash
echo ran >>calls
[[ $LAUNCH_INPUT == $'one\ntwo\n' ]] || exit 77
read -r first
printf '%s\0' "$@" "$first"
if [[ -f signal ]]; then kill -TERM $$; fi
exit 17
`)
			t.Setenv("PATH", "/missing")
			t.Setenv("LAUNCH_INPUT", "gate")
			args := []string{"host", "1.0.0", "npm", "@org/fixture", "latest", "0", "0", "--flag", "", "a\nb"}
			var action string
			switch tc.name {
			case "linked":
				putLaunchFile(t, settings, `{"runners":{"npx_real":"`+bin+`"}}`)
				action = "exit 9"
			case "signal":
				putLaunchFile(t, "signal", "")
			case "new runner":
				action = `echo '{"runners":{"npx_real":"/changed"}}' >"$CFG/config.json"`
			case "revoked":
				action = `echo '{"packages":{}}' >"$CFG/host-allow.json"`
			case "blocked":
				action = `echo '{"packages":{"@org/*":{}}}' >"$CFG/blocked.json"`
			case "failed lookup":
				action = "exit 1"
			case "wrong pin":
				args[1] = "2.0.0"
			case "forged local":
				args[0], args[1] = "local", bin
			case "relative":
				putLaunchFile(t, settings, `{"runners":{"npx_real":"./installs/node/24/bin/npx"}}`)
			case "bad config":
				putLaunchFile(t, settings, "{")
			case "audit failure":
				putLaunchFile(t, r.Data+"/run", "")
			case "execution log failure":
				putLaunchFile(t, r.Data+"/audit", "")
			}
			putLaunchFile(t, d+"/mise", `#!/usr/bin/bash
[[ $* == "which npx --tool=node" && $LAUNCH_INPUT == $'one\ntwo\n' ]] || exit 9
if read -r line;then exit 8;fi
echo "$PWD/installs/node/24/bin/npx"
`+action+"\n")
			in := strings.NewReader("caller\n")
			var out, diag bytes.Buffer
			rc := launchWithEnvironment(args, in, &out, &diag, func() ([]string, error) {
				return []string{"PATH=" + d, "LAUNCH_INPUT=one\ntwo\n", "CFG=" + cfg}, nil
			})
			if rc != tc.rc {
				t.Fatal(rc, diag.String())
			}
			calls, _ := os.ReadFile("calls")
			raw, err := os.ReadFile(log)
			if rc != 17 && rc != 143 {
				if len(calls) != 0 || in.Len() != 7 || out.Len() != 0 || err == nil {
					t.Fatal("unexpected launch")
				}
				return
			}
			want := strings.Join([]string{"--yes", "--ignore-scripts", "--package=@org/fixture@1.0.0", "--", "fixture", "--flag", "", "a\nb", "caller", ""}, "\x00")
			if out.String() != want || string(calls) != "ran\n" {
				t.Fatalf("output %q, calls %q", out.String(), calls)
			}
			if tc.name == "execution log failure" {
				if !strings.Contains(diag.String(), "already ran") {
					t.Fatal(diag.String())
				}
				return
			}
			var row map[string]string
			if err != nil || json.Unmarshal(raw, &row) != nil || row["package"] != "@org/fixture" || row["version"] != "1.0.0" || row["runner"] != "npx" {
				t.Fatal(string(raw), err)
			}
			audit, err := os.ReadFile(r.Data + "/run/audit.log")
			if err != nil || !strings.Contains(string(audit), "npx | @org/fixture@1.0.0 | HOST_ALLOW | non-tty | HOST_ALLOW_PINNED pinned=1.0.0") {
				t.Fatal(string(audit), err)
			}
		})
	}
}
