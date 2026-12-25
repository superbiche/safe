package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/runcli"
)

// startRunner runs one command of the runner for a caller whose environment
// is env. It has no terminal.
func startRunner(name string, env, args []string, in io.Reader, out, stderr io.Writer) int {
	r, err := loadRoots()
	if err != nil {
		panic(err)
	}
	previous := callerValue
	defer func() { callerValue = previous }()
	p := newRunner(&host.Host{Caller: callerenv.Capture(env), Roots: r}, name, args)
	p.stdin, p.stdout, p.stderr = in, out, stderr
	return p.run()
}

func nativeRun(args []string, out, stderr io.Writer) int {
	return startRunner("safe-run", os.Environ(), args, nil, out, stderr)
}

func nativeList(t *testing.T, want int, args ...string) (string, string) {
	t.Helper()
	var out, diag bytes.Buffer
	in := strings.NewReader("caller")
	rc := startRunner("safe-run", os.Environ(), args, in, &out, &diag)
	if rc != want || in.Len() != 6 || (rc == 0) != (out.Len() > 0) || (rc == 0) != (diag.Len() == 0) {
		t.Fatalf("%q: rc=%d stdout=%q stderr=%q stdin left=%d", args, rc, out.String(), diag.String(), in.Len())
	}
	return out.String(), diag.String()
}

func TestRunnerInfo(t *testing.T) {
	useRoots(t, t.TempDir())
	for _, tc := range []struct {
		name, words string
		code        int
		body        string
	}{
		{"safe-run", "version private-marker", 0, runnerVersionLine},
		{"safe-run", "--no-init -v", 0, runnerVersionLine},
		{"safe-run", "--version", 0, runnerVersionLine},
		{"safe-run", "--no-init --runner-name bunx --no -v", 0, runnerVersionLine},
		{"safe-run", "", 0, runcli.Help},
		{"uvx", "-s --help private-marker", 0, runcli.Help},
		{"npx", "-q --", 1, runcli.Help},
		{"safe-pipx-run", "", 1, runcli.Help},
	} {
		var out, diag bytes.Buffer
		if rc := startRunner(tc.name, nil, strings.Fields(tc.words), nil, &out, &diag); rc != tc.code || out.String() != tc.body || diag.Len() != 0 {
			t.Errorf("%s %s: rc=%d out=%q diag=%q", tc.name, tc.words, rc, out.String(), diag.String())
		}
	}
	if rc := nativeRun([]string{"version"}, failedDiscoveryWriter{}, io.Discard); rc != 1 {
		t.Fatal(rc)
	}
}

// A refused management command names its problem on one line, never a word it
// did not understand the place of, and creates nothing.
func TestRunnerSyntax(t *testing.T) {
	home := t.TempDir()
	useRoots(t, home)
	for _, tc := range []struct{ words, message string }{
		{"host-allow rm", "usage: safe run host-allow remove <pkg>"},
		{"scripts-allow bad private-marker", "unknown scripts-allow subcommand: bad"},
		{"private-registry forget-origin", "usage: safe run private-registry forget-origin <host>"},
		{"one-shot-project bad", "unknown one-shot-project subcommand: bad"},
		{"host-allow export --out private-marker", "--out requires --sign"},
		{"host-allow follow --bad", ""},
		{"host-allow follow --from", ""},
		{"host-allow import", ""},
		{"host-allow review --bad", ""},
		{"private-registry follow --sign", ""},
		{"private-registry export --json", ""},
		{"block add private-marker bad", "unknown flag: bad"},
		{"block rm", "usage: safe run block remove <pkg>"},
		{"audit --since private-marker --since", "--since requires a value"},
		{"link --force end private-marker", "unknown flag: end"},
	} {
		var out, diag bytes.Buffer
		rc := nativeRun(append([]string{"--no-init"}, strings.Fields(tc.words)...), &out, &diag)
		if rc != 1 || out.Len() != 0 || strings.Count(diag.String(), "\n") != 1 || strings.Contains(diag.String(), "private-marker") ||
			tc.message != "" && diag.String() != runError+tc.message+"\n" {
			t.Errorf("%q: %d %q %q", tc.words, rc, out.String(), diag.String())
		}
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatal(entries, err)
	}
}

// The first word after the runner's options is the package. What follows it
// belongs to the package.
func TestRunnerPackageRefusals(t *testing.T) {
	home := t.TempDir()
	t.Chdir(home)
	useRoots(t, home)
	r, _ := loadRoots()
	for _, tc := range []struct {
		name, words string
		code        int
		record      string
	}{
		{"npx", "-p tool", 100, "npx | unknown@unknown | REJECTED | non-tty | UNSUPPORTED_RUNNER_FLAG | flag=-p"},
		{"npx", "--other", 100, "npx | unknown@unknown | REJECTED | non-tty | UNRECOGNIZED_FLAG | flag=--other"},
		{"bunx", "./tool", 100, "bunx | command-path:./tool | REJECTED | non-tty | UNSUPPORTED_COMMAND_PATH"},
		{"uvx", "Py@2 --yes", 102, "uvx | Py@2 | UNKNOWN | non-tty | BLOCKED | caller=pid:"},
		{"npx", "--no-install -- tool --yes", 100, "npx | tool@latest | BLOCKED | non-tty | NO_INSTALL_NOT_LOCAL"},
		{"npx", "@S/Bad%2f@1", 103, "npx | @s/bad%2f@1 | REJECTED | non-tty | INVALID_PACKAGE_NAME | caller=pid:"},
	} {
		if err := os.RemoveAll(r.Data); err != nil {
			t.Fatal(err)
		}
		var out, diag bytes.Buffer
		rc := startRunner(tc.name, nil, strings.Fields(tc.words), nil, &out, &diag)
		raw, err := os.ReadFile(r.Data + "/run/audit.log")
		if rc != tc.code || err != nil || out.Len() != 0 || diag.Len() == 0 || !strings.Contains(string(raw), tc.record) {
			t.Errorf("%s %q: %d %q %q %v", tc.name, tc.words, rc, diag.String(), raw, err)
		}
	}
}

// A pin is an npm host grant. The other runners have no way to refuse install
// scripts on the host: they say so and use the sandbox.
func TestRunnerSkippedPin(t *testing.T) {
	home := t.TempDir()
	useRoots(t, home)
	r, _ := loadRoots()
	putLaunchFile(t, r.Config+"/run/host-allow.json", `{"packages":{"tool":{"version":"1.2.3"}}}`)
	for name, label := range map[string]string{"bunx": "bunx", "uvx": "uvx", "safe-pipx-run": "pipx"} {
		if err := os.RemoveAll(r.Data + "/run"); err != nil {
			t.Fatal(err)
		}
		var diag bytes.Buffer
		if rc := startRunner(name, nil, []string{"--proxy", "tool@1.2.3"}, nil, io.Discard, &diag); rc != 102 {
			t.Fatal(name, rc, diag.String())
		}
		if !strings.HasPrefix(diag.String(), disabledProxyWarning+"\n"+runInfo+"host-allow ignored for "+label+" ") {
			t.Fatal(diag.String())
		}
		raw, err := os.ReadFile(r.Data + "/run/audit.log")
		if err != nil || strings.Count(string(raw), "HOST_ALLOW_SKIPPED_NO_IGNORE_SCRIPTS | runner="+label+"\n") != 1 {
			t.Fatal(err, string(raw))
		}
	}
}

// Exports, imports and follows of an empty home: they read what is there,
// write nothing, and leave the caller's input alone.
func TestRunnerTransfers(t *testing.T) {
	home := t.TempDir()
	useRoots(t, home)
	file := t.TempDir() + "/my import"
	putLaunchFile(t, file, `{"schema":"safe-host-allow-export/1","packages":{}}`)
	for _, family := range []string{"host-allow", "private-registry"} {
		if doc, _ := nativeList(t, 0, "--no-init", family, "export"); !json.Valid([]byte(doc)) {
			t.Fatal(doc)
		}
	}
	for _, tc := range []struct {
		code int
		args []string
	}{
		{0, []string{"host-allow", "import", "--dry-run", file, "--dry-run"}},
		{1, []string{"host-allow", "import", file + ".missing", "--dry-run"}},
		{102, []string{"host-allow", "import", file}},
		{1, []string{"host-allow", "import", file + ".missing"}},
		{0, []string{"host-allow", "follow", "--dry-run", "--from", home + "/not here"}},
		{0, []string{"host-allow", "follow", "--from", home}},
		{0, []string{"host-allow", "follow"}},
		{1, []string{"host-allow", "follow", "--from", file}},
		{1, []string{"private-registry", "follow", "--from", file, "--dry-run"}},
		{0, []string{"private-registry", "follow", "--from", home}},
		{102, []string{"host-allow", "export", "--sign", "--out", home}},
	} {
		var out, diag bytes.Buffer
		in := strings.NewReader("caller")
		rc := startRunner("safe-run", nil, append([]string{"--no-init"}, tc.args...), in, &out, &diag)
		if rc != tc.code || in.Len() != 6 || out.Len() != 0 {
			t.Errorf("%q: %d %q %q", tc.args, rc, out.String(), diag.String())
		}
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatal(entries, err)
	}
}

// safe-core kept a command for each exchange with the shell runner. None is
// left: a stale caller gets the usage status, and nothing is read or written.
func TestRetiredRunnerCommands(t *testing.T) {
	useRoots(t, t.TempDir())
	for _, words := range []string{"run --no-init block add pkg", "run-launch gate npm npm 0", "run-package unknown 1 1 90", "run-install pkg",
		"run-link unlink --checked-aliases", "run-change block add checked-interactive 90 pkg", "run-transfer skip export",
		"run-report block", "run-refresh host-allow", "run-dispatch --trust safe-run", "run-config start /c /d", "run-config edit /c save"} {
		in := strings.NewReader("caller")
		var out, diag bytes.Buffer
		if rc := run(strings.Fields(words), in, &out, &diag); rc != 2 || in.Len() != 6 || out.Len() != 0 {
			t.Fatal(words, rc, out.String())
		}
	}
	r, _ := loadRoots()
	if entries, err := os.ReadDir(r.Home); err != nil || len(entries) != 0 {
		t.Fatal(entries, err)
	}
}

type failedDiscoveryWriter struct{}

func (failedDiscoveryWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
