package main

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/runconfig"
)

func TestManagerChecksRequireOperator(t *testing.T) {
	home := t.TempDir()
	useRoots(t, home)
	run := func(code int, args ...string) string {
		t.Helper()
		var out, diag bytes.Buffer
		if got := startRunner("safe-run", []string{"CODEX_CI=1"}, args, strings.NewReader("yes\n"), &out, &diag); got != code {
			t.Fatalf("%q: got %d: %s", args, got, diag.String())
		}
		if code == 102 && (strings.Count(diag.String(), "\n") != 1 || !strings.Contains(diag.String(), "operator terminal")) {
			t.Fatal(diag.String())
		}
		return out.String()
	}
	if run(0, "--manager-checks", "status") != "enforce\n" {
		t.Fatal("not enforced by default")
	}
	run(102, "--manager-checks", "warn")
	run(1, "--manager-checks", "warn", "more")
	run(1, "--manager-checks", "skip")
	run(1, "--manager-checks")
	dir := home + "/.config/safe/run"
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("unexpected write", err)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := runconfig.SetManagerChecks(dir+"/config.json", "warn"); err != nil {
		t.Fatal(err)
	}
	run(102, "--manager-checks", "enforce")
	if run(0, "--manager-checks", "status") != "warn\n" {
		t.Fatal("unauthorized change")
	}
}
