package main

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestRunRefusal(t *testing.T) {
	for _, c := range []struct {
		reason, code, message, record string
		operands                      []string
	}{
		{"path", "100", "command paths are unsupported", "npx | command-path:./a b | REJECTED | non-tty | UNSUPPORTED_COMMAND_PATH", []string{"./a\nb"}},
		{"unsupported", "100", "not supported through safe run", "npx | unknown@unknown | REJECTED | non-tty | UNSUPPORTED_RUNNER_FLAG | flag=-p", []string{"-p"}},
		{"flag", "100", "unrecognized flag", "npx | unknown@unknown | REJECTED | non-tty | UNRECOGNIZED_FLAG | flag=--other", []string{"--other"}},
		{"invalid-name", "103", "invalid package name", "npx | bad name@1 | REJECTED | non-tty | INVALID_PACKAGE_NAME | caller=private-marker", []string{"bad name", "1", "caller=private-marker"}},
		{"blocked", "100", "operator blocklist", "npx | @org/pkg@1 | BLOCKED | non-tty | REFUSED | reason=operator blocklist", []string{"@org/pkg", "1"}},
		{"no-install", "100", "no-install requested", "npx | a@latest | BLOCKED | non-tty | NO_INSTALL_NOT_LOCAL", []string{"a", "latest"}},
		{"mismatch", "101", "pinned to a@2.0.0", "npx | a@1 | BLOCKED | non-tty | VERSION_MISMATCH | pinned=2.0.0", []string{"a", "1", "2.0.0"}},
		{"unknown", "102", "non-interactive", "npx | a@1 | UNKNOWN | non-tty | BLOCKED | caller=private-marker", []string{"a", "1", "caller=private-marker"}},
		{"block-error", "100", "audit-infrastructure breakage", "blocklist | a | BLOCKED | non-tty | BLOCKLIST_UNREADABLE | path=CONFIG/run/blocked.json", []string{"a"}},
		{"cwd-error", "100", "cannot locate the project directory", "", nil},
		{"host-error", "100", "host-allow.json", "", nil},
		{"known-error", "100", "sandbox-known.json", "", nil},
		{"changed", "100", "decision changed", "", nil},
		{"invalid-spec", "1", "invalid scoped package spec", "", []string{"@org/"}},
		{"invalid-spec", "1", "invalid package spec", "", []string{""}},
	} {
		t.Run(c.reason, func(t *testing.T) {
			useRoots(t, t.TempDir())
			r, _ := loadRoots()
			var diag strings.Builder
			rc := reportRefusal(r, "npm", c.reason, "non-tty", c.operands, &diag)
			if strconv.Itoa(rc) != c.code || !strings.Contains(diag.String(), c.message) || strings.Contains(diag.String(), "private-marker") {
				t.Fatal(rc, diag.String())
			}
			raw, err := os.ReadFile(r.Data + "/run/audit.log")
			if c.record == "" {
				if !os.IsNotExist(err) {
					t.Fatal(err, string(raw))
				}
				return
			}
			_, record, ok := strings.Cut(string(raw), " | ")
			if err != nil || !ok || record != strings.ReplaceAll(c.record, "CONFIG", r.Config)+"\n" {
				t.Fatal(err, string(raw))
			}
		})
	}
}

func TestRefusalFailures(t *testing.T) {
	useRoots(t, t.TempDir())
	r, _ := loadRoots()
	if err := os.MkdirAll(r.Data+"/run/audit.log", 0700); err != nil {
		t.Fatal(err)
	}
	var diag strings.Builder
	rc := reportRefusal(r, "uv", "unknown", "interactive", []string{"a", "1", "caller=private-marker"}, &diag)
	if rc != 102 || !strings.Contains(diag.String(), "cannot append") || strings.Contains(diag.String(), "private-marker") {
		t.Fatal(rc, diag.String())
	}
}
