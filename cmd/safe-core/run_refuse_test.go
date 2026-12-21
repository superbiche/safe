package main

import (
	"os"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/roots"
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
			var out, diag strings.Builder
			fields := append([]string{"non-tty"}, c.operands...)
			input := strings.Join(append(fields, "end", ""), "\x00")
			rc := run([]string{"run-refuse", "npm", c.reason}, strings.NewReader(input), &out, &diag)
			want := strings.Join([]string{"run-refusal/1", "npm", c.reason, c.code, "end", ""}, "\x00")
			if rc != 0 || out.String() != want || !strings.Contains(diag.String(), c.message) || strings.Contains(diag.String(), "private-marker") {
				t.Fatal(rc, out.String(), diag.String())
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
	for _, c := range []struct{ kind, reason, input string }{
		{"npm", "path", "non-tty\x00x\x00"},
		{"npm", "unknown", "non-tty\x00a\x001\x00end\x00"},
		{"bun", "path", "non-tty\x00x\x00extra\x00end\x00"},
		{"npm", "path", "bad\x00x\x00end\x00"},
		{"npm", "execute", "non-tty\x00end\x00"},
		{"unknown", "path", "interactive\x00x\x00end\x00"},
	} {
		var out, diag strings.Builder
		if runRefuse([]string{c.kind, c.reason}, strings.NewReader(c.input), &out, &diag) == 0 || out.Len() != 0 || diag.Len() != 0 {
			t.Fatal(c)
		}
	}
	if _, err := os.Stat(r.Data); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.MkdirAll(r.Data+"/run/audit.log", 0700); err != nil {
		t.Fatal(err)
	}
	var out, diag strings.Builder
	input := "interactive\x00a\x001\x00caller=private-marker\x00end\x00"
	rc := runRefuse([]string{"uv", "unknown"}, strings.NewReader(input), &out, &diag)
	if rc != 0 || out.String() != "run-refusal/1\x00uv\x00unknown\x00102\x00end\x00" || !strings.Contains(diag.String(), "cannot append") || strings.Contains(diag.String(), "private-marker") {
		t.Fatal(rc, out.String(), diag.String())
	}
}

func TestManagementRefusal(t *testing.T) {
	old := loadRoots
	t.Cleanup(func() { loadRoots = old })
	loadRoots = func() (roots.Roots, error) {
		t.Fatal("syntax reporter looked up roots")
		return roots.Roots{}, nil
	}
	for _, tc := range []struct {
		kind, reason, input, message string
	}{
		{"npm", "syntax-host-allow", "non-tty|host-allow|rm|end|", "usage: safe run host-allow remove <pkg>"},
		{"npm", "syntax-scripts-allow", "interactive|scripts-allow|bad|private-marker|end|", "unknown scripts-allow subcommand: bad"},
		{"npm", "syntax-private-registry", "non-tty|private-registry|forget-origin|end|", "usage: safe run private-registry forget-origin <host>"},
		{"npm", "syntax-one-shot-project", "non-tty|one-shot-project|bad|end|", "unknown one-shot-project subcommand: bad"},
		{"npm", "syntax-options:host-allow:export", "non-tty|host-allow:export|--out|private-marker|end|", "--out requires --sign"},
		{"npm", "syntax-options:private-registry:add", "interactive|private-registry:add|--owner|private-marker|--origin|end|", "--origin requires a value"},
		{"npm", "syntax-host-allow", "non-tty|host-allow|follow|--bad|end|", ""},
		{"npm", "syntax-scripts-allow", "non-tty|host-allow|rm|end|", ""},
		{"npm", "syntax-options:host-allow:export", "non-tty|private-registry:export|--out|end|", ""},
		{"npm", "syntax-options:host-allow:export", "non-tty|host-allow:export|--sign|end|", ""},
		{"npm", "syntax-options:bad", "non-tty|bad|--bad|end|", ""},
		{"uv", "syntax-options:host-allow:import", "non-tty|host-allow:import|end|", ""},
		{"npm", "syntax-block", "non-tty|block|add|private-marker|bad\xff\n|end|", "unknown flag: bad\xff\n"},
		{"npm", "syntax-block", "interactive|block|rm||end|", "usage: safe run block remove <pkg>"},
		{"npm", "syntax-audit", "non-tty|audit|--since|private-marker|--since|end|", "--since requires a value"},
		{"npm", "syntax-link", "non-tty|link|--force|end|private-marker|end|", "unknown flag: end"},
		{"npm", "syntax-block", "non-tty|block|add|end", ""},
		{"npm", "syntax-block", "non-tty|block|add|valid|end|", ""},
		{"npm", "syntax-block", "non-tty|audit|--since|end|", ""},
		{"npm", "syntax-link", "interactive|link|--force|end|", ""},
		{"npm", "syntax-audit", "non-tty|--no-init|audit|--since|end|", ""},
		{"npm", "syntax-audit", "non-tty|audit|--since|1d|end|", ""},
		{"bun", "syntax-link", "interactive|link|bad|end|", ""},
		{"npm", "syntax-link", "non-tty|end|", ""},
	} {
		var out, diag strings.Builder
		in := strings.NewReader(strings.ReplaceAll(tc.input, "|", "\x00"))
		rc := runRefuse([]string{tc.kind, tc.reason}, in, &out, &diag)
		if tc.message == "" {
			if rc != 3 || out.Len() != 0 || diag.Len() != 0 {
				t.Errorf("unexpected reply for %q: %d %q %q", tc.input, rc, out.String(), diag.String())
			}
			continue
		}
		want := "run-refusal/1\x00npm\x00" + tc.reason + "\x001\x00end\x00"
		if rc != 0 || out.String() != want || diag.String() != runError+tc.message+"\n" {
			t.Errorf("%q: %d %q %q", tc.input, rc, out.String(), diag.String())
		}
	}
}
