package runcli

import "testing"

func TestManagement(t *testing.T) {
	for _, tc := range []struct {
		argv []string
		want string
	}{
		{[]string{"block"}, "block-list"},
		{[]string{"block", "", "add"}, "block-list"},
		{[]string{"block", "ls", "--force"}, "block-list"},
		{[]string{"block", "list"}, "block-list"},
		{[]string{"block", "add", "end"}, "block-add"},
		{[]string{"block", "add", "--"}, "block-add"},
		{[]string{"block", "add", "pkg", ""}, "invalid"},
		{[]string{"block", "rm", "pkg", "ignored"}, "block-remove"},
		{[]string{"block", "remove", "pkg"}, "block-remove"},
		{[]string{"block", "import", "-\xff\n", "ignored"}, "block-import"},
		{[]string{"block", "unknown"}, "invalid"},
		{[]string{"audit"}, "audit:all:0"},
		{[]string{"audit", "--blocked", "--blocked"}, "audit:blocked:0"},
		{[]string{"audit", "--since", "--blocked"}, "audit:all:2"},
		{[]string{"audit", "--since", "", "--blocked"}, "audit:blocked:2"},
		{[]string{"audit", "--since", "end", "--blocked", "--since", "1 day"}, "audit:blocked:5"},
		{[]string{"audit", "--since"}, "invalid"},
		{[]string{"audit", "--since=1h"}, "invalid"},
		{[]string{"audit", "--", "--blocked"}, "invalid"},
		{[]string{"link"}, "link"},
		{[]string{"link", "--force", "--force"}, "link-force"},
		{[]string{"link", "--force", ""}, "invalid"},
		{[]string{"link", "-f"}, "invalid"},
		{[]string{"status", "link", "--force"}, "status"},
		{[]string{"unlink", "--force"}, "unlink"},
		{[]string{"install", "--force"}, ""},
	} {
		for _, prefix := range [][]string{nil, {"--no-init", "--runner-name", "unrecognized"}} {
			if p := Dispatch("safe-run", append(prefix, tc.argv...)); p.Operation != tc.want {
				t.Errorf("%q: got %q, want %q", tc.argv, p.Operation, tc.want)
			}
		}
		if p := Dispatch("npx", tc.argv); p.Action != "package" || p.Operation != "" {
			t.Errorf("shim interpreted %q as management: %+v", tc.argv, p)
		}
	}
	for _, sub := range []string{"add", "remove", "rm", "import"} {
		for _, tail := range [][]string{nil, {""}, {"", "pkg"}} {
			if got := Dispatch("safe-run", append([]string{"block", sub}, tail...)); got.Operation != "invalid" {
				t.Errorf("missing operand %q %q: %+v", sub, tail, got)
			}
		}
	}
}

func TestManagementProblems(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"block", "add"}, "usage: safe run block add <pkg>"},
		{[]string{"block", "add", "", "extra"}, "usage: safe run block add <pkg>"},
		{[]string{"block", "add", "pkg", "", "ignored"}, "unknown flag: "},
		{[]string{"block", "remove", ""}, "usage: safe run block remove <pkg>"},
		{[]string{"block", "rm"}, "usage: safe run block remove <pkg>"},
		{[]string{"block", "import"}, "usage: safe run block import <url-or-file>"},
		{[]string{"block", "bad\xff\n", "ignored"}, "unknown block subcommand: bad\xff\n"},
		{[]string{"link", "--force", "--force", "-f", "--bad"}, "unknown flag: -f"},
		{[]string{"audit", "--since", "--blocked", "--since"}, "--since requires a value"},
		{[]string{"audit", "--blocked", "--since=1h", "--since"}, "unknown flag: --since=1h"},
	} {
		p := Dispatch("safe-run", append([]string{"--no-init"}, tc.args...))
		if p.Operation != "invalid" || p.Problem != tc.want {
			t.Errorf("%q: got %q %q, want invalid %q", tc.args, p.Operation, p.Problem, tc.want)
		}
	}
}
