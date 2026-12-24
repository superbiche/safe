package auditcli

import (
	"os"
	"strings"
	"testing"
)

func TestDispatch(t *testing.T) {
	for startup, names := range map[string]string{
		"probe":   "help capabilities effective-sources record-installed approvals lockfile-support lane-acceptances lane-revoke",
		"normal":  "--version setup socket-prefetch status tools-scan tools-report",
		"scratch": "package-audit repo-audit machine-audit private-go private-npm-project private-python-project diff ioc",
		"batch":   "scanner-batch",
	} {
		for _, name := range strings.Fields(names) {
			if p, err := Dispatch([]string{name}); err != nil || p != (Plan{name, startup}) {
				t.Errorf("%s: %+v %v", name, p, err)
			}
		}
	}
	for _, tc := range []struct {
		args []string
		want Plan
	}{
		{nil, Plan{"help", "probe"}}, {[]string{""}, Plan{"help", "probe"}},
		{[]string{"-h"}, Plan{"help", "probe"}}, {[]string{"--help"}, Plan{"help", "probe"}},
		{[]string{"-v"}, Plan{"--version", "normal"}},
		{[]string{"check", "x"}, Plan{"package-audit", "scratch"}},
		{[]string{"check", "x", "--evidence-only"}, Plan{"package-audit", "evidence"}},
		{[]string{"capabilities", "--json", "--json"}, Plan{"capabilities", "probe"}},
		{[]string{"lockfile-support", "--json"}, Plan{"lockfile-support", "probe"}},
		{[]string{"tools-report", "--json"}, Plan{"tools-report", "normal"}},
		{[]string{"scanner-batch", "--evidence"}, Plan{"scanner-batch", "batch"}},
		{[]string{"setup", "--bundle", "--evidence-only"}, Plan{"setup", "normal"}},
	} {
		if p, err := Dispatch(tc.args); err != nil || p != tc.want {
			t.Errorf("%q: %+v %v", tc.args, p, err)
		}
	}
}

func TestOptionValues(t *testing.T) {
	for _, opt := range strings.Fields("--ecosystem --installer --npm-userconfig --npm-globalconfig --op --gate --dist-tag --registry --project-dir --evidence-progress") {
		for _, cmd := range []string{"package-audit", "check"} {
			args := []string{cmd, opt, "--evidence-only"}
			for _, want := range []string{"scratch", "evidence"} {
				if p, err := Dispatch(args); err != nil || p.Startup != want {
					t.Errorf("%q: %+v %v", args, p, err)
				}
				args = append(args, "--evidence-only")
			}
		}
	}
}

func TestRefusals(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"binary-audit", "x"}, Removed},
		{[]string{"private-new"}, "unknown command: private-new"},
		{[]string{"status\n"}, "unknown command: status\n"},
		{[]string{"capabilities", "--json", "-x"}, "unknown capabilities flag: -x"},
		{[]string{"capabilities", "arg"}, "unexpected argument for capabilities: arg"},
		{[]string{"lockfile-support", "wrong"}, "unknown lockfile-support flag: wrong"},
		{[]string{"status", "--json"}, "usage: safe audit status"},
		{[]string{"tools-report", "--json", "extra"}, "usage: safe audit tools-report [--json]"},
	} {
		if p, err := Dispatch(tc.args); err == nil || err.Error() != tc.want || p != (Plan{}) {
			t.Errorf("%q: %+v %v", tc.args, p, err)
		}
	}
}

func TestHelp(t *testing.T) {
	b, err := os.ReadFile("../../bin/safe-audit")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "standalone_usage() {\n  cat <<'EOF'\n"+Help+"EOF\n}") {
		t.Fatal("run scripts/render-audit-help to refresh the standalone usage")
	}
	if !strings.HasSuffix(Help, "\n") || strings.Contains(Help, "binary-audit") {
		t.Fatal("invalid usage")
	}
	for _, line := range strings.Split(Help, "\n") {
		if name, ok := strings.CutPrefix(line, "  safe audit "); ok {
			if _, err := Dispatch(strings.Fields(name)[:1]); err != nil {
				t.Error(err)
			}
		}
	}
}
