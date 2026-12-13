package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestProjectScanVerdict(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "result")
	const doc = `{"verdict":"GO","audit_totals":{"critical":0,"high":0},"tool_status":{"osv-scanner":{"status":"ok"}},"ecosystem_audits":[{"scanner":"npm-audit","status":"ok","root":".","critical":0}]}`
	write := func(contents string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(doc)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--preflight", "yarn"}, "preflight|npm|0|0||ok\n"},
		{[]string{"--projected"}, "projected|0|1|0|\n"},
		{[]string{"--audit"}, "audit|GO|0||\n  packages:  0\n  cve scan:  critical 0, high 0, medium 0, low 0\n  verdict:   GO\t\n"},
	} {
		code, out, err := runWithStdin("", append([]string{"project-scan-verdict", "--result", file}, tc.args...)...)
		if code != 0 || out != tc.want || err != "" {
			t.Errorf("%v: %d %q %q", tc.args, code, out, err)
		}
	}
	for _, args := range [][]string{nil, {"--result", file, "--preflight"}, {"--result", file, "--audit", "extra"}, {"--result", file, "--other"}} {
		if code, out, _ := runWithStdin("", append([]string{"project-scan-verdict"}, args...)...); code != 2 || out != "" {
			t.Errorf("%v: %d %q", args, code, out)
		}
	}
	if err := os.Symlink(file, file+".link"); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(file+".fifo", 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{file + ".link", file + ".fifo", dir, file + ".absent"} {
		if code, out, _ := runWithStdin("", "project-scan-verdict", "--result", path, "--preflight", "npm"); code != 3 || out != "" {
			t.Errorf("%s: %d %q", path, code, out)
		}
	}
	write(doc + " {}")
	if code, out, _ := runWithStdin("", "project-scan-verdict", "--result", file, "--preflight", "npm"); code != 3 || out != "" {
		t.Errorf("trailing bytes: %d %q", code, out)
	}
	// The report writer's cap does not limit either the total or coverage.
	write(`{"inventory":"` + strings.Repeat("x", scanFileLimit) + `","audit_totals":{"critical":3,"by_ecosystem":{"go":{"critical":2},"npm":{"critical":1}}},"tool_status":{"syft":{"status":"partial"}},"ecosystem_audits":[]}`)
	if code, out, _ := runWithStdin("", "project-scan-verdict", "--result", file, "--preflight", "npm"); code != 0 || out != "preflight|npm|1|2|go|scanner coverage: syft partial; that coverage is missing\n" {
		t.Errorf("large report: %d %q", code, out)
	}
}
