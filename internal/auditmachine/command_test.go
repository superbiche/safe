package auditmachine

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestScanCommands(t *testing.T) {
	d := t.TempDir()
	t.Chdir(d)
	const config = `{"machines":{"remote":{"type":"ssh","host":"server"},"desk":{"type":"local"}}}`
	if err := os.WriteFile("machines", []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		cmd           string
		args          []string
		project, mode string
		targets       []string
	}{
		{"repo-audit", nil, ".", "source", []string{"desk"}},
		{"repo-audit", []string{"--full", "./"}, "./", "full", []string{"desk"}},
		{"machine-audit", nil, "", "source", []string{"desk"}},
		{"machine-audit", []string{"--project", "a", "--project", "--full", "--deps-only"}, "--full", "deps", []string{"desk"}},
		{"machine-audit", []string{"--machine", "a", "--machine", "remote,remote,"}, "", "source", []string{"remote", "remote"}},
		{"machine-audit", []string{"--all", "--machine", "other", "--project", "not local"}, "not local", "source", []string{"remote", "desk"}},
	} {
		c, err := ParseScan(test.cmd, test.args, "machines")
		var names []string
		for _, m := range c.Targets {
			names = append(names, m.Name)
		}
		if err != nil || c.Project != test.project || c.Mode != test.mode || !slices.Equal(names, test.targets) {
			t.Errorf("%v: %+v %v", test, c, err)
		}
	}
	for _, cmd := range []string{"repo-audit", "machine-audit"} {
		args := []string{"--no-cache", "--result-out", "missing/ignored", "--allow-missing-tools", "--verbose", "--result-out", "--full", "--verbose"}
		c, err := ParseScan(cmd, args, "machines")
		if err != nil || !c.NoCache || !c.AllowMissing || !c.Verbose || c.FilterPrivate || c.LocalGrypeDB || c.Result != "--full" || c.Mode != "source" {
			t.Errorf("%s: %+v %v", cmd, c, err)
		}
	}
	if c, err := ParseScan("repo-audit", []string{"--grype-local-db", "--filter-private-npm"}, "machines"); err != nil || !c.LocalGrypeDB || !c.FilterPrivate {
		t.Errorf("%+v %v", c, err)
	}
}

func TestScanRequirementPaths(t *testing.T) {
	d := t.TempDir()
	t.Chdir(d)
	if err := os.MkdirAll("project/a/b", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a/b", "project/link"); err != nil {
		t.Fatal(err)
	}
	name := "dep \xff\n"
	if err := os.WriteFile("project/a/"+name, nil, 0600); err != nil {
		t.Fatal(err)
	}
	canonical, err := filepath.EvalSymlinks(d + "/project/a/" + name)
	if err != nil {
		t.Fatal(err)
	}
	req := "link/../" + name
	args := []string{"--pip-requirement", req, "--pip-requirement=" + canonical}
	c, err := ParseScan("repo-audit", append(args, "project", "--filter-private-npm"), "machines")
	if err != nil || !c.FilterPrivate || !slices.Equal(c.Requirements, []string{canonical, canonical}) {
		t.Fatal(c, err)
	}
	c, err = ParseScan("machine-audit", append(args, "--project", "/remote", "--pip-requirement=missing"), "machines")
	if err != nil || !slices.Equal(c.Requirements, []string{req, canonical, "missing"}) {
		t.Fatal(c, err)
	}
}

func TestScanCommandErrors(t *testing.T) {
	t.Chdir(t.TempDir())
	// Syntax, then project, then requirements, then output, then machine lookup.
	if err := os.WriteFile("broken", []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		cmd  string
		args []string
		want string
	}{
		{"repo-audit", []string{"--machine"}, "repo-audit audits one project on this machine; for a project on another host use: safe audit machine-audit --project <path> --machine <name>"},
		{"repo-audit", []string{"--project", "."}, "repo-audit takes the project path as its argument: safe audit repo-audit [<path>]"},
		{"repo-audit", []string{"a", "b"}, "repo-audit takes a single project path"},
		{"repo-audit", []string{"a", "--typo"}, "unknown repo-audit flag: --typo"},
		{"repo-audit", []string{"broken"}, "repo-audit target is not a directory: broken"},
		{"repo-audit", []string{"--pip-requirement", ""}, "--pip-requirement path cannot be resolved: "},
		{"repo-audit", []string{"--pip-requirement=x", "--result-out", "."}, "--pip-requirement file cannot be read: x"},
		{"machine-audit", []string{"dir"}, "unknown machine-audit flag: dir"},
		{"machine-audit", []string{"--filter-private-npm"}, "unknown machine-audit flag: --filter-private-npm"},
		{"machine-audit", []string{"--grype-local-db"}, "unknown machine-audit flag: --grype-local-db"},
		{"machine-audit", []string{"--machine"}, "--machine requires a comma-separated list"},
		{"machine-audit", []string{"--project"}, "--project requires a path"},
		{"machine-audit", []string{"--result-out", "dir/./missing/file"}, "--result-out directory is not writable: dir/./missing"},
		{"machine-audit", []string{"--result-out", "."}, "--result-out must name a regular file: ."},
		{"machine-audit", nil, "cannot resolve machines from broken"},
		{"", []string{"--full", "--deps-only"}, "scan mode flags are mutually exclusive"},
		{"", []string{"--deps-only", "--deps-only"}, "scan mode flags are mutually exclusive"},
		{"", []string{"--full", "--full"}, "scan mode flags are mutually exclusive"},
		{"", []string{"--pip-requirement="}, "--pip-requirement requires a path"},
		{"", []string{"--pip-requirement"}, "--pip-requirement requires a path"},
		{"", []string{"--result-out"}, "--result-out requires a path"},
	} {
		for _, cmd := range []string{"repo-audit", "machine-audit"} {
			if tc.cmd != "" && tc.cmd != cmd {
				continue
			}
			if _, err := ParseScan(cmd, tc.args, "broken"); err == nil || err.Error() != tc.want {
				t.Errorf("%s %q: %v, want %q", cmd, tc.args, err, tc.want)
			}
		}
	}
}
