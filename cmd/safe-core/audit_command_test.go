package main

import (
	"io"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditCommandCLI(t *testing.T) {
	file := filepath.Join(t.TempDir(), "machines.json")
	const local = "machine\x00local\x00local\x00\x00\x00true\x00end\x00"
	for _, tc := range []struct {
		args  []string
		input string
		rc    int
		want  string
	}{
		{[]string{"record-installed", file}, "--result\x00--\x00--source-id\x00end\x00--verdict\x00x\x00end\x00", 0, "record-installed\x00--result\x00--source-id\x00--verdict\x00end\x00"},
		{[]string{"record-installed", file}, "--\x00end\x00", 1, "error\x00unknown record-installed flag: --\x00end\x00"},
		{[]string{"private-go", file}, "--project-dir\x00--\x00--\x00-C\x00x\xff\n\x00end\x00", 0, "private-go\x00--project-dir\x00--\x00end\x00"},
		{[]string{"private-npm-project", file}, "--tool\x00end\x00--class\x00\x00--\x00--unknown\x00end\x00", 0, "private-npm-project\x00--tool\x00--class\x00--\x00end\x00"},
		{[]string{"private-python-project", file}, "--\x00--gate\x00end\x00", 0, "private-python-project\x00--\x00end\x00"},
		{[]string{"private-python-project", file}, "--gate\x00end\x00", 1, "error\x00--gate requires a value\x00end\x00"},
		{[]string{"private-go", file}, "--tool\x00end\x00", 1, "error\x00unknown private-go flag: --tool\x00end\x00"},
		{[]string{"private-npm-project", file}, "--\x00end", 3, ""},
		{[]string{"package-audit", file}, "end\x00--registry\x00--evidence-only\x00--json\x00end\x00", 0, "package-audit\x00spec\x00--registry\x00--json\x00end\x00"},
		{[]string{"package-audit", file}, "--gate\x00end\x00", 1, "error\x00--gate requires a value\x00end\x00"},
		{[]string{"effective-sources", file}, "pkg\x00--project-dir\x00x\xff\n\x00end\x00", 0, "effective-sources\x00spec\x00--project-dir\x00end\x00"},
		{[]string{"effective-sources", file}, "--json\x00end\x00", 1, "error\x00unknown effective-sources flag: --json\x00end\x00"},
		{[]string{"effective-sources", file}, "--registry\x00end", 3, ""},
		{[]string{"ioc", file}, "end\x00", 0, "ioc\x00end\x00"},
		{[]string{"ioc", file}, "--root\x00--update\x00end\x00--machine\x00a\xff\n\x00end\x00", 0, "ioc\x00--root\x00identifier\x00--machine\x00end\x00"},
		{[]string{"ioc", file}, "--list\x00end\x00", 1, "error\x00--list requires a JSON file\x00end\x00"},
		{[]string{"ioc", file}, "--list\x00end", 3, ""},
		{[]string{"ioc", file, "extra"}, "end\x00", 2, ""},
		{[]string{"setup", file, "/default"}, "end\x00", 0, "setup\x00run\x00\x00\x00" + local},
		{[]string{"setup", file, "/default"}, "--create-bundle\x00end\x00", 0, "setup\x00create\x00/default\x00end\x00"},
		{[]string{"setup", file, "/default"}, "--bundle\x00latest\x00--validate-path\x00a\n\x00end\x00", 0, "setup\x00run\x00/default\x00a\n\x00" + local},
		{[]string{"setup", file, "/default"}, "--bundle\x00end\x00", 1, "error\x00--bundle requires a scanner bundle path\x00end\x00"},
		{[]string{"setup", file}, "end\x00", 2, ""},
		{[]string{"setup", file, "relative"}, "end\x00", 2, ""},
		{[]string{"setup", file, "/default"}, "--create-bundle\x00", 3, ""},
		{[]string{"diff", file}, "--since\x007d\x00--project\x00x\xff\x00end\x00", 0, "diff\x00x\xff\x007d\x00" + local},
		{[]string{"diff", file}, "--since\x00end\x00", 1, "error\x00--since requires a duration\x00end\x00"},
		{[]string{"diff", file, "/default"}, "end\x00", 2, ""},
		{[]string{"repo-audit", file}, "end\x00", 0, "repo-audit\x00source\x00.\x00\x000\x000\x000\x000\x00" + local},
		{[]string{"repo-audit", file}, "--grype-local-db\x00end\x00", 0, "repo-audit\x00source\x00.\x00\x000\x000\x000\x000\x00grype-local-db\x00" + local},
		{[]string{"machine-audit", file}, "--grype-local-db\x00end\x00", 1, "error\x00unknown machine-audit flag: --grype-local-db\x00end\x00"},
		{[]string{"repo-audit", file}, "--filter-private-npm\x00--verbose\x00--full\x00end\x00", 0, "repo-audit\x00full\x00.\x00\x001\x000\x000\x001\x00" + local},
		{[]string{"machine-audit", file}, "--project\x00x\n\x00--no-cache\x00--allow-missing-tools\x00--pip-requirement\x00end\x00--pip-requirement=\xff\x00end\x00", 0, "machine-audit\x00source\x00x\n\x00\x000\x001\x001\x000\x00pip\x00end\x00pip\x00\xff\x00" + local},
		{[]string{"machine-audit", file}, "--machine\x00end\x00", 1, "error\x00--machine requires a comma-separated list\x00end\x00"},
		{[]string{"repo-audit", file}, "", 3, ""},
		{[]string{"repo-audit", file}, "end\x00more", 3, ""},
		{[]string{"repo-audit", file}, "--verbose\x00end", 3, ""},
		{[]string{"repo-audit", "relative"}, "end\x00", 2, ""},
		{[]string{"unknown", file}, "end\x00", 2, ""},
		{nil, "", 2, ""},
	} {
		var out strings.Builder
		rc := run(append([]string{"audit-command"}, tc.args...), strings.NewReader(tc.input), &out, io.Discard)
		if rc != tc.rc || out.String() != tc.want {
			t.Errorf("%v %q: %d %q", tc.args, tc.input, rc, out.String())
		}
	}
}
