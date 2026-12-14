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
		{[]string{"repo-audit", file}, "end\x00", 0, "repo-audit\x00source\x00.\x00\x000\x000\x000\x000\x00" + local},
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
