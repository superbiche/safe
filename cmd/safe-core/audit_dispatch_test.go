package main

import (
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/auditcli"
)

func TestAuditDispatch(t *testing.T) {
	for _, tc := range []struct {
		in  string
		rc  int
		out string
	}{
		{"end\x00", 0, "help\x00probe\x00" + auditcli.Help + "\x00end\x00"},
		{"check\x00--evidence-only\x00end\x00", 0, "package-audit\x00evidence\x00\x00end\x00"},
		{"repo-audit\x00a\xff\n\x00end\x00", 0, "repo-audit\x00scratch\x00\x00end\x00"},
		{"end\x00end\x00", 1, "error\x00unknown command: end\x00end\x00"},
		{"status\x00extra\x00end\x00", 1, "error\x00usage: safe audit status\x00end\x00"},
		{"setup\x00", 3, ""}, {"", 3, ""}, {"setup\x00end\x00trailing", 3, ""},
	} {
		var out, diag strings.Builder
		rc := run([]string{"audit-dispatch"}, strings.NewReader(tc.in), &out, &diag)
		if rc != tc.rc || out.String() != tc.out || diag.Len() != 0 {
			t.Errorf("%q: %d %q %q", tc.in, rc, out.String(), diag.String())
		}
	}
}
