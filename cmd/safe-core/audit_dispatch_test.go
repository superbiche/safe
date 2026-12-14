package main

import (
	"os"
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

func TestAuditEntry(t *testing.T) {
	for _, tc := range []struct {
		in, out string
		rc      int
	}{
		{"--result-out\x00--no-init\x00--artifact-lockfile\x00end\x00status\x00end\x00", "status\x00normal\x00\x00all\x00--result-out\x00--artifact-lockfile\x00end\x00", 0},
		{"--no-init\x00scanner-batch\x00end\x00", "scanner-batch\x00batch\x00\x00skip\x00--no-init\x00end\x00", 0},
		{"--scratch\x00end\x00", "error\x00--scratch needs a directory\x00end\x00", 1},
		{"--no-init\x00status\x00", "", 3},
	} {
		var out strings.Builder
		rc := auditDispatch([]string{"--entry", "1.2"}, strings.NewReader(tc.in), &out)
		if rc != tc.rc || out.String() != tc.out {
			t.Errorf("%q => %d %q", tc.in, rc, out.String())
		}
	}
}

func TestAuditStores(t *testing.T) {
	cfg, data := t.TempDir(), t.TempDir()
	if err := os.Mkdir(cfg+"/tools.json", 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		mode, c, d string
		rc         int
	}{
		{"skip", cfg, data, 2}, {"all", ".", data, 2}, {"all", cfg, "data", 2}, {"batch", cfg, data, 0}, {"all", cfg, data, 4}, {"batch", cfg + "/machines.json", data, 3},
	} {
		var out, diag strings.Builder
		rc := run([]string{"audit-stores", tc.mode, tc.c, tc.d}, strings.NewReader(""), &out, &diag)
		want := ""
		if tc.rc == 0 {
			want = "ready"
		}
		if rc != tc.rc || out.String() != want || diag.Len() != 0 {
			t.Errorf("%+v => %d %q %q", tc, rc, out.String(), diag.String())
		}
	}
}
