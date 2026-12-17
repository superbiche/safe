package main

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"
)

func TestRunReport(t *testing.T) {
	home := t.TempDir()
	useRoots(t, home)
	for _, args := range [][]string{nil, {"run"}, {"block", "remove", "pkg"}, {"host-allow", "add", "pkg"}, {"review"}, {"review", "0"}, {"review", "100000"}, {"review", "-1"}} {
		var out bytes.Buffer
		if rc := runReport(args, &out, io.Discard); rc != 2 || out.Len() != 0 {
			t.Fatalf("%q: %d %q", args, rc, out.String())
		}
	}
	for _, tc := range []struct {
		args                     []string
		code, prefix, diagnostic string
	}{
		{[]string{"block"}, "2", "", "cannot read block list"},
		{[]string{"host-allow"}, "0", "PACKAGE ", ""},
		{[]string{"scripts-allow"}, "0", "PACKAGE ", ""},
		{[]string{"one-shot-project"}, "0", "PROJECT ", ""},
		{[]string{"review", "00090", "--no-audit"}, "0", "ENTRY ", ""},
		{[]string{"review", "90", "--no-audit", "--json"}, "0", "{\n", ""},
	} {
		var out, diag bytes.Buffer
		in := strings.NewReader("caller")
		rc := run(append([]string{"run-report"}, tc.args...), in, &out, &diag)
		f, ok := toolFields(&out)
		if rc != 0 || !ok || in.Len() != 6 || diag.Len() != 0 || len(f) != 5 || f[0] != "run-report/1" || f[1] != tc.args[0] || f[2] != tc.code || !strings.HasPrefix(f[3], tc.prefix) || !strings.Contains(f[4], tc.diagnostic) || (tc.code == "0") != (f[4] == "") {
			t.Fatalf("%q: %d %q %q", tc.args, rc, f, diag.String())
		}
	}
	if e, err := os.ReadDir(home); err != nil || len(e) != 0 {
		t.Fatal("report initialized stores", e, err)
	}
	dir := home + "/.local/share/safe/run"
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	log := "before\nREFUSED\x00\xff\n"
	if err := os.WriteFile(dir+"/audit.log", []byte(log), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if rc := runReport([]string{"audit", "--blocked"}, &out, io.Discard); rc != 0 || out.String() != "audit\x00REFUSED\x00\xff\n" {
		t.Fatalf("%d: %q", rc, out.String())
	}
}
