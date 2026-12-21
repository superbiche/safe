package main

import (
	"bytes"
	"io"
	"os"
	"strings"
	"syscall"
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

func TestRunAuditStream(t *testing.T) {
	home := t.TempDir()
	useRoots(t, home)
	t.Setenv("PATH", "/missing")
	dir := home + "/.local/share/safe/run"
	log := dir + "/audit.log"
	invoke := func(blocked, since, code, want, diagnostic string) {
		t.Helper()
		f, err := os.CreateTemp(t.TempDir(), "output")
		if err != nil {
			t.Fatal(err)
		}
		fd, err := syscall.Dup(int(f.Fd()))
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		var receipt, diag bytes.Buffer
		rc := runAuditStream([]string{blocked, since}, fd, &receipt, &diag)
		data, err := os.ReadFile(f.Name())
		expected := "run-audit/1\x00" + blocked + "\x00" + code + "\x00end\x00"
		if err != nil || rc != 0 || receipt.String() != expected || string(data) != want || diag.String() != diagnostic {
			t.Fatalf("blocked=%s since=%q: rc=%d receipt=%q data=%d diag=%q err=%v", blocked, since, rc, receipt.String(), len(data), diag.String(), err)
		}
	}
	invoke("0", "invalid", "0", "no audit log yet\n", "")
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("stream initialized stores", err)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(log, nil, 0600); err != nil {
		t.Fatal(err)
	}
	invoke("1", "", "0", "", "")
	before := "2000-01-01T00:00:00Z | BLOCKED old\n"
	after := "2999-01-01T00:00:00Z | REFUSED new"
	raw := "run-audit/1\x000\x000\x00end\x00rc=0\x00\xff" + strings.Repeat("x", 1<<20) + "\n"
	if err := os.WriteFile(log, []byte(before+raw+after), 0600); err != nil {
		t.Fatal(err)
	}
	invoke("0", "", "0", before+raw+after+"\n", "")
	invoke("1", "", "0", before+after+"\n", "")
	invoke("1", "24h", "0", after+"\n", "")
	invoke("0", "bad", "1", "", runError+"invalid --since value\n")
}

func TestRunAuditStreamFailures(t *testing.T) {
	home := t.TempDir()
	useRoots(t, home)
	var reply bytes.Buffer
	for _, args := range [][]string{nil, {"0"}, {"00", ""}, {"2", ""}, {"1", "", "extra"}} {
		if rc := runAuditStream(args, -1, &reply, io.Discard); rc != 2 || reply.Len() != 0 {
			t.Fatal(args, rc, reply.String())
		}
	}
	if rc := runAuditStream([]string{"0", ""}, -1, &reply, io.Discard); rc != 3 || reply.Len() != 0 {
		t.Fatal(rc, reply.String())
	}
	pipe := func() int {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		r.Close()
		fd, err := syscall.Dup(int(w.Fd()))
		w.Close()
		if err != nil {
			t.Fatal(err)
		}
		return fd
	}
	if rc := runAuditStream([]string{"0", ""}, pipe(), &reply, io.Discard); rc != 0 || reply.String() != "run-audit/1\x000\x001\x00end\x00" {
		t.Fatal(rc, reply.String())
	}
	if rc := runAuditStream([]string{"1", ""}, pipe(), failedDiscoveryWriter{}, io.Discard); rc != 3 {
		t.Fatal(rc)
	}
}
