package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditToolLookup(t *testing.T) {
	d := t.TempDir()
	list := filepath.Join(d, "list")
	if err := os.WriteFile(list, []byte("node\tproject\tnode\tnode\tuse\tself\t-\nsyft\tprobed\tsyft\tsyft\tuse\tself\t-\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"mise", "node", "syft"} {
		if err := os.WriteFile(d+"/"+name, nil, 0700); err != nil {
			t.Fatal(err)
		}
	}
	fields := func(v ...string) string { return strings.Join(append(v, "end", ""), "\x00") }
	base := fields(d, d, "")
	run := func(op, input string, rc int, extra ...string) string {
		t.Helper()
		var b strings.Builder
		args := append([]string{op, list, d + "/machines", d + "/tools", "/absent"}, extra...)
		if got := auditTools(args, strings.NewReader(input), &b); got != rc || rc != 0 && b.Len() != 0 {
			t.Fatal(op, got, b.String())
		}
		return b.String()
	}
	for _, name := range []string{"node", "syft"} {
		if p := run("resolve", base, 0, name, ""); !strings.HasSuffix(p, "|"+d+"/"+name) {
			t.Fatal(p)
		}
	}
	if p := run("management-mise", base, 0); p != d+"/mise" {
		t.Fatal(p)
	}
	if raw := run("detect", base, 0); !json.Valid([]byte(raw)) || !strings.Contains(raw, d+"/syft") {
		t.Fatal(raw)
	}
	run("resolve", strings.TrimSuffix(base, "end\x00"), 3, "node", "")
	run("report", base, 3)
	records := fields(d, d, "", "node", "1", "")
	if got := run("report", records, 0); !json.Valid([]byte(got)) || !strings.Contains(got, `"path": null`) {
		t.Fatal(got)
	}
	if got := run("report", records, 0, "relative", "hint", "unknown"); !strings.Contains(got, "MISSING (package: node)") {
		t.Fatal(got)
	}
	// Machine configuration is optional for local, read-only tool lookups.
	if err := os.WriteFile(d+"/machines", []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := run("resolve", base, 0, "syft", ""); got != "probed|"+d+"/syft" {
		t.Fatal(got)
	}
	if err := os.WriteFile(d+"/tools", []byte(`{"local":{"syft":"`+d+`/mise"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if got := run("report", records, 0); !strings.Contains(got, d+"/mise") {
		t.Fatal(got)
	}
	var b strings.Builder
	if rc := auditTools([]string{"required"}, strings.NewReader(fields("npm-audit", "npm", "composer-audit")), &b); rc != 0 || b.String() != fields("npm", "composer") {
		t.Fatal(rc, b.String())
	}
}

func TestAuditBundleCLI(t *testing.T) {
	d := t.TempDir()
	file := d + "/bundle"
	var b strings.Builder
	if rc := auditBundle([]string{"create", file}, strings.NewReader("incomplete"), &b, io.Discard); rc != 3 || b.Len() != 0 {
		t.Fatal(rc, b.String())
	}
	// A member must be a whole program: this test's own binary is one.
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	program, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	data := []string{"then", "here"}
	for _, name := range []string{"osv-scanner", "syft", "grype"} {
		path := d + "/" + name
		if err := os.WriteFile(path, append(program[:len(program):len(program)], name...), 0700); err != nil {
			t.Fatal(err)
		}
		data = append(data, name, path, "version")
	}
	in := strings.NewReader(strings.Join(append(data, "end", ""), "\x00"))
	for _, args := range [][]string{{"create", file}, {"prepare", file, d + "/upload"}, {"install", d + "/upload", d + "/bin"}} {
		b.Reset()
		if rc := auditBundle(args, in, &b, io.Discard); rc != 0 || b.String() != "ok\n" {
			t.Fatal(args, rc, b.String())
		}
	}
	// A refusal says which program and why, and never "ok".
	if err := os.WriteFile(d+"/syft", []byte("#!/bin/sh\n"), 0700); err != nil {
		t.Fatal(err)
	}
	var diag strings.Builder
	b.Reset()
	in = strings.NewReader(strings.Join(append(data, "end", ""), "\x00"))
	if rc := auditBundle([]string{"create", d + "/refused"}, in, &b, &diag); rc != 3 || b.Len() != 0 || diag.String() != "safe-core: scanner bundle: syft: "+d+"/syft is a script, not a standalone executable\n" {
		t.Fatal(rc, b.String(), diag.String())
	}
}
