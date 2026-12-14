package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditProject(t *testing.T) {
	a := filepath.Join(t.TempDir(), "one\n| \xff")
	b := t.TempDir()
	if err := os.Mkdir(a, 0700); err != nil {
		t.Fatal(err)
	}
	for root, data := range map[string]string{
		a: "ecosystems:\nphp: true\nrust: true\nscanners:\nrust: end",
		b: "ecosystems:\nnpm: true\nphp: true\npython: false",
	} {
		if err := os.WriteFile(filepath.Join(root, ".safe-audit"), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	fields := func(v ...string) string { return strings.Join(append(v, "end", ""), "\x00") }
	for _, tc := range []struct {
		op, pip, input, want string
		code                 int
	}{
		{"required", "0", fields(), fields(), 0},
		{"required", "1", fields(a, b), fields("pip-audit", "composer", "end", "npm"), 0},
		{"select", "0", fields(a), fields("php:composer-audit", "rust:end"), 0},
		{"select", "1", fields(b), fields("npm:npm-audit", "php:composer-audit"), 0},
		{"required", "0", fields(a, "relative"), "", 3},
		{"required", "1", fields(a) + "extra", "", 3},
		{"required", "1", a + "\x00", "", 3},
		{"select", "0", fields(a, b), "", 3},
		{"select", "0", fields(), "", 3},
		{"select", "0", fields(""), "", 3},
		{"select", "2", fields(a), "", 2},
		{"unknown", "0", fields(a), "", 2},
	} {
		var out, diag strings.Builder
		got := run([]string{"audit-project", tc.op, tc.pip}, strings.NewReader(tc.input), &out, &diag)
		if got != tc.code || out.String() != tc.want {
			t.Fatalf("%+v => %d, %q, %q", tc, got, out.String(), diag.String())
		}
	}
	if auditProject([]string{"select", "0"}, strings.NewReader(fields(a)), failedDiscoveryWriter{}) != 3 {
		t.Fatal("ignored output error")
	}
}
