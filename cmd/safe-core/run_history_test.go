package main

import (
	"os"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/roots"
)

// No obsolete request may consume a pipe, look up the installed roots,
// seed stores, emit a partial report or touch a digest.
func TestRetiredHistoryProtocols(t *testing.T) {
	dir := t.TempDir()
	prev := loadRoots
	loadRoots = func() (roots.Roots, error) {
		t.Fatal("looked up roots for a retired request")
		return roots.Roots{}, os.ErrInvalid
	}
	t.Cleanup(func() { loadRoots = prev })
	for _, args := range [][]string{
		{"run-config", "init", dir + "/config", dir + "/data"},
		{"run-report", "audit"},
		{"run-report", "audit", "--blocked"},
		{"run-history", "follow", "host-allow"},
		{"run-history", "follow", "private-registry"},
		{"run-history", "since"},
		{"run-history", "audit", dir + "/log", "1", "0"},
		{"run-history", "status", "v", dir, dir + "/log", dir + "/review"},
		{"run-history", "list", "block"},
		{"run-history", "list", "host-allow"},
		{"run-history", "list", "scripts-allow"},
		{"run-history", "list", "one-shot-project"},
		{"run-history", "review", dir + "/host", dir + "/gate", "json", dir + "/digest"},
		{"run-history", "drop", dir + "/digest"},
	} {
		in := strings.NewReader("private-marker\x00end\x00")
		size := in.Len()
		var out, diag strings.Builder
		if rc := run(args, in, &out, &diag); rc != 2 || in.Len() != size || out.Len() != 0 || diag.Len() != 0 {
			t.Fatalf("%q: rc=%d, remaining=%d, stdout=%q, stderr=%q", args, rc, in.Len(), out.String(), diag.String())
		}
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal(files, err)
	}
}
