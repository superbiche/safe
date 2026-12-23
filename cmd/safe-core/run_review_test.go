package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativeReview(t *testing.T) {
	home := t.TempDir()
	useRoots(t, home)
	t.Setenv("PATH", "/missing")
	args := []string{"host-allow", "review", "--no-audit"}
	nativeList(t, 1, "host-allow", "review", "--bad")
	nativeList(t, 0, args...)
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatal(entries, err)
	}
	config := home + "/.config/safe"
	if err := os.MkdirAll(config+"/run", 0700); err != nil {
		t.Fatal(err)
	}
	path := config + "/run/host-allow.json"
	if err := os.WriteFile(path, []byte(`{"packages":{"demo":{"version":"1"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	var out, diag strings.Builder
	check := func(want int) {
		out.Reset()
		diag.Reset()
		rc := nativeRun([]string{"--no-init", "host-allow", "review", "--no-audit", "--digest", "--json", "--json"}, &out, &diag)
		if rc != want || (want == 0) != strings.Contains(diag.String(), "nothing actionable") {
			t.Fatal(rc, diag.String())
		}
	}
	check(0)
	saved := config + "/audit/host-allow-digest.json"
	before, err := os.ReadFile(saved)
	if err != nil || string(before) != out.String() || !strings.Contains(out.String(), `"unaudited": 1`) {
		t.Fatal(out.String(), err)
	}
	md := config + "/audit/host-allow-digest.md"
	if err := os.Remove(md); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(md, 0700); err != nil {
		t.Fatal(err)
	}
	check(1)
	if staged, err := filepath.Glob(config + "/audit/.safe-publish.*"); err != nil || len(staged) != 0 {
		t.Fatalf("staging residue: %v, %v", staged, err)
	}
	if !strings.Contains(out.String(), "demo") || !strings.Contains(diag.String(), "cannot publish") {
		t.Fatal(out.String(), diag.String())
	}
	if err := os.WriteFile(path, []byte("malformed"), 0600); err != nil {
		t.Fatal(err)
	}
	check(1)
	after, err := os.ReadFile(saved)
	if err != nil || string(before) != string(after) || out.Len() != 0 {
		t.Fatal(err, out.String())
	}
}
