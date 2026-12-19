package main

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/roots"
)

func TestNativeLink(t *testing.T) {
	home := t.TempDir()
	r := roots.Roots{Config: home + "/config", Data: home + "/data", Bin: home, Home: home, Source: "record"}
	previous := loadRoots
	loadRoots = func() (roots.Roots, error) { return r, nil }
	t.Cleanup(func() { loadRoots = previous })
	t.Setenv("PATH", home)
	for _, p := range []string{"safe-run", "npx"} {
		if err := os.WriteFile(home+"/"+p, []byte(p), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{{"run", "link", "--bad"}, {"run-link", "link", "extra"}, {"run-link", "bad"}} {
		if rc := run(args, nil, io.Discard, io.Discard); rc != 2 {
			t.Fatal(args, rc)
		}
	}
	for _, tc := range []struct {
		cmd   string
		rc    int
		frame string
	}{
		{"run --no-init link", 1, ""},
		{"run-link link", 0, "run-link/1\x00link\x001\x00end\x00"},
		{"run link --force --force", 0, ""},
		{"run-link unlink", 0, "run-link/1\x00unlink\x000\x00end\x00"},
		{"run-link link-force", 0, "run-link/1\x00link-force\x000\x00end\x00"},
		{"run --no-init unlink ignored", 0, ""},
	} {
		var body, diag bytes.Buffer
		input := strings.NewReader("caller")
		rc := run(strings.Fields(tc.cmd), input, &body, &diag)
		if rc != tc.rc || body.String() != tc.frame || diag.Len() == 0 || input.Len() != 6 {
			t.Fatalf("%s: %d %q %q", tc.cmd, rc, body.String(), diag.String())
		}
	}
	if b, err := os.ReadFile(home + "/npx"); err != nil || string(b) != "npx" {
		t.Fatal(err, string(b))
	}
}
