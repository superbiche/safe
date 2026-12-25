package main

import (
	"bytes"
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
	for _, tc := range []struct {
		words string
		rc    int
	}{
		{"--no-init link", 1},
		{"link --bad", 1},
		{"link --force --force", 0},
		{"unlink", 0},
		{"--no-init link --force", 0},
		{"--no-init unlink ignored", 0},
	} {
		var body, diag bytes.Buffer
		input := strings.NewReader("caller")
		rc := startRunner("safe-run", os.Environ(), strings.Fields(tc.words), input, &body, &diag)
		if rc != tc.rc || body.Len() != 0 || diag.Len() == 0 || input.Len() != 6 {
			t.Fatalf("%s: %d %q %q", tc.words, rc, body.String(), diag.String())
		}
	}
	if b, err := os.ReadFile(home + "/npx"); err != nil || string(b) != "npx" {
		t.Fatal(err, string(b))
	}
}
