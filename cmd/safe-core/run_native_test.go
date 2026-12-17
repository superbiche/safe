package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/roots"
)

func nativeList(t *testing.T, want int, args ...string) (string, string) {
	t.Helper()
	var out, diag bytes.Buffer
	in := strings.NewReader("caller")
	rc := run(append([]string{"run"}, args...), in, &out, &diag)
	if rc != want || in.Len() != 6 || (rc == 0) != (out.Len() > 0) || (rc == 0) != (diag.Len() == 0) {
		t.Fatalf("%q: rc=%d stdout=%q stderr=%q stdin left=%d", args, rc, out.String(), diag.String(), in.Len())
	}
	return out.String(), diag.String()
}

func TestNativeListUsage(t *testing.T) {
	old := loadRoots
	t.Cleanup(func() { loadRoots = old })
	loadRoots = func() (roots.Roots, error) {
		t.Fatal("looked up roots for an unsupported operation")
		return roots.Roots{}, nil
	}
	nativeList(t, 0, "--help")
	for _, a := range [][]string{
		{}, {"--no-init"}, {"host-allow", "add"}, {"host-allow", "list", "extra"},
		{"--runner-name", "bogus", "block"}, {"--runner-name", "npx", "block"},
		{"private-registry", "list"}, {"one-shot-project", "remove"}, {"block", "import"},
		{"audit"}, {"status"}, {"--", "block"}, {"foo@1"},
	} {
		nativeList(t, 2, a...)
	}
	loadRoots = func() (roots.Roots, error) { return roots.Roots{}, errors.New("bad record") }
	nativeList(t, 100, "block")
}

func TestNativeLists(t *testing.T) {
	home := t.TempDir()
	useRoots(t, home)
	dir := home + "/.config/safe/run"
	nativeList(t, 2, "--no-init", "block")
	for _, kind := range []string{"host-allow", "scripts-allow", "one-shot-project"} {
		nativeList(t, 0, "--no-init", kind)
	}
	nativeList(t, 0, "one-shot-project", "ls")
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatalf("read-only startup changed home: %v %v", entries, err)
	}
	nativeList(t, 0, "block")
	for kind, file := range map[string]string{"block": "blocked", "host-allow": "host-allow", "scripts-allow": "scripts-allow"} {
		path := dir + "/" + file + ".json"
		if _, err := os.Stat(path); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(`{"packages":{"z":{"version":"1"},"a":{"version":"2"}}}`), 0600); err != nil {
			t.Fatal(err)
		}
		want, _ := nativeList(t, 0, kind)
		if !strings.HasPrefix(want, "PACKAGE ") || !strings.Contains(want, "\nz") || strings.Index(want, "\nz") >= strings.Index(want, "\na") {
			t.Fatal(want)
		}
		for _, sub := range []string{"", "list", "ls"} {
			if got, _ := nativeList(t, 0, "--no-init", kind, sub); got != want {
				t.Fatal(got)
			}
		}
		if err := os.WriteFile(path, []byte(`{"packages":{"z":{},"z":{}}}`), 0600); err != nil {
			t.Fatal(err)
		}
		_, diag := nativeList(t, 1, kind)
		if !strings.Contains(diag, path) {
			t.Fatal(diag)
		}
	}
	if rc := nativeRun([]string{"one-shot-project"}, failedDiscoveryWriter{}, io.Discard); rc != 1 {
		t.Fatal(rc)
	}
	if err := os.WriteFile(dir+"/one-shot-projects.json", []byte(`{"a\u0000b\nc\r":1,"a\u0000b\nc\r":2}`), 0600); err != nil {
		t.Fatal(err)
	}
	_, diag := nativeList(t, 3, "one-shot-project")
	if !strings.Contains(diag, "cannot be trusted") || !strings.Contains(diag, `a\u0000b\nc\r`) || strings.ContainsAny(diag, "\x00\r") {
		t.Fatal(diag)
	}
	if err := os.Remove(dir + "/blocked.json"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir+"/blocked.json", 0700); err != nil {
		t.Fatal(err)
	}
	_, diag = nativeList(t, 1, "block")
	if !strings.Contains(diag, "cannot initialize") {
		t.Fatal(diag)
	}
}
