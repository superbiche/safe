package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runhistory"
	"github.com/superbiche/safe/internal/runprobe"
)

func nativeRun(args []string, out, stderr io.Writer) int {
	return run(append([]string{"run"}, args...), nil, out, stderr)
}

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
		{"host-allow", "follow", "--from"}, {"host-allow", "follow", "--from", ""}, {"host-allow", "follow", "--sign"}, {"host-allow", "follow", "extra"},
		{"host-allow", "import"}, {"host-allow", "import", ""}, {"host-allow", "import", "--dry-run"}, {"host-allow", "import", "file", "file"}, {"host-allow", "import", "file", "--yes"},
		{"host-allow", "export", "--sign", "--out"}, {"host-allow", "export", "--out", "dir"}, {"host-allow", "export", "extra"},
		{}, {"--no-init"}, {"host-allow", "add"}, {"host-allow", "rm"}, {"host-allow", "remove", "a", "b"}, {"host-allow", "list", "extra"},
		{"--runner-name", "bogus", "block"}, {"--runner-name", "npx", "block"},
		{"private-registry", "export", "--out", "dir"}, {"private-registry", "export", "--sign", "--out", ""},
		{"private-registry", "export", "--json"}, {"private-registry", "export", "--sign", "other"},
		{"private-registry", "follow", "--from"}, {"private-registry", "follow", "--sign"}, {"private-registry", "follow", "other"},
		{"host-allow", "follow-signer", "add"}, {"host-allow", "follow-signer", "rm", "key"}, {"host-allow", "follow-signer", "remove", "key", "extra"},
		{"private-registry", "list", "extra"}, {"private-registry", "list", "--json", "extra"},
		{"private-registry", "add"}, {"private-registry", "add", "--bad"}, {"private-registry", "rm"}, {"private-registry", "remove", "id", "x"}, {"private-registry", "forget-origin", "peer", "x"}, {"scripts-allow", "rm", "one", "two"}, {"block", "import"},
		{"--", "block"}, {"foo@1"},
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

func TestNativeStatus(t *testing.T) {
	home := t.TempDir()
	useRoots(t, home)
	old := collectRunProbes
	t.Cleanup(func() { collectRunProbes = old })
	var p runhistory.Probes
	var problem error
	collectRunProbes = func(r roots.Roots) (runhistory.Probes, error) {
		if r.Home != home {
			t.Fatal(r.Home)
		}
		return p, problem
	}
	var out, diag bytes.Buffer
	in := strings.NewReader("caller")
	rc := run([]string{"run", "--no-init", "status", "ignored"}, in, &out, &diag)
	if rc != 0 || in.Len() != 6 || !strings.Contains(diag.String(), "podman not available") ||
		!strings.HasPrefix(out.String(), "safe run "+runprobe.Version+"\n") || !strings.Contains(out.String(), "no review has run yet") {
		t.Fatal(rc, out.String(), diag.String())
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatalf("read-only startup changed home: %v %v", entries, err)
	}
	p.Podman = "podman fixture"
	p.Images = []runhistory.Image{{Name: "local", Present: true}}
	p.Runners = []runhistory.Runner{{Name: "npx", Source: "relative"}}
	body, _ := nativeList(t, 0, "status")
	if !strings.Contains(body, "[x] local") || !strings.Contains(body, "relative PATH") {
		t.Fatal(body)
	}
	if _, err := os.Stat(home + "/.config/safe/run/config.json"); err != nil {
		t.Fatal(err)
	}
	if rc := nativeRun([]string{"status"}, failedDiscoveryWriter{}, io.Discard); rc != 1 {
		t.Fatal(rc)
	}
	problem = errors.New("bad config")
	_, diagnostic := nativeList(t, 100, "status")
	if !strings.Contains(diagnostic, "cannot read runner configuration") {
		t.Fatal(diagnostic)
	}
}
