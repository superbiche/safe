package dispatch

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/callerenv"
)

// upstream is a repository of two commits, with what a hostile one can hold: a
// link to a file outside it, and a program.
func upstream(t *testing.T) (url, first string) {
	t.Helper()
	dir := t.TempDir() + "/geary.git"
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("/usr/bin/git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.org", "-c", "commit.gpgSign=false"}, args...)...)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_COMMITTER_DATE=2026-10-23T12:00:00Z", "GIT_AUTHOR_DATE=2026-10-23T12:00:00Z"}
		raw, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %q: %v\n%s", args, err, raw)
		}
		return strings.TrimSpace(string(raw))
	}
	write := func(name, text string, mode os.FileMode) {
		if err := os.MkdirAll(filepath.Dir(dir+"/"+name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dir+"/"+name, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	write("COPYING", "GNU LESSER GENERAL PUBLIC LICENSE\nVersion 2.1, February 1999\n... the GNU GENERAL PUBLIC LICENSE ...\n", 0o644)
	write("src/run.sh", "#!/bin/sh\necho ran\n", 0o755)
	if err := os.Symlink("/etc/passwd", dir+"/src/outside"); err != nil {
		t.Fatal(err)
	}
	git("init", "--quiet", "--initial-branch=main")
	git("add", ".")
	git("commit", "--quiet", "-m", "one")
	first = git("rev-parse", "HEAD")
	write("second", "", 0o644)
	git("add", ".")
	git("commit", "--quiet", "-m", "two")
	return "file://" + dir, first
}

func TestRef(t *testing.T) {
	url, first := upstream(t)
	run := func(r references, want int, args ...string) {
		t.Helper()
		if code := r.run(args); code != want {
			t.Fatalf("%q: %d, want %d", args, code, want)
		}
	}
	fresh := func(t *testing.T) (r references, stdout, stderr func() string) {
		h, stdout, stderr := testHost(t)
		r = references{h, context.Background(), h.Roots.Data + "/references", "file"}
		t.Cleanup(func() { removeReadOnly(r.dir) }) // the test cannot remove a read-only tree itself
		return r, stdout, stderr
	}

	t.Run("a clone is one commit, read-only, with its line", func(t *testing.T) {
		r, stdout, _ := fresh(t)
		run(r, 0, "add", url, "--for", "encre", "--why", "how it replays | its queue")
		home := r.dir + "/encre/geary"
		if out := stdout(); !strings.HasSuffix(out, "\n"+home+"\n") || !strings.Contains(out, "(2026-10-23), licence: LGPL-2.1 (reference only)") {
			t.Errorf("said %q", out)
		}
		for name, mode := range map[string]os.FileMode{"": 0o555 | os.ModeDir, "src": 0o555 | os.ModeDir, "src/run.sh": 0o444, "src/outside": 0o444, "second": 0o444} {
			if info, err := os.Lstat(home + "/" + name); err != nil || info.Mode() != mode {
				t.Errorf("%s: %v %v, want %v", name, info, err, mode)
			}
		}
		// The link is its text: reading it reads nothing outside the clone.
		if raw, _ := os.ReadFile(home + "/src/outside"); string(raw) != "/etc/passwd" {
			t.Errorf("the link reads %q", raw)
		}
		if raw, _ := r.git(home, "rev-list", "--count", "HEAD").Output(); strings.TrimSpace(string(raw)) != "1" {
			t.Errorf("%q commits", raw)
		}
		if row := r.row("encre", "geary"); len(row) != 5 || row[1] != url || !strings.HasPrefix(row[4], "how it replays | its queue (first use 20") {
			t.Errorf("the line is %q", row)
		}
		if left, _ := filepath.Glob(r.dir + "/encre/.clone-*"); left != nil {
			t.Errorf("left %q", left)
		}

		// Asked again, it answers with the place. Another commit is another clone.
		run(r, 0, "add", url, "--for", "encre", "--why", "again")
		run(r, 1, "add", url, "--for", "encre", "--why", "again", "--at", first)
		run(r, 0, "add", url, "--for", "encre", "--why", "the first one", "--at", first, "--name", "geary-1")
		if _, err := os.Lstat(r.dir + "/encre/geary-1/second"); err == nil {
			t.Error("--at took another commit")
		}
		run(r, 0, "list")
		if out := stdout(); !strings.Contains(out, "encre/geary  ") || !strings.Contains(out, "encre/geary-1  "+first[:12]) {
			t.Errorf("listed %q", out)
		}

		run(r, 0, "remove", "encre/geary")
		if _, err := os.Lstat(home); err == nil || r.row("encre", "geary") != nil || r.row("encre", "geary-1") == nil {
			t.Error("remove took the wrong clone, or not all of it")
		}
		run(r, 1, "remove", "encre/geary")
	})

	t.Run("a manifest people wrote keeps their text", func(t *testing.T) {
		r, _, _ := fresh(t)
		const before = "# Corpus\n\n| Dir | Upstream | Commit (date) | Licence | Good for |\n|---|---|---|---|---|\n| old | https://e.org/old.git | abc (2026-01-01) | MIT | x |\n"
		const after = "\nFirst use: ticket 696.\n\n## Not cloned\n- | nothing |\n"
		if err := os.MkdirAll(r.dir+"/encre", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(r.manifest("encre"), []byte(before+after), 0o644); err != nil {
			t.Fatal(err)
		}
		run(r, 0, "add", url, "--for=encre", "--why=y")
		raw, _ := os.ReadFile(r.manifest("encre"))
		if text := string(raw); !strings.HasPrefix(text, before+"| geary | ") || !strings.HasSuffix(text, " |\n"+after) {
			t.Errorf("the manifest is now\n%s", text)
		}
		run(r, 0, "remove", "encre/geary")
		if raw, _ := os.ReadFile(r.manifest("encre")); string(raw) != before+after {
			t.Errorf("after the removal\n%s", raw)
		}
		// What is there without a line is somebody's: it stays.
		if err := os.Mkdir(r.dir+"/encre/geary", 0o755); err != nil {
			t.Fatal(err)
		}
		run(r, 1, "add", url, "--for", "encre", "--why", "y")
		run(r, 1, "remove", "encre/geary")
	})

	t.Run("a refused line and a failed clone leave nothing", func(t *testing.T) {
		r, _, stderr := fresh(t)
		for _, args := range [][]string{
			{"add", url, "--for", "encre"},
			{"add", url, "--for", "../x", "--why", "y"},
			{"add", url, "--for", "encre", "--why", "y", "--name", ".."},
			{"add", url, "--for", "encre", "--why", "y", "--at", "--upload-pack=x"},
			{"add", url, "--for", "encre", "--why", "y", "--at", "nowhere"},
			{"add", "https://e.org/a.git", "--for", "encre", "--why", "y"},
			{"add", "ext::sh -c x", "--for", "encre", "--why", "y"},
			{"add", "file://me:secret@host/a.git", "--for", "encre", "--why", "y"},
			{"add", url, "--for", "encre", "--why", "y", "--force"},
			{"remove", "encre/../../x"},
			{"drop"},
		} {
			run(r, 1, args...)
		}
		if strings.Contains(stderr(), "secret") {
			t.Error("a password was printed")
		}
		left, _ := filepath.Glob(r.dir + "/*/*")
		if hidden, _ := filepath.Glob(r.dir + "/*/.*"); len(left)+len(hidden) > 0 {
			t.Errorf("left %q %q", left, hidden)
		}
	})
}

func TestRefDirectory(t *testing.T) {
	h, stdout, _ := testHost(t)
	h.Caller = callerenv.Capture(nil)
	config := func(text string) {
		if err := os.WriteFile(h.Roots.Config+"/run/config.json", []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dir := h.Roots.Home + "/corpus/encre"
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/MANIFEST.md", []byte(manifestTable+"| geary | u | c | l | w |\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	config(`{"references":{"dir":"~/corpus"}}`)
	if code := Ref(h, []string{"list"}); code != 0 || !strings.Contains(stdout(), "encre/geary  c  l  [missing]") {
		t.Errorf("%d %q", code, stdout())
	}
	config(`{"references":{"dir":"corpus"}}`)
	if code := Ref(h, []string{"list"}); code != 1 {
		t.Errorf("a relative directory: %d", code)
	}
}

func TestLicenceOf(t *testing.T) {
	for text, want := range map[string]string{
		"MIT License\n\nPermission is hereby granted, free\nof charge, to any person":                                                     "MIT",
		"                    GNU AFFERO GENERAL PUBLIC LICENSE\n   Version 3, 19 November 2007\n ... GNU GENERAL PUBLIC LICENSE":          "AGPL-3 (reference only)",
		"GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n" + strings.Repeat("x ", 400) + "use the GNU LESSER GENERAL PUBLIC LICENSE": "GPL-3 (reference only)",
		"Apache License\nVersion 2.0, January 2004":                                                                                       "Apache-2.0",
		"Mozilla Public License Version 2.0":                                                                                              "MPL-2.0",
		"Redistribution and use in source and binary forms, with or without\n ... Neither the name of the copyright holder":               "BSD-3-Clause",
		"Redistribution and use in source and binary forms, with or without modification":                                                 "BSD-2-Clause",
		"All rights reserved.": "unknown, read LICENSE.txt",
	} {
		dir := t.TempDir()
		if err := os.WriteFile(dir+"/LICENSE.txt", []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := licenceOf(dir); got != want {
			t.Errorf("%.40q: %s, want %s", text, got, want)
		}
	}
	if got := licenceOf(t.TempDir()); got != "none found" {
		t.Error(got)
	}
}
