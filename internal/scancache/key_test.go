package scancache

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func inputs(t *testing.T, root string) Inputs {
	t.Helper()
	in := Inputs{Root: root, Roots: []string{root}, Tools: map[string]string{}}
	for _, name := range tools {
		in.Tools[name] = ""
	}
	return in
}

func write(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func bind(t *testing.T, req Request, in Inputs) Binding {
	t.Helper()
	b, err := req.Bind(in)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestKeyAndStaging(t *testing.T) {
	req := Request{"host", "/project"}
	in := inputs(t, t.TempDir())
	file := filepath.Join(in.Root, "package.json")
	write(t, file, "{}")
	in.Files = []string{file, file}
	first := bind(t, req, in)
	material := "host\n/project\ndeps\n"
	for _, name := range strings.Fields("osv-scanner syft grype npm composer cargo-audit govulncheck pip-audit") {
		material += name + "\t<absent>\n"
	}
	material += fmt.Sprintf("%x  f  package.json\n", sha256.Sum256([]byte("{}")))
	if first.Key != fmt.Sprintf("%x", sha256.Sum256([]byte(material))) {
		t.Fatal(first)
	}
	second := inputs(t, t.TempDir())
	write(t, filepath.Join(second.Root, "package.json"), "{}")
	other := bind(t, req, second)
	if other.Key != first.Key || other.Paths == first.Paths {
		t.Fatal(other, first)
	}
	for _, different := range []Request{{"other", "/project"}, {"host", "/elsewhere"}} {
		if bind(t, different, in).Key == first.Key {
			t.Fatal(different)
		}
	}
	for _, name := range []string{"package-lock.json", ".safe-audit", ".npmrc", "setup.cfg", "setup.py", "requirements.lock", "go.sum", "bun.lockb", "composer.lock", "Cargo.toml", "pom.xml"} {
		path := filepath.Join(in.Root, name)
		write(t, path, "data")
		b := bind(t, req, in)
		if b.Key == first.Key || b.Paths == first.Paths {
			t.Fatal(name)
		}
		write(t, path, "diff")
		if bind(t, req, in).Key == b.Key {
			t.Fatal("unobserved change", name)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if bind(t, req, in) != first {
			t.Fatal("removal did not restore original inputs", name)
		}
	}
	in.NotEntered = []string{in.Root + "/mnt/drive"}
	if bind(t, req, in).Key == first.Key {
		t.Fatal("a mount that came keeps the report that does not name it")
	}
	in.NotEntered = nil
	otherFile := filepath.Join(in.Root, "custom requirements.txt")
	write(t, otherFile, "extra")
	in.Files = append(in.Files, otherFile)
	if bind(t, req, in).Key == first.Key {
		t.Fatal("missing explicit evidence")
	}
}

func TestLinksAndTools(t *testing.T) {
	req := Request{"host", "."}
	in := inputs(t, t.TempDir())
	path := filepath.Join(in.Root, "package-lock.json")
	write(t, path, "old")
	prev := bind(t, req, in)
	changed := func(reason string) {
		t.Helper()
		b := bind(t, req, in)
		if b.Key == prev.Key {
			t.Fatal(reason)
		}
		prev = b
	}
	target := filepath.Join(in.Root, "target")
	if err := os.Rename(path, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	changed("file kind")
	write(t, target, "new")
	changed("link contents")
	tool := filepath.Join(in.Root, "mock")
	write(t, tool, "v1")
	in.Tools["npm"] = tool
	changed("scanner added")
	when := time.Unix(42, 0)
	if err := os.Chtimes(tool, when, when); err != nil {
		t.Fatal(err)
	}
	changed("scanner mtime")
	write(t, tool, "other")
	if err := os.Chtimes(tool, when, when); err != nil {
		t.Fatal(err)
	}
	changed("scanner size")
	in.Tools["npm"] = ""
	changed("scanner removed")
}

func TestPrivateEvidence(t *testing.T) {
	in := inputs(t, t.TempDir())
	req := Request{"host", "."}
	orig := filepath.Join(in.Root, "package-lock.json")
	stage := t.TempDir()
	filtered := filepath.Join(stage, "package-lock.json")
	manifest := filepath.Join(in.Root, "package.json")
	stagedManifest := filepath.Join(stage, "package.json")
	for _, file := range []string{orig, manifest, filtered, stagedManifest} {
		write(t, file, "{}")
	}
	root, err := filepath.EvalSymlinks(in.Root)
	if err != nil {
		t.Fatal(err)
	}
	plain := bind(t, req, in)
	in.Filter = &Filter{true, true, 1, map[string]string{filepath.Join(root, "package-lock.json"): filtered}, map[string]string{root: stage}, nil}
	prev := bind(t, req, in)
	if prev.Key == plain.Key {
		t.Fatal("filter flag ignored")
	}
	for _, file := range []string{orig, manifest, filtered, stagedManifest} {
		write(t, file, "changed")
		b := bind(t, req, in)
		if prev.Key == b.Key {
			t.Fatal(file)
		}
		prev = b
	}
	in.Filter.Omitted++
	if bind(t, req, in).Key == prev.Key {
		t.Fatal("omission count ignored")
	}
}

func TestUnhashableEvidence(t *testing.T) {
	in := inputs(t, t.TempDir())
	req := Request{"host", "."}
	fifo := filepath.Join(in.Root, "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	for _, files := range [][]string{nil, {in.Root}, {fifo}, {fifo + ".missing"}, {fifo + "\nname"}} {
		in.Files = files
		if _, err := req.Bind(in); err == nil {
			t.Fatal("unexpected key", files)
		}
	}
}

func TestFilteredLockfileLinkUsesBothCopies(t *testing.T) {
	in := inputs(t, t.TempDir())
	root, err := filepath.EvalSymlinks(in.Root)
	if err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(root, "package-lock.json")
	target := filepath.Join(root, "stored.json")
	filtered := filepath.Join(t.TempDir(), "package-lock.json")
	write(t, target, "original")
	write(t, filtered, "first")
	if err := os.Symlink(target, lock); err != nil {
		t.Fatal(err)
	}
	in.Filter = &Filter{HasNamespace: true, Filtered: true, Omitted: 1, Locks: map[string]string{lock: filtered}}
	req := Request{"host", "."}
	before := bind(t, req, in)
	write(t, filtered, "second")
	after := bind(t, req, in)
	if before.Key == after.Key {
		t.Fatal("changing the filtered copy of a linked lockfile did not invalidate its entry")
	}
	write(t, target, "changed")
	if bind(t, req, in).Key == after.Key {
		t.Fatal("changing the link target did not invalidate its entry")
	}
}
