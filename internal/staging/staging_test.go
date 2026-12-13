package staging

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func file(t *testing.T, name, data string) string {
	t.Helper()
	check(t, os.MkdirAll(filepath.Dir(name), 0700))
	check(t, os.WriteFile(name, []byte(data), 0755))
	return name
}

func contents(t *testing.T, name, want string) {
	t.Helper()
	b, err := os.ReadFile(name)
	check(t, err)
	if string(b) != want {
		t.Fatalf("%q: got %q, want %q", name, b, want)
	}
}

func empty(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	check(t, err)
	if len(entries) != 0 {
		t.Fatalf("partial files in %q: %v", dir, entries)
	}
}

func TestLocalSelected(t *testing.T) {
	src, dest := t.TempDir(), t.TempDir()+"/stage"
	name := "-nested\n[*]/\xff\tspace |\n"
	data := "x\x00y"
	f := file(t, src+"/"+name, data)
	stamp := time.Unix(1600000000, 0)
	check(t, os.Chtimes(f, stamp, stamp))
	file(t, src+"/ignored/extra", "hidden")
	root := file(t, src+"/package.json", "{}")
	check(t, Local(src+"/", dest, []string{f, root}, nil))
	contents(t, dest+"/"+name, data)
	contents(t, dest+"/package.json", "{}")
	if _, err := os.Stat(dest + "/ignored"); !os.IsNotExist(err) {
		t.Fatal("included unselected files")
	}
	info, err := os.Stat(dest + "/" + name)
	check(t, err)
	if info.Mode().Perm() != 0700 || !info.ModTime().Equal(stamp) {
		t.Fatalf("metadata: %v", info)
	}
	check(t, os.WriteFile(f, nil, 0600))
	contents(t, dest+"/"+name, data)
	if Local(src, dest, nil, nil) == nil {
		t.Fatal("overwrote a stage")
	}
	contents(t, dest+"/"+name, data)
	check(t, Local(src, dest+"-empty", nil, nil))
	empty(t, dest+"-empty")
}

func TestLocalFiltered(t *testing.T) {
	src, tmp, dest := t.TempDir(), t.TempDir(), t.TempDir()+"/stage"
	prefix := "/dir\n[x]/"
	// An unreadable original must never be opened. Also include a replacement
	// for a file absent from discovery, as npm sees locks by basename.
	manifest := src + prefix + "package.json"
	check(t, os.MkdirAll(filepath.Dir(manifest), 0700))
	check(t, syscall.Mkfifo(manifest, 0600))
	repl := map[string]string{}
	for _, name := range []string{"package.json", "package-lock.json", "npm-shrinkwrap.json"} {
		repl[src+prefix+name] = file(t, tmp+"/"+name, "filtered "+name)
	}
	check(t, Local(src, dest, []string{manifest}, repl))
	for name := range repl {
		base := filepath.Base(name)
		contents(t, dest+prefix+base, "filtered "+base)
	}
}

func TestLocalFailureDiscardsEntireTree(t *testing.T) {
	src, parent := t.TempDir(), t.TempDir()
	first := file(t, src+"/first", "first")
	file(t, src+"/dir/f", "data")
	check(t, os.Symlink("dir", src+"/linked"))
	check(t, os.Symlink("first", src+"/alias"))
	check(t, syscall.Mkfifo(src+"/pipe", 0600))
	for _, name := range []string{"missing", "dir", "first", "dir/../first", "../file", "dir//f", "linked/f", "alias", "pipe", "."} {
		if Local(src, parent+"/tree", []string{first, src + "/" + name}, nil) == nil {
			t.Errorf("accepted %q", name)
		}
		empty(t, parent)
	}
	for _, repl := range []map[string]string{
		{src + "/package.json": src + "/missing/package.json"},
		{src + "/package.json": first},
		{src + "/dir/f": src + "/dir/f"},
		{parent + "/package.json": file(t, src+"/package.json", "test")},
	} {
		if Local(src, parent+"/tree", []string{first}, repl) == nil {
			t.Fatalf("accepted %v", repl)
		}
		empty(t, parent)
	}
}
