package reuse

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// tree writes files, whose names end with a slash for an empty directory.
func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(name, "/") {
			os.MkdirAll(path, 0o755)
		} else if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestInventoryDifference(t *testing.T) {
	lock := composerLock{Packages: []composerPackage{{Name: "a/a", Version: "1"}}, Dev: []composerPackage{{Name: "a/dev", Version: "2"}}}
	for _, test := range []struct{ installed, want string }{
		{`{"packages":[{"name":"a/a","version":"1"}],"dev":false}`, ""},
		{`{"packages":[{"name":"a/a","version":"1"}],"dev":true}`, "missing a/dev@2"},
		{`{"packages":[{"name":"a/a","version":"2"}],"dev":false}`, "missing a/a@1, not in the lockfile: a/a@2"},
		{`{"packages":[{"name":"a/dev","version":"2"},{"name":"a/a","version":"1"}],"dev":true}`, ""},
	} {
		var inv inventory
		if err := json.Unmarshal([]byte(test.installed), &inv); err != nil {
			t.Fatal(err)
		}
		if got := inv.difference(lock); got != test.want {
			t.Errorf("%s: %q, want %q", test.installed, got, test.want)
		}
	}
}

func TestCompareWithTheBaseline(t *testing.T) {
	dir := tree(t, map[string]string{"a/one": "1", "a/two": "2", "a/.temp/run": "x"})
	caches := []string{"a/.temp"}
	read := func() manifest {
		m, err := readManifest(dir, []string{"a"}, caches)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	first := read()
	if len(first.lines) != 2 {
		t.Fatalf("manifest = %q", first.lines)
	}
	lock, file := digest([]byte("lock")), t.TempDir()+"/base"
	record := func(m manifest) {
		os.WriteFile(file+".manifest", m.text(), 0o600)
		if err := writeJSON(file+".json", baseline{"source", lock, m.sum(), now(), len(m.lines)}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(m manifest, lock, want string) []string {
		t.Helper()
		state, _, lines := compare(file, m, lock, caches)
		if state != want {
			t.Errorf("state = %s, want %s", state, want)
		}
		return lines
	}
	check(first, lock, absent)
	record(first)
	os.WriteFile(dir+"/a/.temp/run", []byte("another run"), 0o644)
	check(read(), lock, matched)
	check(first, digest([]byte("other")), newLock)

	// A baseline of before the cache was left out.
	record(manifest{slices.Insert(slices.Clone(first.lines), 0, digest([]byte("x"))+"  ./a/.temp/run")})
	check(first, lock, matched)

	os.WriteFile(dir+"/a/two", []byte("changed"), 0o644)
	if files := differences(read(), check(read(), lock, changed)); files != "a/two" {
		t.Errorf("differences = %q", files)
	}
	os.WriteFile(file+".json", []byte(`{"lock_sha`), 0o600)
	check(first, lock, corrupt)
}

func TestAPartOfATreeIsNoManifest(t *testing.T) {
	dir := tree(t, map[string]string{"a/one": "1", "a/two\nlines": "2"})
	if _, err := readManifest(dir, []string{"a"}, nil); err == nil {
		t.Error("a file name with a line break was accepted")
	}
	if _, err := readManifest(dir, []string{"a/one", "absent"}, nil); err == nil {
		t.Error("an absent item was accepted")
	}
	if _, err := readManifest(dir, nil, nil); err == nil {
		t.Error("an empty list was accepted")
	}
}

func TestTheLockfileOfTheManagerThatInstalled(t *testing.T) {
	for _, test := range []struct{ state, want string }{
		{"none", "package-lock.json"},
		{"node_modules/.yarn-state.yml", "yarn.lock"},
		{"node_modules/.modules.yaml", "package-lock.json"},
		{"node_modules/.package-lock.json", "package-lock.json"},
	} {
		dir := tree(t, map[string]string{"package-lock.json": "", "yarn.lock": "", test.state: ""})
		if got := primaryLockfile(dir); got != test.want {
			t.Errorf("%q: %s, want %s", test.state, got, test.want)
		}
	}
}

func TestOnlyAnEmptyPlaceIsFree(t *testing.T) {
	dir := tree(t, map[string]string{"empty/": "", "full/file": "", "file": ""})
	os.Symlink(dir+"/empty", dir+"/link")
	for name, want := range map[string]bool{"absent": true, "empty": true, "full": false, "file": false, "link": false} {
		if free(dir+"/"+name) != want {
			t.Errorf("free(%s) = %v", name, !want)
		}
	}
}

// Files are read side by side. When several cannot be read, each is named, and
// no baseline is made of the others.
func TestFilesThatFailTogetherAreAllNamed(t *testing.T) {
	files := map[string]string{}
	var names []string
	for i := range 40 {
		name := "f" + strconv.Itoa(i)
		files[name] = "x"
		names = append(names, name)
	}
	dir := tree(t, files)
	gone := []string{"f0", "f17", "f39"}
	for _, name := range gone {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	_, err := hashAll(dir, names)
	if err == nil {
		t.Fatal("a baseline was made without some of the files")
	}
	for _, name := range gone {
		if !strings.Contains(err.Error(), dir+"/"+name+":") {
			t.Errorf("%s is not named: %v", name, err)
		}
	}
	if n := strings.Count(err.Error(), "\n") + 1; n != len(gone) {
		t.Errorf("%d causes for %d files: %v", n, len(gone), err)
	}
}

// A link of vendor/ is judged by where it leads once vendor/ is in the target,
// whatever other links are on its way.
func TestVendorLinks(t *testing.T) {
	const lock = `{"packages":[{"name":"acme/local","version":"1.0"},{"name":"foo/bar","version":"1.0"}]}`
	const local = `{"name":"acme/local"}`
	source := tree(t, map[string]string{
		"composer.lock": lock, "packages/local/composer.json": local, "vendor/acme/": "", "vendor/foo/bar/code.php": "", "vendor/autoload.php": "", "vendor/composer/autoload_real.php": "",
		"vendor/composer/installed.json": `{"packages":[{"name":"acme/local","version":"1.0","install-path":"../acme/local"},{"name":"foo/bar","version":"1.0","install-path":"../foo/bar"}]}`,
	})
	target := tree(t, map[string]string{"composer.lock": lock, "packages/local/composer.json": local, "packages/local/deep/": ""})
	outside := tree(t, map[string]string{"bar/code.php": ""})
	link := func(text, path string) {
		t.Helper()
		if err := errors.Join(os.RemoveAll(path), os.Symlink(text, path)); err != nil {
			t.Fatal(err)
		}
	}
	p := &project{ecosystem: "composer", source: source, target: target}
	check := func(want string) {
		t.Helper()
		if got := p.vendorProblem(source + "/vendor"); got != want {
			t.Errorf("%q, not %q", got, want)
		}
	}
	link("../../packages/local", source+"/vendor/acme/local")
	link("../../acme/local/composer.json", source+"/vendor/foo/bar/fine")
	check("")
	link(outside, target+"/packages/local/out")
	link("../../acme/local/out", source+"/vendor/foo/bar/steal")
	check("symlink vendor/foo/bar/steal -> ../../acme/local/out leads outside the project through another link")
	link("../../acme/local/deep/../../..", source+"/vendor/foo/bar/steal")
	check("symlink vendor/foo/bar/steal -> ../../acme/local/deep/../../.. leads outside the project through another link")
	if err := errors.Join(os.MkdirAll(source+"/packages/local/build", 0o755), os.MkdirAll(source+"/vendor/foo/bar/a/b/c/d", 0o755)); err != nil {
		t.Fatal(err)
	}
	link("../../../../../../acme/local", source+"/vendor/foo/bar/a/b/c/d/ws")
	link("a/b/c/d/ws/build/../../../..", source+"/vendor/foo/bar/steal")
	check("symlink vendor/foo/bar/steal -> a/b/c/d/ws/build/../../../.. leads outside the project through another link")
	os.Remove(source + "/vendor/foo/bar/steal")
	link(outside, source+"/vendor/foo")
	check("package directory ../foo/bar is reached through a link")
}
