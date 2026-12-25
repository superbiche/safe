package discovery

import (
	"os"
	"path/filepath"

	"slices"
	"strings"
	"testing"
)

func put(t *testing.T, root, path, contents string) {
	t.Helper()
	full := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
}

func inventory(t *testing.T, base string, o Options) Inventory {
	t.Helper()
	v, err := Discover(base, o)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func check(t *testing.T, base string, paths []string, want ...string) {
	t.Helper()
	got := slices.Clone(paths)
	if base != "" {
		for i, s := range got {
			rel, err := filepath.Rel(base, s)
			if err != nil {
				t.Fatal(err)
			}
			got[i] = rel
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestFilesAndRoots(t *testing.T) {
	base := t.TempDir()
	lf := strings.Fields("package-lock.json npm-shrinkwrap.json pnpm-lock.yaml yarn.lock bun.lock bun.lockb uv.lock poetry.lock Pipfile.lock composer.lock Cargo.lock go.sum pom.xml gradle.lockfile")
	all := append(slices.Clone(lf), strings.Fields("package.json pyproject.toml requirements.txt requirements-dev.txt requirements_more.txt composer.json Cargo.toml go.mod build.gradle build.gradle.kts .safe-audit")...)
	for _, name := range all {
		put(t, base, name, "")
	}
	for _, other := range []string{"package.json.bak", "README.md", "requirements.lock", ".npmrc", "example.js", "other.lock"} {
		put(t, base, other, "")
	}
	v := inventory(t, base, Options{})
	check(t, base, v.Manifests, all...)
	check(t, base, v.Lockfiles, lf...)
	check(t, base, v.Roots, ".")
	check(t, base, v.Sources)
}

func TestSourceScopeAndFallback(t *testing.T) {
	base := t.TempDir()
	for _, file := range []string{"outside.js", "lib/Makefile", "other/npm-shrinkwrap.json", "lib/nested/file.ts", "lib/package.json", "lib/ignored.bin", "lib/.npmrc", "lib/one\ntwo.rs"} {
		put(t, base, file, "")
	}
	for name := range derived {
		put(t, base, "lib/"+name+"/package-lock.json", "")
	}
	for _, target := range []string{"lib", "lib/package.json"} {
		if err := os.Symlink(filepath.Join(base, target), filepath.Join(base, filepath.Base(target)+"-alias")); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("package.json", filepath.Join(base, "lib/yarn.lock")); err != nil {
		t.Fatal(err)
	}
	v := inventory(t, base, Options{Source: true, Fallback: true})
	check(t, base, v.Roots, "lib")
	check(t, base, v.Lockfiles, "other/npm-shrinkwrap.json")
	check(t, base, v.Sources, "lib/Makefile", "lib/nested/file.ts", "lib/package.json", "lib/.npmrc", "lib/one\ntwo.rs")
	other := filepath.Join(base, "other")
	v = inventory(t, other, Options{Source: true})
	check(t, other, v.Roots)
	check(t, other, v.Sources)
	v = inventory(t, other, Options{Source: true, Fallback: true})
	check(t, other, v.Roots, ".")
	check(t, other, v.Sources, "npm-shrinkwrap.json")
}

// The first-party inventory applies the prunes and ignores of a source scan
// and none of its name or project rules.
func TestFirstPartyFiles(t *testing.T) {
	base := t.TempDir()
	for _, file := range []string{".git/HEAD", "deploy", "bin/run", "blob.bin", "app/package.json", "app/a.ts", "app/skip/x", "skip/x", "vendor/v/a.sh", "app/node_modules/n/a.js", "clone/.git/HEAD", "clone/a.sh", "wt/a.sh", "sub/a.sh"} {
		put(t, base, file, "")
	}
	put(t, base, ".safe-audit", "ignore:\n- skip")
	put(t, base, "wt/.git", "gitdir: /some/.git/worktrees/wt\n")
	put(t, base, "sub/.git", "gitdir: ../.git/modules/sub\n")
	put(t, base, ".git/modules/sub/config", "[core]\n\tworktree = ../../../sub\n")
	if err := os.Symlink("deploy", filepath.Join(base, "alias")); err != nil {
		t.Fatal(err)
	}
	v := inventory(t, base, Options{FirstParty: true})
	check(t, base, v.Sources, ".safe-audit", "deploy", "bin/run", "blob.bin", "app/package.json", "app/a.ts", "sub/a.sh")
	check(t, base, v.Nested, "clone", "wt")
	plain := inventory(t, base, Options{})
	if !slices.Equal(v.Roots, plain.Roots) || !slices.Equal(v.Manifests, plain.Manifests) || !slices.Equal(v.Excludes, plain.Excludes) {
		t.Fatal("the file list changed the rest of the inventory")
	}
}

func TestAncestryAcrossMachineAndProject(t *testing.T) {
	base := t.TempDir()
	for _, repo := range []string{"a", "b", "a/clone[1]", "a/brace{a,b}", "a/linked", "a/sub", "a/sub/nested", "a/vendor/installed", "a/ignored/clone"} {
		put(t, base, repo+"/package-lock.json", "")
		switch repo {
		case "a/sub":
			put(t, base, repo+"/.git", "gitdir: ../.git/modules/sub\n")
			put(t, base, "a/.git/modules/sub/config", "[core]\n\tworktree = ../../../sub\n")
		case "a/linked":
			put(t, base, repo+"/.git", "gitdir: /some/.git/worktrees/fix\n")
		default:
			put(t, base, repo+"/.git/HEAD", "")
		}
	}
	put(t, base, "a/clone1/go.sum", "")
	put(t, base, "a/bracea/go.sum", "")
	put(t, base, "a/linked/.safe-audit", "ignore:\n- leak")
	v := inventory(t, base+"/", Options{Source: true})
	check(t, base, v.Nested, "a/linked", "a/clone[1]", "a/brace{a,b}", "a/sub/nested", "a/ignored/clone")
	check(t, base, v.Lockfiles, "a/package-lock.json", "b/package-lock.json", "a/sub/package-lock.json", "a/clone1/go.sum", "a/bracea/go.sum")
	check(t, base, v.Sources, vRelative(t, base, v.Lockfiles)...)
	check(t, "", v.Excludes, `./a/clone\[1\]`, `./a/clone\[1\]/**`, `./a/brace\{a,b\}`, `./a/brace\{a,b\}/**`, "./a/linked", "./a/linked/**", "./a/sub/nested", "./a/sub/nested/**", "./a/ignored/clone", "./a/ignored/clone/**")
	// A repo named explicitly has no carrier above it in this scan.
	child := filepath.Join(base, "a/linked")
	check(t, child, inventory(t, child, Options{}).Lockfiles, "package-lock.json")
}

func vRelative(t *testing.T, base string, files []string) []string {
	t.Helper()
	var paths []string
	for _, f := range files {
		paths = append(paths, strings.TrimPrefix(f, base+"/"))
	}
	return paths
}

func TestNearestConfigAndIgnores(t *testing.T) {
	base := t.TempDir()
	put(t, base, ".safe-audit", "ignore:\r\n  - discard/ # any depth\r\n - foo/bar\nscanners:\n - keep\n")
	put(t, base, "pkg[1]/.safe-audit", "ecosystems:\n  npm: false\nignore:\n  - scratch\n  - temp[0-9]\n  - **/cache")
	put(t, base, "pkg[1]/deep/.safe-audit", "ignore:\n- other")
	for _, file := range []string{"root/go.mod", "keep/poetry.lock", "pkg[1]/sub/Cargo.lock", "foo/bar/uv.lock", "pkg[1]/scratch/go.sum", "pkg[1]/temp2/go.sum", "pkg[1]/deep/scratch/go.sum", "pkg[1]/deep/discard/go.sum", "pkg[1]/sub/cache/index.js", "pkg[1]/a.ts", "discard/.safe-audit"} {
		put(t, base, file, "")
	}
	v := inventory(t, base, Options{Source: true})
	check(t, base, v.Roots, ".", "pkg[1]", "pkg[1]/deep")
	check(t, base, v.Lockfiles, "keep/poetry.lock", "pkg[1]/sub/Cargo.lock", "pkg[1]/deep/scratch/go.sum")
	check(t, base, v.Sources, ".safe-audit", "root/go.mod", "keep/poetry.lock", "pkg[1]/.safe-audit", "pkg[1]/sub/Cargo.lock", "pkg[1]/deep/.safe-audit", "pkg[1]/deep/scratch/go.sum", "pkg[1]/a.ts")
	if !slices.Contains(v.Excludes, `./pkg\[1\]/**/scratch/**`) {
		t.Fatal(v.Excludes)
	}
}

func TestHomeBoundary(t *testing.T) {
	base := t.TempDir()
	put(t, base, ".safe-audit", "")
	put(t, base, "home/app/yarn.lock", "")
	for _, suffix := range []string{"", "/", "/."} {
		v := inventory(t, base, Options{Home: filepath.Join(base, "home") + suffix})
		check(t, base, v.Roots, ".", "home/app")
	}
}

func TestGlobAndSyft(t *testing.T) {
	for _, tc := range []struct {
		pattern, name string
		want          bool
	}{
		{"foo/*/x", "foo/a/b/x/child", true}, {"foo?", "bar/foo1/x", true}, {"a[!0-9]", "a1", false},
		{"a[[:digit:]]", "a1", true}, {"a[[]", "a[", true}, {"[", "[", true}, {`a\*`, "a*", true},
		{"@(skip|drop)", "other/skip/yarn.lock", true}, {"@(skip|drop)", "keep/yarn.lock", false},
		{"a?(bb|cc)", "a", true}, {"a+(bb|cc)", "a", false}, {"a+(bb|cc)", "abbcc", true},
		{"*(ab|)x", "ababx", true}, {"*@([12]|+(ab))", "testabab", true},
		{"!(keep).js", "keep.js", false}, {"!(keep).js", "skip.js", true}, {"@(foo|bar", "@(foo|bar", true},
		{"@((admin)|(internal))", "(admin)/page.ts", true}, {"@(foo(1)|bar(2))", "bar(2)", true},
		{"@(foo(bar|abc)|other)", "foo(bar|abc)", true}, {"@(foo(bar|abc)|other)", "other", true},
		{"@(a|b)@(c|d", "a@(c|d", true}, {"@(a|b)@(c|d", "@(a|b)@(c|d", false},
		{"@(a|b)@(c", "a@(c/test", false}, {"@(a|b)@(c", "a@(c/*", true},
		{"@(a|b)*(abc", "az(abc", false}, {"@(a|b)*(abc", "a*(abc", true},
		{`@(foo\|bar|x)`, "foo|bar", true}, {"a(é)*", "a(é)b", true}, {"é?", "éa", true},
		{`[\d]`, "d", true}, {`[\d]`, "5", false}, {`[\w]`, "a", false}, {`[\s]`, " ", false},
		{`@(a|[\d])`, "d", true}, {`[\]]`, "]", true}, {`[\\]`, "\\", true},
		{"abc", "abcde", false}, {"x?", "x\n", true}, {"x?", "xé", false}, {"x?", "x\xff", true},
		{"a+b", "aaab", false}, {"a+b", "a+b", true}, {"name", "sub/notname/z", false},
	} {
		r, err := glob(tc.pattern, true)
		if err != nil || matches([]matcher{r}, tc.name) != tc.want {
			t.Errorf("%q %q: %v", tc.pattern, tc.name, err)
		}
	}
	for _, tc := range []struct{ rel, glob, want string }{
		{".", "bare/", "**/bare"}, {".", "./one", "./one"}, {".", "*/one", "*/one"}, {".", "path/name", "./path/name"},
		{"cfg", "**/deep", "./cfg/**/deep"}, {"cfg", "./local", "./cfg/local"}, {"cfg", "bare", "./cfg/**/bare"},
		{`a*?\b`, "*/one", `./a\*\?\\b/*/one`},
	} {
		if got := syftPattern(tc.rel, tc.glob); got != tc.want {
			t.Errorf("%+v => %q", tc, got)
		}
	}
}

// A scan of a whole home meets directories of other accounts. The target itself must be readable.
func TestADirectoryThatCannotBeReadIsPassedOver(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every directory")
	}
	base := t.TempDir()
	put(t, base, "go.mod", "")
	put(t, base, "locked/go.mod", "")
	for _, dir := range []string{base + "/locked", base} {
		if err := os.Chmod(dir, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(dir, 0o700) })
		v, err := Discover(base, Options{})
		if (err != nil) != (dir == base) {
			t.Fatalf("%s: %v", dir, err)
		}
		if err == nil {
			check(t, base, v.Manifests, "go.mod")
		}
	}
}
