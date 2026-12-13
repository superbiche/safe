package discovery

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestLockInputs(t *testing.T) {
	dir := t.TempDir()
	p := func(s string) string { return filepath.Join(dir, s) }
	for _, name := range []string{"go.sum", "go.mod", "bun.lock", "bun.lockb", "other/go.sum", "unreadable/bun.lockb", "a\n/go.mod", "a\n/go.sum", "foo|bar/yarn.lock", "package-lock.json", "filtered/package-lock.json"} {
		put(t, dir, name, "")
	}
	if err := os.Mkdir(p("other/go.mod"), 0700); err != nil {
		t.Fatal(err)
	}
	files := []string{p("go.sum"), p("bun.lockb"), p("bun.lock"), p("go.sum"), p("other/go.sum"), p("unreadable/bun.lockb"), p("a\n/go.sum"), p("foo|bar/yarn.lock"), p("package-lock.json")}
	original := slices.Clone(files)
	want := []Input{
		{"lock", p("go.mod")}, {"lock", p("bun.lock")}, {"duplicate", p("bun.lock")}, {"duplicate", p("go.mod")},
		{"drop", p("other/go.sum")}, {"drop", p("unreadable/bun.lockb")}, {"lock", p("a\n/go.mod")}, {"lock", p("foo|bar/yarn.lock")}, {"lock", p("package-lock.json")},
	}
	if got := LockInputs(files, nil); !slices.Equal(got, want) {
		t.Fatalf("unfiltered: %q", got)
	}
	private := map[string]string{p("bun.lockb"): "", p("foo|bar/yarn.lock"): "", p("package-lock.json"): p("filtered/package-lock.json")}
	want[1] = Input{"omit", p("bun.lockb")}
	want[2].Kind = "lock"
	want[7].Kind = "omit"
	want[8].Path = p("filtered/package-lock.json")
	if got := LockInputs(files, private); !slices.Equal(got, want) {
		t.Fatalf("filtered: %q", got)
	}
	if !slices.Equal(files, original) {
		t.Fatal("inventory changed")
	}
	if err := os.Symlink(dir, p("alias")); err != nil {
		t.Fatal(err)
	}
	got := LockInputs([]string{p("alias/package-lock.json"), p("alias/bun.lockb")}, private)
	if !slices.Equal(got, []Input{{"lock", p("filtered/package-lock.json")}, {"omit", p("alias/bun.lockb")}}) {
		t.Fatal(got)
	}
}

func TestPrivateInputs(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, "shared.json", "")
	put(t, dir, "nested\n/npm-shrinkwrap.json", "")
	if err := os.Symlink("shared.json", dir+"/package-lock.json"); err != nil {
		t.Fatal(err)
	}
	files := []string{dir + "/outside/package-lock.json", dir + "/yarn.lock", dir + "/go.sum", dir + "/bun.lockb", dir + "/bun.lock", dir + "/pnpm-lock.yaml", dir + "/yarn.lock"}
	got := PrivateInputs(files, []string{dir, dir + "/nested\n", dir})
	want := []Input{
		{"filter", files[0]}, {"omit", files[1]}, {"omit", files[3]}, {"omit", files[4]}, {"omit", files[5]},
		{"filter", dir + "/package-lock.json"}, {"filter", dir + "/nested\n/npm-shrinkwrap.json"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestPipInputs(t *testing.T) {
	dir := t.TempDir()
	if got := PipInputs(dir, nil); len(got) != 0 {
		t.Fatal(got)
	}
	for _, file := range []string{"requirements.txt", "requirements-dev.txt", "pyproject.toml", "custom|deps\n"} {
		put(t, dir, file, "")
	}
	if err := os.Symlink("requirements-dev.txt", dir+"/dev-alias"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("custom|deps\n", dir+"/custom-alias"); err != nil {
		t.Fatal(err)
	}
	extra := []string{dir + "/dev-alias", dir + "/requirements.txt", dir + "/custom-alias", dir + "/missing", dir + "/custom|deps\n"}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := PipInputs(dir+"/", extra)
	want := []Input{{"requirement", dir + "/requirements.txt"}, {"requirement", dir + "/requirements-dev.txt"}, {"requirement", resolved + "/custom|deps\n"}, {"project", dir + "/"}}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestStageList(t *testing.T) {
	dir := t.TempDir()
	for _, file := range []string{"a\n/b [1].js", "-option", "bad\xff"} {
		put(t, dir, file, "")
	}
	if err := os.Symlink("-option", dir+"/link"); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	paths := []string{dir + "/a\n/b [1].js", dir + "/-option", dir + "/link", dir + "/gone", dir + "/a\n", dir + "/bad\xff"}
	if err := WriteStageList(&out, dir+"/", paths); err != nil {
		t.Fatal(err)
	}
	if out.String() != "./a\n/b [1].js\x00./-option\x00./bad\xff\x00" {
		t.Fatalf("list %q", out.String())
	}
	for _, bad := range []string{dir + "-sibling/x", dir + "/../outside", dir + "/a/../-option", dir + "/", "relative"} {
		if err := WriteStageList(io.Discard, dir, []string{bad}); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if err := WriteStageList(io.Discard, "relative", nil); err == nil {
		t.Fatal("relative root")
	}
}
