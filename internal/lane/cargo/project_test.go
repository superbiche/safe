//go:build linux

package cargo

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/callerenv"
)

// tree writes files below a directory of its own and gives its physical path.
func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range files {
		if err := os.MkdirAll(filepath.Dir(dir+"/"+name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dir+"/"+name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const pkg = "[package]\nname = \"p\"\n"

func TestTheProjectOfACommand(t *testing.T) {
	dir := tree(t, map[string]string{
		"w/Cargo.toml":            "[workspace]\nmembers = [\"crates/*\"]\nexclude = [\"out\"]\n",
		"w/crates/a/Cargo.toml":   pkg + "[dependencies]\nb = { path = \"../../../beside\" }\n[target.'cfg(unix)'.build-dependencies]\nc = { path = \"c\" }\n",
		"w/crates/a/c/Cargo.toml": pkg, "w/crates/a/src/lib.rs": "", "w/crates/notes/README": "", "beside/Cargo.toml": pkg,
		"w/out/Cargo.toml": pkg, "w/.cargo/config.toml": "", "w/crates/a/.cargo/config": "", "w/crates/a/.cargo/config.toml": "", "home/config.toml": "",
	})
	p, err := findProject(dir+"/w/crates/a/src", "", dir+"/home")
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for at := range p.manifests {
		found = append(found, strings.TrimPrefix(at, dir))
	}
	slices.Sort(found)
	if p.root != dir+"/w" || p.at != dir+"/w/crates/a" || !slices.Equal(found, []string{"/beside", "/w", "/w/crates/a", "/w/crates/a/c"}) {
		t.Errorf("%s %s %v", p.root, p.at, found)
	}
	if want := []string{dir + "/w/crates/a/.cargo/config", dir + "/w/.cargo/config.toml"}; !slices.Equal(p.configs[:2], want) {
		t.Errorf("%v", p.configs)
	}
	if p, err := findProject(dir, "w/out/Cargo.toml", ""); err != nil || p.root != dir+"/w/out" {
		t.Errorf("a package the workspace leaves out: %+v %v", p, err)
	}
	for _, manifest := range []string{"w/Cargo.lock", "none/Cargo.toml"} {
		if _, err := findProject(dir, manifest, ""); !errors.Is(err, errNone) {
			t.Errorf("%s: %v", manifest, err)
		}
	}
}

func TestTheStateOfAProjectIsItsManifests(t *testing.T) {
	files := map[string]string{"Cargo.toml": pkg + "[workspace]\nmembers = [\"a\"]\n", "a/Cargo.toml": pkg}
	state := func(files map[string]string) string {
		p, err := findProject(tree(t, files), "", "")
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(p.state(), "\n")
	}
	first := state(files)
	if first != state(files) {
		t.Error("two checkouts of one state differ")
	}
	files["a/Cargo.toml"] += "version = \"1.0.0\"\n"
	if first == state(files) {
		t.Error("another manifest is the same state")
	}
}

func TestTheCopyLeavesTheProjectAlone(t *testing.T) {
	dir := tree(t, map[string]string{"Cargo.toml": pkg, "Cargo.lock": "", "src/main.rs": "", "rust-toolchain.toml": "x", ".cargo/config.toml": "", "target/x": ""})
	p, err := findProject(dir, "", "")
	if err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	if err := p.copyTo(base); err != nil {
		t.Fatal(err)
	}
	for name, link := range map[string]bool{"Cargo.toml": false, "rust-toolchain.toml": false, "src": true} {
		info, err := os.Lstat(base + dir + "/" + name)
		if err != nil || (info.Mode()&os.ModeSymlink != 0) != link {
			t.Errorf("%s: %v %v", name, info, err)
		}
	}
	for _, name := range []string{"Cargo.lock", ".cargo", "target"} {
		if _, err := os.Lstat(base + dir + "/" + name); err == nil {
			t.Errorf("%s is in the copy", name)
		}
	}
}

func TestWhichSettingsOfAProjectTheLaneFollows(t *testing.T) {
	found, err := settings("/p", []byte(`
[build]
rustflags = ["-g"]
[net]
git-fetch-with-cli = true
retry = 4
[source.crates-io]
replace-with = "vendored \"x\""
[source.vendored]
directory = "vendor"
[registries.own]
index = "sparse+https://example.test/"
token = "t0ken"
`))
	if err != nil || len(found.odd) != 0 || !found.replaced || !slices.Equal(found.tokens, []string{"t0ken"}) {
		t.Fatal(found, err)
	}
	out := strings.Join(found.lines, "\n")
	for _, want := range []string{`"source"."crates-io"."replace-with" = "vendored \"x\""`, `"source"."vendored"."directory" = "/p/vendor"`, `"registries"."own"."index" = "sparse+https://example.test/"`, "net.git-fetch-with-cli = true"} {
		if !strings.Contains(out, want) {
			t.Errorf("%s is not in\n%s", want, out)
		}
	}
	for _, text := range []string{"paths = [\"x\"]", "[patch.crates-io]\na = { path = \"x\" }", "include = \"x\"", "[unstable]\nx = true",
		"[registry]\nglobal-credential-providers = [\"x\"]", "[registries.a]\ncredential-provider = \"x\"", "[credential-alias]\nx = \"y\""} {
		if found, err := settings("/p", []byte(text)); err == nil && len(found.odd) == 0 {
			t.Errorf("followed: %s", text)
		}
	}
}

func TestAPackageOfAnotherWorkspaceBringsItsRoot(t *testing.T) {
	dir := tree(t, map[string]string{
		"w/Cargo.toml":     "[workspace]\nmembers = [\"a\"]\nexclude = [\"out\"]\n",
		"w/a/Cargo.toml":   pkg + "[dependencies]\nb = { path = \"../../other/b\" }\nc = { path = \"../out/c\" }\n",
		"other/Cargo.toml": "[workspace]\nmembers = [\"b\"]\n", "other/b/Cargo.toml": pkg + "edition.workspace = true\n",
		"w/out/Cargo.toml": "[workspace]\nmembers = [\"c\"]\n", "w/out/c/Cargo.toml": pkg,
	})
	p, err := findProject(dir+"/w", "", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"other", "other/b", "w/out", "w/out/c"} {
		if p.manifests[dir+"/"+name] == nil {
			t.Errorf("%s is not part of the project", name)
		}
	}
}

func TestAVariableThatReplacesCrates(t *testing.T) {
	for name, want := range map[string]bool{
		"CARGO_SOURCE_CRATES_IO_REPLACE_WITH": true, "CARGO_PATHS": true, "CARGO_PATCH_CRATES_IO_X_PATH": true, "__CARGO_TEST_CRATES_IO_URL_DO_NOT_USE_THIS": true,
		"CARGO_BUILD_JOBS": false, "CARGO_NET_GIT_FETCH_WITH_CLI": false, "CARGO_REGISTRIES_OWN_INDEX": false, "CARGO_REGISTRY_TOKEN": false, "RUSTC_WRAPPER": false,
	} {
		if got := steering(callerenv.Capture([]string{name + "=x", "PATH=/bin"})); (got == name) != want {
			t.Errorf("%s: %q", name, got)
		}
		if got := steering(callerenv.Capture([]string{name + "="})); got != "" {
			t.Errorf("empty %s: %q", name, got)
		}
	}
}
