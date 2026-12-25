package cargo

import (
	"slices"
	"strings"
	"testing"
)

func TestTheCommandsTheLaneCovers(t *testing.T) {
	for text, want := range map[string]string{
		"build": "build", "b --release": "build", "+nightly t": "test", "r -- add": "run", "clippy --all-targets": "clippy", "--locked build": "build",
		"--config net.offline=true check": "check", "-C sub --color never c": "check", "fetch": "fetch", "vendor": "vendor", "doc --open": "doc",
		"add serde": "add", "rm serde": "remove", "update -p serde --precise 1.0.0": "update", "generate-lockfile": "generate-lockfile",
		"update --dry-run": "", "add serde -n": "", "build --help": "", "--list": "", "--version": "", "": "", "+nightly": "",
		"install ripgrep": "", "tree": "", "metadata": "", "test -- --help": "test", "publish --dry-run": "publish", "package --list": "", "package": "package",
		"install --path . --root /x": "install", "install --path . other": "", "install --git https://example.test/x": "",
		"nextest run -n": "nextest", "+nightly miri test": "miri", "nextest --help": "", "nextest run -- --help": "nextest", "fmt": "", "deny check": "", "n/x": "",
	} {
		if got := readLine(strings.Fields(text)).verb; got != want {
			t.Errorf("cargo %s: %q, not %q", text, got, want)
		}
	}
}

func TestTheOptionsOfALine(t *testing.T) {
	l := readLine(strings.Fields("+1.90 -Cdir --config a.toml add -p own serde@1 --features derive --rename s -Zunstable --manifest-path=x/Cargo.toml"))
	if l.dir != "dir" || l.manifest != "x/Cargo.toml" || !slices.Equal(l.shared, []string{"--config", "a.toml", "-Z", "unstable"}) || !slices.Equal(l.named, []string{"own", "serde@1"}) || !l.changes() {
		t.Errorf("%+v", l)
	}
	if got := l.resolving(); !slices.Equal(got, strings.Fields("-p own serde@1 --features derive --rename s")) {
		t.Errorf("for the copy: %q", got)
	}
}

func TestABuildStartsOnTheJudgedLockfile(t *testing.T) {
	for text, want := range map[string]string{
		"+nightly --color never b --release": "+nightly --color never build --locked --release",
		"run -- --locked":                    "run --locked -- --locked",
		"build --locked":                     "build --locked",
		"build --frozen":                     "build --frozen",
		"--locked build":                     "--locked build",
		"--color never nextest run -- -x":    "--color never nextest run -- -x",
		"install --path sub":                 "install --locked --path sub",
	} {
		if got := strings.Join(readLine(strings.Fields(text)).start(), " "); got != want {
			t.Errorf("cargo %s: %q, not %q", text, got, want)
		}
	}
}
