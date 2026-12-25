package audittool

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/auditmachine"
	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/roots"
)

func newHost(t *testing.T, environ ...string) *host.Host {
	t.Helper()
	dir := t.TempDir()
	return &host.Host{
		Name: "safe-audit", Dir: dir, Caller: callerenv.Capture(environ),
		Roots: roots.Roots{Home: dir + "/home", Config: dir + "/config", Data: dir + "/data", Cache: dir + "/cache"},
	}
}

func write(t *testing.T, path, text string, mode os.FileMode) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestNoPATHIsNotTheCurrentDirectory(t *testing.T) {
	dir := t.TempDir()
	write(t, dir+"/safe-test-manager", "#!/bin/sh\n", 0o755)
	t.Chdir(dir)
	for _, c := range []struct {
		env  []string
		want string
	}{{[]string{"PATH="}, "./safe-test-manager"}, {nil, ""}} {
		f := New(newHost(t, c.env...))
		f.Tools = append(f.Tools, auditmachine.Tool{Name: "safe-test-manager", Class: "delegate"})
		if got := f.Resolve("safe-test-manager"); got != c.want {
			t.Errorf("with %q: %q, want %q", c.env, got, c.want)
		}
	}
}

func TestAScannerIsNeverTakenFromTheCallersPATH(t *testing.T) {
	bin := t.TempDir()
	write(t, bin+"/osv-scanner", "#!/bin/sh\n", 0o755)
	write(t, bin+"/npm", "#!/bin/sh\n", 0o755)
	h := newHost(t, "PATH="+bin)
	f := New(h)
	if got := f.Resolve("osv-scanner"); got != "" {
		t.Errorf("scanner of the caller's PATH = %q", got)
	}
	if got := f.Resolve("npm"); got != bin+"/npm" {
		t.Errorf("npm = %q", got)
	}
	installed := write(t, h.Roots.Home+"/go/bin/osv-scanner", "#!/bin/sh\n", 0o755)
	if got := New(h).Resolve("osv-scanner"); got != installed {
		t.Errorf("installed scanner = %q, want %q", got, installed)
	}
	recorded := write(t, h.Dir+"/elsewhere/osv-scanner", "#!/bin/sh\n", 0o755)
	write(t, h.Roots.Config+"/audit/tools.json", `{"local":{"osv-scanner":"`+recorded+`"}}`, 0o600)
	// A machine list that cannot be read must not hide the recorded tool.
	write(t, h.Roots.Config+"/audit/machines.json", `{`, 0o600)
	if got := New(h).Resolve("osv-scanner"); got != recorded {
		t.Errorf("recorded scanner = %q, want %q", got, recorded)
	}
	write(t, h.Roots.Config+"/audit/tools.json", `{"local":{"osv-scanner":"/gone/osv-scanner"}}`, 0o600)
	if got := New(h).Resolve("osv-scanner"); got != installed {
		t.Errorf("scanner after a stale record = %q, want %q", got, installed)
	}
	write(t, h.Roots.Config+"/audit/tools.json", `not json`, 0o600)
	if got := New(h).Resolve("osv-scanner"); got != installed {
		t.Errorf("scanner with a broken cache = %q, want %q", got, installed)
	}
}

func TestAMissingScannerIsNamedWithItsClass(t *testing.T) {
	f := New(newHost(t, "PATH=/none"))
	err := f.Command(context.Background(), "socket", "--version").Run()
	var missing *Missing
	if !errors.As(err, &missing) || missing.Class != "probed" {
		t.Fatalf("error = %v", err)
	}
}

func TestTheEnvironmentFollowsTheClassOfTheTool(t *testing.T) {
	h := newHost(t, "PATH=/caller", "HOME=/caller-home", "NODE_OPTIONS=--require=/evil.js --no-warnings",
		"npm_config_registry=http://r", "NPM_CONFIG_NODE-OPTIONS=--require=/evil.js", "npm_config_node_options=x")
	write(t, h.Roots.Home+"/.local/bin/syft", "#!/bin/sh\n/usr/bin/env\n", 0o755)
	f := New(h)
	out, err := f.Command(context.Background(), "syft").Output()
	if err != nil {
		t.Fatal(err)
	}
	env := strings.Split(string(out), "\n")
	path := "PATH=" + strings.Join(f.Dirs, ":") + ":" + f.System + ":/usr/local/bin:/usr/local/go/bin"
	if !slices.Contains(env, "HOME="+h.Roots.Home) || !slices.Contains(env, path) ||
		strings.Contains(string(out), "evil") || strings.Contains(string(out), "npm_config") {
		t.Errorf("environment of a scanner:\n%s", out)
	}
	env = f.Delegate(context.Background(), "/x/npm").Env
	for _, want := range []string{"HOME=/caller-home", "NODE_OPTIONS=--no-warnings", "npm_config_registry=http://r",
		"PATH=/caller:" + strings.Join(f.Dirs, ":") + ":" + f.System} {
		if !slices.Contains(env, want) {
			t.Errorf("environment of npm lacks %q: %q", want, env)
		}
	}
	if strings.Contains(strings.Join(env, "\n"), "evil") {
		t.Errorf("environment of npm loads code: %q", env)
	}
}

func TestNodeOptionsKeepOnlyWhatLoadsNoCode(t *testing.T) {
	for value, want := range map[string]string{
		"": "", "--no-warnings": "--no-warnings",
		" --max-old-space-size=4096\t--stack-trace-limit=5\n": "--max-old-space-size=4096 --stack-trace-limit=5",
		"--require=/x --max-http-header-size=1":               "--max-http-header-size=1",
		"--max-old-space-size=4k":                             "", "--max-old-space-size 4096": "",
	} {
		if got := NodeOptions(value); got != want {
			t.Errorf("NodeOptions(%q) = %q, want %q", value, got, want)
		}
	}
}

const marked = "#!/usr/bin/bash\n# safe-gate-wrapper v1 tool="

func TestTheCallersManagerIsNeverAWrapper(t *testing.T) {
	dir := t.TempDir()
	write(t, dir+"/gate/npm", marked+"npm\n", 0o755)
	real := write(t, dir+"/real/npm", "#!/usr/bin/env node\n", 0o755)
	shims, node := dir+"/shims", write(t, dir+"/node/npm", "node", 0o755)
	write(t, shims+"/npm", marked+"mise\n", 0o755)
	mise := func(path, answer string) string {
		write(t, path+"/mise", "#!/bin/sh\necho noise\necho "+answer+"\n", 0o755)
		return path
	}
	alone := dir + "/alone"
	write(t, alone+"/npm", marked+"npm\n", 0o755)
	moved := write(t, alone+"/npm.original", "#!/usr/bin/env node\n", 0o755)
	write(t, dir+"/twice/npm", marked+"npm\n", 0o755)
	write(t, dir+"/twice/npm.original", marked+"npm\n", 0o755)
	served, looping := mise(dir+"/served", node), mise(dir+"/looping", shims+"/npm")
	t.Chdir(served)
	for _, tc := range []struct {
		name, path, want string
		err              error
	}{
		{"wrapper skipped", dir + "/gate:" + dir + "/real", real, nil},
		{"only wrappers", dir + "/gate", "", ErrNoManager},
		{"the tool its wrapper displaced", alone, moved, nil},
		{"a displaced tool comes after any other", alone + ":" + dir + "/real", real, nil},
		{"a wrapper moved aside", dir + "/twice", "", ErrNoManager},
		{"nothing", "", "", ErrNoManager},
		{"shim served by the manager", shims + ":" + served, node, nil},
		{"shim without a manager", shims + ":" + dir + "/real", real, nil},
		{"shim that answers itself", shims + ":" + looping + ":" + dir + "/real", real, nil},
		{"manager in the project", shims + "::" + served, "", ErrRelativeManager},
		{"manager in the project, last entry", shims + ":", "", ErrRelativeManager},
	} {
		got, err := New(newHost(t, "PATH="+tc.path)).Manager(context.Background(), "npm", dir)
		if got != tc.want || !errors.Is(err, tc.err) {
			t.Errorf("%s: %q %v, want %q %v", tc.name, got, err, tc.want, tc.err)
		}
	}
}

// What a scanner starts by name is not a wrapper of safe: the gate would judge
// the go of govulncheck, and refuse it, in the middle of a check.
func TestWhatAScannerStartsIsNeverAWrapper(t *testing.T) {
	const name = "safe-test-go"
	setup := func(t *testing.T) (*Finder, string, string) {
		h := newHost(t, "PATH="+t.TempDir())
		f := New(h)
		f.System = h.Dir + "/system"
		write(t, h.Roots.Home+"/.local/bin/"+name, marked+"go\necho the gate\n", 0o755)
		write(t, h.Roots.Home+"/.local/bin/syft", "#!/usr/bin/env "+name+"\n", 0o755)
		return f, h.Roots.Home, h.Dir
	}
	says := func(f *Finder) string {
		cmd := f.Command(context.Background(), "syft")
		cmd.Dir = f.h.Dir
		out, err := cmd.Output()
		if err != nil {
			return err.Error()
		}
		return strings.TrimSpace(string(out))
	}
	program := func(t *testing.T, path, text string) string {
		return write(t, path, "#!/bin/sh\necho "+text+"\n", 0o755)
	}

	t.Run("of the system", func(t *testing.T) {
		f, _, dir := setup(t)
		program(t, dir+"/system/"+name, "the real one")
		if got := says(f); got != "the real one" {
			t.Error(got)
		}
		if got := f.Unfound(context.Background()); len(got) != 0 {
			t.Errorf("the operator has it: %q", got)
		}
	})
	t.Run("of the version manager", func(t *testing.T) {
		f, home, dir := setup(t)
		real := program(t, dir+"/installs/"+name, "the managed one")
		write(t, home+"/.local/bin/mise", marked+"mise\necho the gate\n", 0o755)
		if err := os.MkdirAll(home+"/.local/share/mise/shims", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(home+"/.local/bin/mise", home+"/.local/share/mise/shims/"+name); err != nil {
			t.Fatal(err)
		}
		// It answers for the operator, not for the project the scan reads.
		planted := program(t, dir+"/planted/"+name, "the project's")
		write(t, dir+"/system/mise", "#!/bin/sh\n[ \"$PWD\" = \"$HOME\" ] || { echo "+planted+"; exit; }\n[ \"$1 $2\" = \"which "+name+"\" ] && echo "+real+"\n", 0o755)
		program(t, dir+"/system/"+name, "the system's")
		if got := says(f); got != "the managed one" {
			t.Error(got)
		}
	})
	t.Run("moved aside by the installer", func(t *testing.T) {
		f, home, dir := setup(t)
		if err := os.Symlink(program(t, dir+"/toolchain/bin/"+name, "the moved one"), home+"/.local/bin/"+name+".original"); err != nil {
			t.Fatal(err)
		}
		if got := says(f); got != "the moved one" {
			t.Error(got)
		}
	})
	t.Run("only on the caller's PATH", func(t *testing.T) {
		f, _, _ := setup(t)
		program(t, f.Caller+"/"+name, "the caller's")
		if got := says(f); got != "the gate" {
			t.Error(got)
		}
		if got := f.Unfound(context.Background()); !slices.Equal(got, []string{name}) {
			t.Errorf("the operator is not told which program the scanner misses: %q", got)
		}
	})
	t.Run("nowhere", func(t *testing.T) {
		f, _, _ := setup(t)
		if got := f.Unfound(context.Background()); len(got) != 0 {
			t.Errorf("nobody has it: %q", got)
		}
	})
	t.Run("before the wrapper", func(t *testing.T) {
		f, home, dir := setup(t)
		f.Dirs = append([]string{dir + "/first"}, f.Dirs...)
		program(t, dir+"/first/"+name, "the first one")
		program(t, dir+"/system/"+name, "the system's")
		if got := says(f); got != "the first one" {
			t.Error(got, home)
		}
	})
}

// The two scanners that load the packages of a Go project.
func TestTheGoOfAScannerIsNotTheGate(t *testing.T) {
	h := newHost(t, "PATH=/none")
	f := New(h)
	f.System = h.Dir + "/system"
	write(t, h.Roots.Home+"/.local/bin/go", marked+"go\necho the gate\n", 0o755)
	write(t, f.System+"/go", "#!/bin/sh\necho the real one\n", 0o755)
	for _, scanner := range []string{"govulncheck", "osv-scanner"} {
		write(t, h.Roots.Home+"/go/bin/"+scanner, "#!/bin/sh\ngo version\n", 0o755)
		out, err := f.Command(context.Background(), scanner).Output()
		if err != nil || string(out) != "the real one\n" {
			t.Errorf("%s started %q %v", scanner, out, err)
		}
	}
	if path := f.Probed(context.Background(), "go", "env").Env; !slices.ContainsFunc(path, func(entry string) bool {
		return strings.HasPrefix(entry, "PATH="+f.System+":")
	}) {
		t.Errorf("the audit's own question to go meets the gate: %q", path)
	}
}
