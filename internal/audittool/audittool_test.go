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

const wrapper = "#!/usr/bin/bash\n# safe-gate-wrapper v1 tool="

func TestTheCallersManagerIsNeverAWrapper(t *testing.T) {
	dir := t.TempDir()
	write(t, dir+"/gate/npm", wrapper+"npm\n", 0o755)
	real := write(t, dir+"/real/npm", "#!/usr/bin/env node\n", 0o755)
	shims, node := dir+"/shims", write(t, dir+"/node/npm", "node", 0o755)
	write(t, shims+"/npm", wrapper+"mise\n", 0o755)
	mise := func(path, answer string) string {
		write(t, path+"/mise", "#!/bin/sh\necho noise\necho "+answer+"\n", 0o755)
		return path
	}
	served, looping := mise(dir+"/served", node), mise(dir+"/looping", shims+"/npm")
	t.Chdir(served)
	for _, tc := range []struct {
		name, path, want string
		err              error
	}{
		{"wrapper skipped", dir + "/gate:" + dir + "/real", real, nil},
		{"only wrappers", dir + "/gate", "", ErrNoManager},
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

func TestTheMarkIsReadInTheFirstTwoLines(t *testing.T) {
	dir := t.TempDir()
	for text, want := range map[string]string{
		"# safe-gate-wrapper v1 tool=npm":           "# safe-gate-wrapper v1 tool=npm",
		"#!/bin/bash\n# safe-gate-wrapper a\nb":     "# safe-gate-wrapper a",
		"a\nb\n# safe-gate-wrapper v1 tool=npm":     "",
		"\x7fELF\x00\n# safe-gate-wrapper v1":       "",
		strings.Repeat("x", 4096) + wrapper + "npm": "",
		"": "",
	} {
		got, err := WrapperMark(write(t, dir+"/f", text, 0o755))
		if err != nil || got != want {
			t.Errorf("mark of %.40q = %q %v, want %q", text, got, err, want)
		}
	}
	if os.Getuid() != 0 {
		if mark, err := WrapperMark(write(t, dir+"/execute-only", wrapper, 0o111)); mark != "" || err != nil {
			t.Errorf("execute-only file: %q %v", mark, err)
		}
		if _, err := WrapperMark(write(t, dir+"/closed", wrapper, 0o000)); err == nil {
			t.Error("a file that cannot be read was classified")
		}
	}
	if _, err := WrapperMark(dir + "/absent"); err == nil {
		t.Error("an absent file was classified")
	}
}
