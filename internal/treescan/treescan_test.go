package treescan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/auditmachine"
	"github.com/superbiche/safe/internal/auditremote"
	"github.com/superbiche/safe/internal/audittool"
	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/discovery"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/roots"
)

// The test binary is also the program a scan puts on another machine.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == auditremote.AgentCommand {
		os.Exit(Agent("test"))
	}
	// A copy of this program under the name of a scanner answers as one: a
	// bundle holds executables, not scripts.
	if name := filepath.Base(os.Args[0]); slices.Contains(auditmachine.CoreTools(), name) {
		if slices.Contains(os.Args, "--version") {
			fmt.Println(name, "2.0.0")
		} else {
			fmt.Println(`{"valid":true}`)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func write(t *testing.T, path, text string) string {
	t.Helper()
	return writeMode(t, path, text, 0o644)
}

func writeMode(t *testing.T, path, text string, mode os.FileMode) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func read(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// machine is a machine of its own: roots, tools and what the program prints.
type machine struct {
	*run
	dir string
}

func (m *machine) stdout(t *testing.T) string { return read(t, m.dir+"/stdout") }
func (m *machine) stderr(t *testing.T) string { return read(t, m.dir+"/stderr") }

func newMachine(t *testing.T, environ ...string) *machine {
	t.Helper()
	dir := t.TempDir()
	m := &machine{dir: dir}
	var streams [3]*os.File
	for i, path := range []string{os.DevNull, dir + "/stdout", dir + "/stderr"} {
		file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { file.Close() })
		streams[i] = file
	}
	h := &host.Host{
		Name: "safe-audit", Dir: dir, Stdin: streams[0], Stdout: streams[1], Stderr: streams[2],
		Caller: callerenv.Capture(append([]string{"PATH=" + dir + "/caller:/usr/bin:/bin"}, environ...)),
		Roots:  roots.Roots{Home: dir + "/home", Config: dir + "/config", Data: dir + "/data", Cache: dir + "/cache"},
	}
	for _, path := range []string{h.Roots.Home, dir + "/caller", dir + "/seen", dir + "/work"} {
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// The real go of this machine can be started: it must leave no process.
	write(t, h.Roots.Home+"/.config/go/telemetry/mode", "off")
	if _, err := auditmachine.InitStores(h.Roots.Config+"/audit", h.Roots.Data+"/audit", true); err != nil {
		t.Fatal(err)
	}
	m.run = &run{
		h: h, ctx: context.Background(), work: dir + "/work", config: h.Roots.Config + "/audit", data: h.Roots.Data + "/audit",
		tools: audittool.New(h), remotes: map[string]*remote{},
	}
	return m
}

// stub installs a scanner, or a program of the caller, that keeps in <dir>/seen
// what it was given before it answers.
func (m *machine) stub(t *testing.T, name, script string) {
	t.Helper()
	dir := m.h.Roots.Home + "/.local/bin/"
	if name == "npm" || name == "composer" || name == "cargo" {
		dir = m.dir + "/caller/"
	}
	text := "#!/bin/sh\nseen=" + m.dir + "/seen/" + name + "\nprintf '%s\\n' \"$*\" >> \"$seen.args\"\npwd >> \"$seen.pwd\"\n" + script + "\n"
	writeMode(t, dir+name, text, 0o755)
	m.tools = audittool.New(m.h)
}

func (m *machine) seen(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(m.dir + "/seen/" + name)
	if err != nil {
		return ""
	}
	return string(raw)
}

// registered is the operator's private registries.
func registered(namespaces map[string][]string) *privtrust.View {
	policy := privtrust.Policy{Registries: map[string]privtrust.Registry{}}
	for eco, names := range namespaces {
		policy.Registries[eco] = privtrust.Registry{Ecosystem: eco, Origin: "https://" + eco + ".corp.example/", Namespace: names}
	}
	return privtrust.Build(policy, privtrust.FollowState{}, nil)
}

var acme = map[string][]string{"npm": {"@acme/*"}, "python": {"acme-core"}, "go": {"git.acme.example/team"}, "composer": {"acme/*"}}

func filterFor(t *testing.T, names map[string][]string) *private {
	t.Helper()
	return newPrivate(registered(names), t.TempDir())
}

func (m *machine) collector(t *testing.T, names map[string][]string) *collector {
	t.Helper()
	return &collector{h: m.h, ctx: m.ctx, tools: m.tools, work: m.work, private: filterFor(t, names)}
}

func (m *machine) discover(t *testing.T, c *collector, base, mode string) *discovery.Inventory {
	t.Helper()
	inv, err := c.discover(base, mode, true)
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

func hasAll(t *testing.T, what, text string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(text, w) {
			t.Errorf("%s lacks %q:\n%s", what, w, text)
		}
	}
}

func hasNone(t *testing.T, what, text string, unwanted ...string) {
	t.Helper()
	for _, w := range unwanted {
		if strings.Contains(text, w) {
			t.Errorf("%s has %q:\n%s", what, w, text)
		}
	}
}

// newWait returns a context that ends once a file has content.
func newWait(t *testing.T, path string) (context.Context, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	go func() {
		for ctx.Err() == nil {
			if raw, _ := os.ReadFile(path); len(raw) > 0 {
				cancel()
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	return ctx, cancel
}
