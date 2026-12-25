package dispatch

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/wrapper"
)

func TestIgnored(t *testing.T) {
	h, _, stderr := testHost(t, "HTTPS_PROXY=http://proxy.invalid", "SOCKET_CLI_API_TOKEN=private-value", "SAFE_DATA_DIR=/x", "SAFE_CONFIG_DIR=",
		"SAFE_TEST_ANYTHING=1", "AUBE_SECURITY_SCANNER=/elsewhere/scanner.mjs", "PATH=/usr/bin")
	names := Ignored(h)
	if want := []string{"AUBE_SECURITY_SCANNER", "HTTPS_PROXY", "SAFE_DATA_DIR", "SOCKET_CLI_API_TOKEN"}; !slices.Equal(names, want) {
		t.Fatalf("got %v, want %v", names, want)
	}
	SayIgnored(h)
	line := stderr()
	if strings.Count(line, "\n") != 1 || strings.Contains(line, "private-value") || strings.Contains(line, "/elsewhere") {
		t.Fatalf("one line without a value: %q", line)
	}
	for _, text := range []string{"install.network.proxy", "the vault mapping", "the roots are the record's", "scanner adapter beside safe"} {
		if !strings.Contains(line, text) {
			t.Errorf("no %q in %q", text, line)
		}
	}
}

// Every ignored row is acted on, and says once what replaces the variable.
func TestIgnoredRows(t *testing.T) {
	var environ, want, sentences []string
	for _, r := range rows() {
		if r.holder != "ignored" {
			if slices.ContainsFunc(rows(), func(other row) bool { return other.ignores(r.name) }) {
				t.Errorf("%s is taken and ignored", r.name)
			}
			continue
		}
		name := strings.Replace(r.name, "*", "ANYTHING", 1)
		environ, want = append(environ, name+"=x"), append(want, name)
		for _, part := range strings.Split(r.sentence, "; ") {
			if !slices.Contains(sentences, part) {
				sentences = append(sentences, part)
			}
		}
	}
	h, _, stderr := testHost(t, environ...)
	slices.Sort(want)
	if names := Ignored(h); len(want) < 20 || !slices.Equal(names, want) {
		t.Fatalf("got %v, want %v", names, want)
	}
	SayIgnored(h)
	end := "(not read any more); " + strings.Join(sentences, "; ") + "; safe takes from the environment only the names safe doctor lists\n"
	if line := stderr(); !strings.HasSuffix(line, end) {
		t.Fatalf("got %q, want the end %q", line, end)
	}
	if names := listedNames(); slices.Contains(names, "SSL_CERT_FILE") || !slices.Contains(names, "SAFE_AUDIT_VERBOSE") {
		t.Fatalf("what safe takes: %v", names)
	}
}

func TestInheritedAdapterIsNotIgnored(t *testing.T) {
	probe, _, _ := testHost(t)
	adapter := probe.Dir + "/safe-scanner.mjs"
	h, _, _ := testHost(t, "AUBE_SECURITY_SCANNER="+adapter)
	h.Dir = probe.Dir
	if names := Ignored(h); len(names) != 1 {
		t.Fatalf("the adapter is not installed: %v", names)
	}
	if err := os.WriteFile(adapter, []byte("//\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if names := Ignored(h); len(names) != 0 {
		t.Fatalf("a gate started below a delegate names what the gate above set: %v", names)
	}
}

func gateWrapper(t *testing.T, path, tool, more string) {
	t.Helper()
	program(t, path, wrapper.Marker(tool)+"\n"+more)
}

func TestGateState(t *testing.T) {
	other := t.TempDir()
	h, _, _ := testHost(t)
	bin := h.Roots.Bin
	h.Caller.Set("PATH", other+":"+bin)
	state := func(want string) {
		t.Helper()
		if got := gateState(h, "npm"); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
	state("missing")
	program(t, bin+"/npm", "# another program\nexit 0")
	state("foreign")
	gateWrapper(t, bin+"/npm", "npm", "exit 0")
	state("installed")
	program(t, other+"/npm", "exit 0")
	state("shadowed")
	h.Caller.Set("PATH", t.TempDir())
	state("not-on-path")
	// A link to a wrapper is not the wrapper safe wrote.
	h.Caller.Set("PATH", bin)
	if err := os.Rename(bin+"/npm", bin+"/elsewhere"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("elsewhere", bin+"/npm"); err != nil {
		t.Fatal(err)
	}
	state("foreign")
}

func TestRunnerState(t *testing.T) {
	h, _, _ := testHost(t)
	bin := h.Roots.Bin
	// A directory of shims first on PATH, with a space in its name.
	shims := filepath.Join(t.TempDir(), "with space")
	h.Caller.Set("PATH", shims+":"+bin)
	state := func(want string) {
		t.Helper()
		if got := runnerState(h, "npx"); got.State != want {
			t.Errorf("got %s, want %s", got.State, want)
		}
	}
	state("missing")
	program(t, bin+"/safe-run", "exit 0")
	if err := os.Symlink("safe-run", bin+"/npx"); err != nil {
		t.Fatal(err)
	}
	state("gated")
	shim := program(t, shims+"/npx", "exit 0")
	state("ungated")
	if got := runnerState(h, "npx"); *got.Resolved != shim {
		t.Errorf("resolved %q", *got.Resolved)
	}
	// The shim of a version manager that is safe's own mise wrapper.
	if err := os.Remove(shim); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(bin+"/mise", shim); err != nil {
		t.Fatal(err)
	}
	gateWrapper(t, bin+"/mise", "mise", "exit 0")
	state("ungated")
	gateWrapper(t, bin+"/mise", "mise", "__safe_runner_argv0s=(npx bunx uvx)")
	state("gated-via-mise")
}

func TestSocketCache(t *testing.T) {
	h, _, _ := testHost(t)
	for _, tc := range []struct {
		value, dir string
		refused    bool
	}{
		{"", h.Roots.Cache + "/socket", false},
		{"/var/scores", "/var/scores", false},
		{"~", h.Roots.Home, false},
		{"~/scores", h.Roots.Home + "/scores", false},
		{"scores", h.Roots.Cache + "/socket", true},
		{"/a\x1b[2J", h.Roots.Cache + "/socket", true},
	} {
		raw, err := json.Marshal(map[string]any{"install": map[string]any{"socket": map[string]any{"cache_dir": tc.value}}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(h.Roots.Config+"/run/config.json", raw, 0o600); err != nil {
			t.Fatal(err)
		}
		dir, origin := socketCache(h.Roots, readConfig(h))
		if dir != tc.dir || strings.Contains(origin, "refused") != tc.refused || strings.Contains(origin, "\x1b") {
			t.Errorf("%q gives %s: %q", tc.value, dir, origin)
		}
	}
}

func TestVendorUpdate(t *testing.T) {
	tools := t.TempDir()
	tool := program(t, tools+"/claude", "echo 1.0; echo second line")
	program(t, tools+"/upgrade", `printf '#!/bin/sh\necho "2.0 <%s>"\n' "$1" >"$2"; exit "$3"`)
	h, _, stderr := testHost(t, "PATH="+tools+":/usr/bin:/bin")
	command := []string{"upgrade", "a b", tool, "7"}
	if code := Vendor(h, append([]string{"update", "--preset", "claude", "--reason=new version", "--"}, command...)); code != 7 {
		t.Fatalf("the status of the command is the status of safe: %d, %s", code, stderr())
	}
	raw, err := os.ReadFile(h.Roots.Data + "/vendor/audit.log")
	if err != nil {
		t.Fatal(err)
	}
	var entry vendorEntry
	if err := json.Unmarshal(raw, &entry); err != nil || strings.Count(string(raw), "\n") != 1 {
		t.Fatalf("one JSON line: %v %q", err, raw)
	}
	if entry.Name != "claude" || entry.Path != tool || entry.Reason != "new version" || entry.Code != 7 || entry.Rollback != nil ||
		entry.Before.Version.Output != "1.0" || entry.After.Version.Output != "2.0 <a b>" || *entry.Before.SHA256 == *entry.After.SHA256 ||
		!slices.Equal(entry.Command, command) || !strings.Contains(string(raw), "<a b>") {
		t.Errorf("entry %s", raw)
	}
}

func TestVendorRefusals(t *testing.T) {
	whole := []string{"update", "--name", "x", "--path", "/x", "--reason", "x", "--"}
	for _, tc := range []struct {
		text string
		args []string
	}{
		{"unknown vendor subcommand: x", []string{"x"}},
		{"unknown vendor update flag: --what", []string{"update", "--what", "x"}},
		{"--name requires a value", []string{"update", "--name"}},
		{"unknown vendor preset: x", []string{"update", "--preset", "x"}},
		{"could not find 'claude' on PATH", []string{"update", "--preset", "claude"}},
		{"requires --name (or --preset)", []string{"update", "--path", "/x"}},
		{"requires --path (or --preset)", []string{"update", "--name", "x"}},
		{"requires --reason", whole[:5]},
		{"requires -- COMMAND", whole},
		{"nowhere: command not found", append(whole, "nowhere")},
		{"vendor update command exited 127; audit log: ", append(whole, "nowhere")},
	} {
		h, _, stderr := testHost(t, "PATH=/nonexistent")
		if code := Vendor(h, tc.args); code == 0 || !strings.Contains(stderr(), tc.text) {
			t.Errorf("%v: %d, %s", tc.args, code, stderr())
		}
	}
}

func TestAPathIsShownWhole(t *testing.T) {
	for path, want := range map[string]string{
		"/bin/x": "/bin/x", "/a b  c /x": "/a b  c /x", "/é/x": "/é/x",
		"/a\nb/x": `$'/a\nb/x'`, "/\x1b[2J/x": `$'/\033[2J/x'`,
	} {
		if got := shownPath(path); got != want {
			t.Errorf("%q: got %s, want %s", path, got, want)
		}
	}
}
