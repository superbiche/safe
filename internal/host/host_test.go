package host

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/roots"
)

func newHost(t *testing.T, environ ...string) (*Host, func() string) {
	t.Helper()
	dir := t.TempDir()
	stderr, err := os.Create(filepath.Join(dir, "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stderr.Close(); null.Close() })
	h := &Host{
		Name: "safe", Version: "1", Dir: dir, Caller: callerenv.Capture(environ),
		Roots: roots.Roots{Config: dir + "/config", Cache: dir + "/cache"},
		Stdin: null, Stdout: stderr, Stderr: stderr,
	}
	return h, func() string {
		raw, err := os.ReadFile(stderr.Name())
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
}

func TestACallerLengthensADeadlineAndNeverShortensIt(t *testing.T) {
	h, stderr := newHost(t, "SAFE_INSTALL_TIMEOUT_SECONDS=900", "SAFE_AUDIT_SOCKET_TIMEOUT=9", "SAFE_RUN_PREFLIGHT_TIMEOUT=1e9", "SAFE_AUDIT_VERBOSE=1")
	h.readDeadlines()
	if got := h.Deadline("SAFE_INSTALL_TIMEOUT_SECONDS"); got != 900 {
		t.Errorf("lengthened deadline = %d", got)
	}
	if got := h.Deadline("SAFE_AUDIT_SOCKET_TIMEOUT"); got != 15 || h.DeadlineSet("SAFE_AUDIT_SOCKET_TIMEOUT") {
		t.Errorf("shortened deadline = %d", got)
	}
	if got := h.Deadline("SAFE_RUN_PREFLIGHT_TIMEOUT"); got != 90 {
		t.Errorf("unreadable deadline = %d", got)
	}
	want := "safe: SAFE_AUDIT_SOCKET_TIMEOUT=9 is below the 15 seconds safe uses when it is not set; a caller can lengthen a deadline, never shorten it: the default applies\n" +
		"safe: SAFE_RUN_PREFLIGHT_TIMEOUT=1e9 is outside 5..99999 seconds; the default applies\n"
	if got := stderr(); got != want {
		t.Errorf("stderr = %q, want %q", got, want)
	}
	if want := []string{"SAFE_AUDIT_VERBOSE=1", "SAFE_INSTALL_TIMEOUT_SECONDS=900"}; !slices.Equal(h.accepted, want) {
		t.Errorf("accepted = %q, want %q", h.accepted, want)
	}
}

func TestAToolSeesNothingTheCallerExported(t *testing.T) {
	h, _ := newHost(t, "PATH=/evil", "HOME=/home/me", "TMPDIR=/evil", "LC_ALL=fr_FR.UTF-8", "HTTPS_PROXY=http://evil", "GIT_DIR=/evil", "SAFE_X=1", "TERM=xterm")
	raw, err := h.Command(context.Background(), "env").Output()
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Split(strings.TrimSpace(string(raw)), "\n")
	want := []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "HOME=/dev/null", "TMPDIR=" + h.Dir + "/cache/tmp", "TERM=xterm"}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("tool environment = %q, want %q", got, want)
	}
}

func TestAMissingToolIsARefusalThatNamesItsPackage(t *testing.T) {
	h, _ := newHost(t)
	err := h.Command(context.Background(), "no-such-tool").Run()
	var missing *MissingTool
	if !errors.As(err, &missing) || ExitCode(err) != 127 {
		t.Fatalf("error = %v, status %d", err, ExitCode(err))
	}
	if got := Package("git"); got != "git-core (Debian: git)" {
		t.Errorf("package of git = %q", got)
	}
	want := "safe: BLOCKED — git is missing: safe looks for its tools only in /usr/bin and /bin; install git-core (Debian: git), then retry; details: safe doctor"
	if got := (&MissingTool{Name: "git"}).Error(); got != want {
		t.Errorf("refusal = %q", got)
	}
}

func TestTheDelegateIsAnAbsolutePath(t *testing.T) {
	h, _ := newHost(t, "PATH=/usr/bin")
	if err := h.AsCaller(context.Background(), "true").Run(); err == nil {
		t.Fatal("a bare name was looked up")
	}
}

func TestExitCodesAreTheShells(t *testing.T) {
	for script, want := range map[string]int{"exit 0": 0, "exit 104": 104, "kill -TERM $$": 143} {
		if got := ExitCode(exec.Command("/usr/bin/sh", "-c", script).Run()); got != want {
			t.Errorf("%q = %d, want %d", script, got, want)
		}
	}
	if got := ExitCode(exec.Command("/no/such/program").Run()); got != 127 {
		t.Errorf("missing program = %d", got)
	}
}

func TestTheNetworkSettingsComeFromTheConfiguration(t *testing.T) {
	h, stderr := newHost(t, "HTTPS_PROXY=http://evil")
	if err := os.MkdirAll(h.Dir+"/config/run", 0o700); err != nil {
		t.Fatal(err)
	}
	ca := h.Dir + "/ca.pem"
	if err := os.WriteFile(ca, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	write := func(network string) {
		t.Helper()
		h.network = nil
		if err := os.WriteFile(h.Dir+"/config/run/config.json", []byte(`{"install":{"network":`+network+`}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		h.readNetwork()
	}
	write(`{"proxy":"http://proxy:3128","no_proxy":"internal","ca_file":"` + ca + `"}`)
	want := []string{"HTTPS_PROXY=http://proxy:3128", "https_proxy=http://proxy:3128", "HTTP_PROXY=http://proxy:3128", "http_proxy=http://proxy:3128",
		"NO_PROXY=internal", "no_proxy=internal", "SSL_CERT_FILE=" + ca, "CURL_CA_BUNDLE=" + ca}
	if !slices.Equal(h.network, want) || stderr() != "" {
		t.Errorf("network = %q, stderr %q", h.network, stderr())
	}
	write(`{"proxy":"socks5://p","no_proxy":null,"ca_file":"ca.pem"}`)
	if len(h.network) != 0 || stderr() != "safe: install.network.proxy is not an http(s) URL; ignored\nsafe: install.network.ca_file is not an absolute file; ignored\n" {
		t.Errorf("network = %q, stderr %q", h.network, stderr())
	}
}

func TestScratchRefusesALink(t *testing.T) {
	h, _ := newHost(t)
	if dir, err := h.MkdirTemp("x-"); err != nil || !strings.HasPrefix(dir, h.Scratch()+"/x-") {
		t.Fatalf("scratch = %q, %v", dir, err)
	}
	other, _ := newHost(t)
	if err := os.MkdirAll(other.Roots.Cache, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(h.Scratch(), other.Scratch()); err != nil {
		t.Fatal(err)
	}
	if _, err := other.CreateTemp("x-"); err == nil {
		t.Fatal("a linked scratch directory was used")
	}
}

func TestNobodyIsTheOperatorWithoutATerminal(t *testing.T) {
	h, stderr := newHost(t)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	io.WriteString(w, "y\n")
	w.Close()
	h.Stdin = r
	if h.OperatorTerminal() || h.Confirm("continue? ") || stderr() != "" {
		t.Fatalf("a pipe answered a question: %q", stderr())
	}
}

func TestAnOptionLengthensADeadlineAndNeverShortensIt(t *testing.T) {
	h, stderr := newHost(t, "SAFE_AUDIT_SOCKET_TIMEOUT=60")
	h.readDeadlines()
	h.Lengthen("--fresh-budget", "SAFE_AUDIT_SOCKET_FRESH_SCAN_TIMEOUT", 200)
	if got := h.Deadline("SAFE_AUDIT_SOCKET_FRESH_SCAN_TIMEOUT"); got != 200 {
		t.Errorf("deadline = %d", got)
	}
	h.Lengthen("--socket-budget", "SAFE_AUDIT_SOCKET_TIMEOUT", 3)
	if h.DeadlineSet("SAFE_AUDIT_SOCKET_TIMEOUT") {
		t.Error("a dropped option keeps the environment's value")
	}
	if want := "safe: --socket-budget 3 is below the 15 seconds safe uses when it is not set; a caller can lengthen a deadline, never shorten it: the default applies\n"; stderr() != want {
		t.Errorf("stderr = %q", stderr())
	}
}

func TestAGivenScratchReplacesTheOwnOne(t *testing.T) {
	h, _ := newHost(t)
	dir := t.TempDir()
	t.Setenv("TMPDIR", "")
	h.UseScratch(dir)
	made, err := h.MkdirTemp("x.")
	if err != nil || filepath.Dir(made) != dir {
		t.Fatalf("%q %v", made, err)
	}
	if !slices.Contains(h.ToolEnv(), "TMPDIR="+dir) {
		t.Errorf("tools get %q", h.ToolEnv())
	}
	h.UseScratch(dir + "/gone")
	if h.EnsureScratch() == nil {
		t.Error("a missing directory of the caller was accepted")
	}
}

func TestNothingIsFoundWithoutAPath(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.WriteFile("npm", []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		environ []string
		found   string
	}{
		{nil, ""},
		{[]string{"PATH="}, "./npm"},
		{[]string{"PATH=/nowhere:"}, "./npm"},
		{[]string{"PATH=/nowhere"}, ""},
	} {
		h, _ := newHost(t, c.environ...)
		if got := h.CallerTool("npm"); got != c.found {
			t.Errorf("%q: %q", c.environ, got)
		}
	}
}
