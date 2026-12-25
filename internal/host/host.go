// Package host is what every program of safe starts from: the caller's
// environment set aside, the roots record, safe's own tools, its sibling
// programs and the operator's terminal.
//
// A program calls Start once, before anything else, and uses the returned
// Host for every process it runs. Three kinds of process exist and each has
// one way to start:
//
//   - a tool of safe's own (curl, git, gpg): Command. Found in the system
//     directories only, run in an environment that holds nothing of the
//     caller's.
//   - a sibling program of safe: Sibling. Found beside this one, given the
//     caller's environment without the SAFE_* names.
//   - the delegate, or a tool that must see what the delegate will see:
//     AsCaller and ExecDelegate. An absolute path the gate resolved, run in
//     the caller's environment exactly.
package host

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/seam"
	"github.com/superbiche/safe/share"
)

// Exit codes of the refusal contract (docs/contract/agent-contract.json).
const (
	Policy   = 100 // refused by policy
	Operator = 102 // needs the operator's terminal
	Blocked  = 104 // the audit blocked it
)

// Host is the start state of one program run.
type Host struct {
	// Name is the program's own name for messages: safe, safe-run or safe-audit.
	Name string
	// Version is the release of the binary.
	Version string
	// Exe is the resolved program and Dir the directory its siblings are in.
	Exe, Dir string
	Caller   *callerenv.Env
	Roots    roots.Roots

	Stdin, Stdout, Stderr *os.File

	scratch   string // a directory the calling program gave
	deadlines map[string]int
	accepted  []string // the deadline names this run accepted, NAME=value
	network   []string // the operator's proxy and certificate settings
	mirrored  *mirror
}

// Start sets the caller's environment aside, empties the environment of this
// process and loads the roots record. On failure it has printed the refusal
// and code is the exit status.
func Start(name, version string) (h *Host, code int) {
	h, code = beside(name, version)
	if h == nil {
		return nil, code
	}
	h.readDeadlines()
	record, err := roots.Load(h.Dir)
	if err != nil {
		var refusal *roots.Refusal
		if errors.As(err, &refusal) {
			return nil, h.Refuse(Policy, "%s", refusal.Line("safe"))
		}
		return nil, h.Refuse(Policy, "safe: BLOCKED — %v; details: safe explain", err)
	}
	h.Roots = record
	h.readNetwork()
	h.enterToolEnv()
	return h, 0
}

// StartInstaller is Start for the installer: it runs where there is no record
// yet, or one that cannot be read, and chooses the roots itself.
func StartInstaller(name, version string) (h *Host, code int) {
	h, code = beside(name, version)
	if h != nil {
		h.enterToolEnv()
	}
	return h, code
}

// beside is begin for a program that has its siblings beside it.
func beside(name, version string) (*Host, int) {
	h := begin(name, version)
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		return nil, h.Refuse(Policy, "safe: BLOCKED — the program cannot find its own path (%v); re-run install.sh; details: safe doctor", err)
	}
	h.Exe, h.Dir = exe, filepath.Dir(exe)
	return h, 0
}

func begin(name, version string) *Host {
	return &Host{
		Name: name, Version: version, Caller: callerenv.Capture(os.Environ()),
		Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr,
	}
}

// Nothing inherits the caller's environment by omission: a command started
// without one of the functions of this package gets the tools' environment.
func (h *Host) enterToolEnv() {
	os.Clearenv()
	for _, entry := range h.ToolEnv() {
		key, value, _ := strings.Cut(entry, "=")
		os.Setenv(key, value)
	}
}

// Visit is Start for a copy of the program on a machine that has no
// installation of safe, or whose installation is not asked: the scan of
// another machine of the operator. There is no roots record and no store.
// The home, the proxy and the certificates are those of the account's login
// session, which is the operator's own. dir is private to this run and holds
// all it writes.
func Visit(name, version, dir string) *Host {
	h := begin(name, version)
	h.Dir, h.Exe = dir, dir+"/"+name
	h.Roots = roots.Roots{Home: h.Caller.Get("HOME"), Config: dir + "/config", Data: dir + "/data", Cache: dir + "/cache"}
	for _, name := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_FILE", "CURL_CA_BUNDLE"} {
		if value := h.Caller.Get(name); value != "" {
			h.network = append(h.network, name+"="+value)
		}
	}
	h.enterToolEnv()
	return h
}

// Refuse prints one line on stderr and returns the exit code.
func (h *Host) Refuse(code int, format string, args ...any) int {
	h.Errorf(format, args...)
	return code
}

// Errorf prints one line on stderr. No credential of a value is shown: a
// package can be named by an address that holds a password.
func (h *Host) Errorf(format string, args ...any) {
	fmt.Fprintf(h.Stderr, format+"\n", laneredact.Args(args)...)
}

// SystemPath is where safe finds its own tools. It never holds a directory
// of the caller's.
func SystemPath() string {
	if path, ok := seam.Value("system_path"); ok {
		return path
	}
	return "/usr/bin:/bin"
}

// Scratch is the directory for the temporary files safe writes and then
// reads. It is created when a program is about to use it.
func (h *Host) Scratch() string {
	if h.scratch != "" {
		return h.scratch
	}
	return h.Roots.Cache + "/tmp"
}

// UseScratch makes dir the scratch directory: another program of safe started
// this one, owns dir, and removes it.
func (h *Host) UseScratch(dir string) {
	h.scratch = dir
	os.Setenv("TMPDIR", dir)
}

// MkdirTemp creates a private directory under Scratch.
func (h *Host) MkdirTemp(pattern string) (string, error) {
	if err := h.EnsureScratch(); err != nil {
		return "", err
	}
	return os.MkdirTemp(h.Scratch(), pattern)
}

// CreateTemp creates a private file under Scratch.
func (h *Host) CreateTemp(pattern string) (*os.File, error) {
	if err := h.EnsureScratch(); err != nil {
		return nil, err
	}
	return os.CreateTemp(h.Scratch(), pattern)
}

// EnsureScratch creates the scratch directory when it is missing. It refuses
// one of safe's own that is not a directory of this user.
func (h *Host) EnsureScratch() error {
	dir := h.Scratch()
	if h.scratch != "" {
		info, err := os.Stat(dir)
		if err == nil && !info.IsDir() {
			err = fmt.Errorf("%s is not a directory", dir)
		}
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || !ok || int(stat.Uid) != os.Getuid() {
		return fmt.Errorf("%s is not a directory of this user", dir)
	}
	return nil
}

// ToolEnv is the environment of safe's own tools: the C locale, a home that
// cannot hold a file, safe's scratch, the operator's network settings, and
// from the caller only how output looks and the agent markers.
func (h *Host) ToolEnv() []string {
	env := []string{"PATH=" + SystemPath(), "LC_ALL=C", "HOME=/dev/null", "TMPDIR=" + h.Scratch()}
	if mode, _ := seam.Value("env_passthrough"); mode != "" {
		env = h.fixtureEnv(mode, env)
	}
	return append(append(env, h.Caller.ForTools()...), h.network...)
}

// fixtureEnv gives a suite's stub tools their parameters. Test builds only.
func (h *Host) fixtureEnv(mode string, env []string) []string {
	for _, name := range h.Caller.Names() {
		if name == "PATH" || name == "LC_ALL" || name == "TMPDIR" || name == "GIT_DIR" ||
			mode != "all" && strings.HasPrefix(name, "SAFE_") && !strings.HasPrefix(name, "SAFE_TEST_") {
			continue
		}
		if name == "HOME" {
			env[2] = "HOME=" + h.Caller.Get(name)
			continue
		}
		env = append(env, name+"="+h.Caller.Get(name))
	}
	return env
}

// MissingTool is a plain tool the system directories do not hold.
type MissingTool struct{ Name string }

func (m *MissingTool) Error() string {
	return "safe: BLOCKED — " + Remedy(m.Name) + ", then retry; details: safe doctor"
}

// Remedy says that a plain tool is missing and what to install, for a message
// that is not this refusal.
func Remedy(name string) string {
	return fmt.Sprintf("%s is missing: safe looks for its tools only in %s; install %s",
		name, strings.ReplaceAll(SystemPath(), ":", " and "), cmp.Or(Package(name), "the package that provides it"))
}

// Tool finds one of safe's own tools in the system directories. The error is
// a *MissingTool, whose text is the refusal line (exit 100).
func Tool(name string) (string, error) {
	for dir := range strings.SplitSeq(SystemPath(), ":") {
		if path := dir + "/" + name; Executable(path) {
			return path, nil
		}
	}
	return "", &MissingTool{Name: name}
}

// Executable reports whether path is a file this process may execute. Links
// are followed, a directory is not one.
func Executable(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir() && syscall.Access(path, 1) == nil
}

// Package names what to install for a plain tool: the Fedora package, and
// the Debian one where it differs.
func Package(name string) string {
	for _, tool := range share.Tools() {
		switch {
		case tool.Name != name || tool.Class != "plain":
		case tool.Package == tool.Debian:
			return tool.Package
		default:
			return tool.Package + " (Debian: " + tool.Debian + ")"
		}
	}
	return ""
}

// Command prepares one of safe's own tools. A missing tool is reported by
// Run or Start as a *MissingTool.
func (h *Host) Command(ctx context.Context, name string, args ...string) *exec.Cmd {
	path, err := Tool(name)
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Args[0] = name
	cmd.Err = err
	cmd.Env = h.ToolEnv()
	return cmd
}

// Sibling prepares another program of safe: safe, safe-run, safe-audit or
// safe-core, beside this one.
func (h *Host) Sibling(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, h.Dir+"/"+name, args...)
	cmd.Env = h.programEnv()
	return cmd
}

// programEnv is the environment of another program of safe.
func (h *Host) programEnv() []string {
	env := h.Caller.ForProgram(h.accepted)
	if mode, _ := seam.Value("env_passthrough"); mode != "" {
		// A suite puts a stub in the program's place: it reads its parameters.
		for _, name := range h.Caller.Names() {
			given := strings.HasPrefix(name, "SAFE_TEST_") || mode == "all" && strings.HasPrefix(name, "SAFE_")
			if given && !slices.ContainsFunc(h.accepted, func(set string) bool { return strings.HasPrefix(set, name+"=") }) {
				env = append(env, name+"="+h.Caller.Get(name))
			}
		}
	}
	return env
}

// delegateEnv is the environment of the tool behind the gate.
func (h *Host) delegateEnv() []string {
	env := h.Caller.ForDelegate()
	if mode, _ := seam.Value("env_passthrough"); mode == "all" {
		// A suite's stub of that tool gets its parameters. Test builds only.
		for _, name := range h.Caller.Names() {
			if strings.HasPrefix(name, "SAFE_INSTALL_") {
				env = append(env, name+"="+h.Caller.Get(name))
			}
		}
	}
	return env
}

// AsCaller prepares a tool that must see what the delegate will see. path is
// absolute, resolved by the gate.
func (h *Host) AsCaller(ctx context.Context, path string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, path, args...)
	if !filepath.IsAbs(path) {
		cmd.Err = fmt.Errorf("delegate path is not absolute: %q", path)
	}
	cmd.Env = h.delegateEnv()
	return cmd
}

// ExecDelegate replaces this process with the delegate. It returns only when
// that failed, with the shell's status for it.
func (h *Host) ExecDelegate(path string, args ...string) int {
	return h.ExecDelegateAs(path, path, args...)
}

// ExecDelegateAs is ExecDelegate under another argv[0], which is how a version
// manager knows the tool it stands for.
func (h *Host) ExecDelegateAs(argv0, path string, args ...string) int {
	return h.exec(argv0, path, args, h.delegateEnv())
}

// ExecSibling replaces this process with another program of safe.
func (h *Host) ExecSibling(name string, args ...string) int {
	path := h.Dir + "/" + name
	return h.exec(path, path, args, h.programEnv())
}

func (h *Host) exec(argv0, path string, args, env []string) int {
	err := syscall.Exec(path, append([]string{argv0}, args...), env)
	h.Errorf("safe: cannot start %s: %v", path, err)
	if errors.Is(err, os.ErrNotExist) {
		return 127
	}
	return 126
}

// ExitCode is the shell's reading of a finished command: its status, 128
// plus the signal, 127 when it was not found and 126 when it cannot start.
func ExitCode(err error) int {
	if err == nil {
		return 0
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			return 128 + int(status.Signal())
		}
		return exit.ExitCode()
	}
	var missing *MissingTool
	if errors.As(err, &missing) || errors.Is(err, os.ErrNotExist) {
		return 127
	}
	return 126
}

// Deadline is the caller's value of a deadline name in seconds, or safe's
// own default. A caller can lengthen a deadline, never shorten it.
func (h *Host) Deadline(name string) int {
	if value, ok := h.deadlines[name]; ok {
		return value
	}
	return DefaultDeadline(name)
}

// Lengthen applies a deadline another program of safe gave as an option. A
// value below the default is dropped, as one of the environment is, and takes
// that one away with it.
func (h *Host) Lengthen(option, name string, seconds int) {
	floor := DefaultDeadline(name)
	if _, ok := seam.Value("deadline_floor"); ok {
		floor = 0
	}
	if seconds < floor {
		h.Errorf("safe: %s %d is below the %d seconds safe uses when it is not set; a caller can lengthen a deadline, never shorten it: the default applies", option, seconds, floor)
		delete(h.deadlines, name)
		return
	}
	if h.deadlines == nil {
		h.deadlines = map[string]int{}
	}
	h.deadlines[name] = seconds
}

// DeadlineSet reports whether the caller lengthened a deadline.
func (h *Host) DeadlineSet(name string) bool {
	_, ok := h.deadlines[name]
	return ok
}

// Verbose reports whether the caller asked for progress lines.
func (h *Host) Verbose() bool { return h.Caller.Get("SAFE_AUDIT_VERBOSE") == "1" }

// DefaultDeadline is the value safe uses when a name is not set, which is
// also the floor of what a caller may ask for.
func DefaultDeadline(name string) int {
	switch name {
	case "SAFE_AUDIT_SOCKET_TIMEOUT":
		return 15
	case "SAFE_AUDIT_SOCKET_FRESH_SCAN_TIMEOUT", "SAFE_HOST_ALLOW_REVIEW_TIMEOUT", "SAFE_RUN_PREFLIGHT_TIMEOUT":
		return 90
	case "SAFE_AUDIT_SSH_CONNECT_TIMEOUT":
		return 10
	case "SAFE_INSTALL_TIMEOUT_SECONDS":
		return 730
	}
	return 0
}

const lowestDeadline = 5

func (h *Host) readDeadlines() {
	h.deadlines = map[string]int{}
	lowest, defaults := lowestDeadline, true
	if value, ok := seam.Value("deadline_floor"); ok {
		lowest, _ = strconv.Atoi(value)
		defaults = false
	}
	for _, name := range callerenv.Deadlines {
		value := h.Caller.Get(name)
		if value == "" {
			continue
		}
		if name == "SAFE_AUDIT_VERBOSE" {
			h.accepted = append(h.accepted, name+"="+value)
			continue
		}
		floor := lowest
		if defaults {
			floor = max(floor, DefaultDeadline(name))
		}
		seconds, ok := digits(value)
		switch {
		case ok && seconds >= floor:
			h.deadlines[name] = seconds
			h.accepted = append(h.accepted, name+"="+value)
		case ok && seconds >= lowest:
			h.Errorf("safe: %s=%s is below the %d seconds safe uses when it is not set; a caller can lengthen a deadline, never shorten it: the default applies", name, value, floor)
		default:
			h.Errorf("safe: %s=%s is outside %d..99999 seconds; the default applies", name, oneLine(value), lowest)
		}
	}
}

func digits(value string) (int, bool) {
	if len(value) == 0 || len(value) > 5 || strings.Trim(value, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.Atoi(value)
	return n, err == nil
}

func oneLine(value string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return '?'
		}
		return r
	}, value)
}
