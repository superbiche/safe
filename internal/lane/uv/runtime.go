//go:build linux

package uv

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
)

// runtime is the uv and the interpreter of every run of one command, found
// once in the project's context and started by absolute path.
type runtime struct {
	run *lane.Run
	uv  string
	// python is the interpreter the environment is made with, and version its
	// major and minor number.
	python, version string
	// still is the interpreter a uv gets that works before the judgement.
	still string
	// env is the whole environment of uv: nothing is inherited that
	// environment does not name.
	env []string
	// cache is safe's: what is in it, a uv of the lane fetched and checked
	// against the digests of a lockfile.
	cache string
}

var errNoUV = errors.New("no non-wrapper uv on PATH, or none that answers in this project")

func plainProgram(path string) bool {
	info, err := os.Stat(path)
	return filepath.IsAbs(path) && err == nil && info.Mode().IsRegular() && host.Executable(path)
}

// --- the environment ----------------------------------------------------------

// carriedNames are the variables of the caller that every uv of the lane gets:
// its locale, how it reaches a registry, and uv's own that change what is
// resolved or how, as an option would.
var carriedNames = strings.Fields(`HOME USER LOGNAME LANG LANGUAGE TZ TMPDIR XDG_CONFIG_HOME XDG_DATA_HOME XDG_CONFIG_DIRS NETRC
	SSL_CERT_FILE SSL_CERT_DIR SSL_CLIENT_CERT HTTP_PROXY HTTPS_PROXY NO_PROXY ALL_PROXY http_proxy https_proxy no_proxy all_proxy
	UV_HTTP_TIMEOUT UV_REQUEST_TIMEOUT UV_HTTP_CONNECT_TIMEOUT UV_HTTP_RETRIES UV_CONCURRENT_DOWNLOADS UV_CONCURRENT_INSTALLS UV_SYSTEM_CERTS UV_NATIVE_TLS
	UV_RESOLUTION UV_PRERELEASE UV_FORK_STRATEGY UV_INDEX_STRATEGY UV_COMPILE_BYTECODE UV_OFFLINE UV_NO_SOURCES UV_NO_SOURCES_PACKAGE UV_NO_CONFIG
	UV_PYTHON_PREFERENCE UV_MANAGED_PYTHON UV_NO_MANAGED_PYTHON UV_PYTHON_INSTALL_DIR UV_CREDENTIALS_DIR UV_KEYRING_PROVIDER
	UV_NO_DEV UV_NO_GROUP UV_NO_DEFAULT_GROUPS UV_NO_EDITABLE UV_EXCLUDE_NEWER
	UV_INDEX UV_DEFAULT_INDEX UV_INDEX_URL UV_EXTRA_INDEX_URL`)

// keyringNames are what the keyring program needs to reach the operator's
// session.
var keyringNames = []string{"DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "DISPLAY", "WAYLAND_DISPLAY"}

// places are the variables that name something uv reads when it starts. Such a
// place may be the operator's, never the project's.
var places = []string{"HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CONFIG_DIRS", "NETRC", "SSL_CERT_FILE", "SSL_CERT_DIR", "SSL_CLIENT_CERT",
	"UV_CONFIG_FILE", "UV_CREDENTIALS_DIR", "UV_PYTHON_INSTALL_DIR"}

// elsewhere are the variables with which uv would install something else than
// the lane judges.
var elsewhere = []string{"UV_CONFIG_FILE", "UV_INSECURE_HOST", "UV_FIND_LINKS", "UV_NO_INDEX", "UV_NO_BINARY", "UV_NO_BINARY_PACKAGE",
	"UV_NO_BUILD_ISOLATION", "UV_PROJECT_ENVIRONMENT"}

// startup is the first variable that has uv read in a place the lane does not
// allow.
func startup(env *callerenv.Env, project string) string {
	for _, name := range places {
		for _, part := range filepath.SplitList(env.Get(name)) {
			if part != "" && (!filepath.IsAbs(part) || lane.Inside(part, project)) {
				return name
			}
		}
	}
	return ""
}

// redirected is the first of these variables that says something, empty
// without one.
func redirected(r *lane.Run) string {
	env := r.Gate.Host.Caller
	for _, name := range elsewhere {
		value := env.Get(name)
		if value == "" || name == "UV_PROJECT_ENVIRONMENT" && filepath.Clean(value) == treeName {
			continue
		}
		return name
	}
	return ""
}

// StartupInput: uv reads its settings before the lane can look at them.
func (c *command) StartupInput(r *lane.Run) bool {
	return startup(r.Gate.Host.Caller, r.Project) != ""
}

// environment builds the one environment of uv. The settings that a variable
// decides are decided here, so that the project's own cannot move uv's cache
// or have it fetch an interpreter.
func (rt *runtime) environment(cache string, keyring bool, credentials []string) {
	rt.environmentFor(rt.run.Project, cache, keyring, credentials)
}

func (rt *runtime) environmentFor(project, cache string, keyring bool, credentials []string) {
	caller := rt.run.Gate.Host.Caller
	rt.cache, rt.env = cache, []string{"PATH=" + rt.path(project)}
	for _, name := range caller.Names() {
		if slices.Contains(carriedNames, name) || strings.HasPrefix(name, "LC_") || slices.Contains(credentials, name) ||
			keyring && slices.Contains(keyringNames, name) {
			value := caller.Get(name)
			rt.env = append(rt.env, name+"="+value)
			if value != "" && slices.Contains(credentials, name) {
				rt.run.Conceal(value)
			}
		}
	}
	rt.env = append(rt.env, "UV_CACHE_DIR="+cache, "UV_PYTHON_DOWNLOADS=never", "UV_NO_PROGRESS=1", "UV_LINK_MODE="+linkMode(cache, project),
		"NO_COLOR=1", "UV_NO_WRAP=1",
		// A clone is no way to a package of the lane, and git never asks.
		"GIT_ALLOW_PROTOCOL=https", "GIT_TERMINAL_PROMPT=0")
	if rt.python != "" {
		rt.env = append(rt.env, "UV_PYTHON="+rt.python)
	}
}

// path is where uv looks for interpreters and for the keyring: the caller's
// PATH, without what lies in the project. A version manager's shims answer by
// the directory they are started in, so the interpreter the manager has for
// the project takes their place.
func (rt *runtime) path(project string) string {
	var dirs []string
	add := func(dir string) {
		if !slices.Contains(dirs, dir) {
			dirs = append(dirs, dir)
		}
	}
	for _, dir := range filepath.SplitList(rt.run.Gate.Host.Caller.Get("PATH")) {
		real := lane.Physical(dir)
		if !filepath.IsAbs(dir) || real == "" || lane.Inside(real, project) {
			continue
		}
		if isMiseShimDir(rt.run.Gate, real) {
			if python, why := lane.Program(rt.run.Gate, rt.run.Child, "python3", project); why == "" && python != "" && !lane.Inside(python, project) {
				if target, err := filepath.EvalSymlinks(python); err == nil && filepath.Base(target) != "mise" {
					add(filepath.Dir(python))
				}
			}
			continue
		}
		add(dir)
	}
	for _, dir := range []string{"/usr/local/bin", "/usr/bin", "/bin"} {
		add(dir)
	}
	return strings.Join(dirs, ":")
}

func isMiseShimDir(g *gate.Gate, dir string) bool {
	for _, name := range []string{"python3", "python"} {
		p := dir + "/" + name
		if target, err := filepath.EvalSymlinks(p); err == nil && filepath.Base(target) == "mise" {
			return true
		}
		if g.Wrapped(p) {
			return true
		}
	}
	return false
}

// linkMode is how uv brings files from the cache into a tree. A hard link
// would let an edit in the project change the cache, and every later project
// with it. A clone shares the blocks only until one side is written; where the
// file system has none, uv copies.
func linkMode(cache, project string) string {
	const clone = 0x40049409 // FICLONE
	from, err := os.CreateTemp(cache, ".probe-")
	if err != nil {
		return "copy"
	}
	defer os.Remove(from.Name())
	defer from.Close()
	from.WriteString("probe")
	// The project gets nothing before publication, so the question is only
	// whether it is on the same file system.
	to, err := os.CreateTemp(cache, ".probe-")
	if err != nil {
		return "copy"
	}
	defer os.Remove(to.Name())
	defer to.Close()
	var a, b syscall.Statfs_t
	if syscall.Statfs(cache, &a) != nil || syscall.Statfs(project, &b) != nil || a.Fsid != b.Fsid {
		return "copy"
	}
	if _, _, failed := syscall.Syscall(syscall.SYS_IOCTL, to.Fd(), clone, from.Fd()); failed != 0 {
		return "copy"
	}
	return "clone"
}

// --- running uv ---------------------------------------------------------------

// uvLimit ends a uv that will not end.
const uvLimit = time.Hour

// start runs uv in a directory, with variables of its own on top of the
// environment. said is all it printed, and out what it printed as its result.
func (rt *runtime) start(dir string, more []string, args ...string) (said, out []byte, code int) {
	cmd := &exec.Cmd{Path: rt.uv, Args: append([]string{rt.uv}, args...), Dir: dir, Env: slices.Concat(rt.env, more)}
	var all sharedBuffer
	var result bytes.Buffer
	cmd.Stdout, cmd.Stderr = io.MultiWriter(&all, &result), &all
	code = rt.run.Child(cmd, uvLimit)
	return all.Bytes(), result.Bytes(), code
}

// plan runs a uv that works before the judgement: nothing it starts may run
// code of a package or of the project. --no-build alone does not hold that.
// Since 0.12.20 uv builds the project's own packages in spite of it when it
// needs their metadata, with build requirements that nobody judged. It builds
// with the interpreter of the project's environment when there is one, so that
// environment is the still one too.
func (rt *runtime) plan(dir string, args ...string) (said, out []byte, code int) {
	return rt.start(dir, []string{"UV_NO_BUILD_ISOLATION=1", "UV_PYTHON=" + rt.still, "UV_PROJECT_ENVIRONMENT=" + path.Dir(path.Dir(rt.still))}, args...)
}

// stillSaid is what a build ends with that plan stopped.
const stillSaid = "safe: nothing is built before the plan is judged"

// stopBuilds makes the interpreter for plan: an environment without a package,
// so without a build backend, that ends as it starts. uv asks an interpreter
// what it is in Python's isolated mode, which is the one thing it answers. A
// uv that asks in another way gets no answer, and no plan is made.
func (c *command) stopBuilds(r *lane.Run) *lane.Stop {
	if c.rt.still != "" {
		return nil
	}
	tree := r.Scratch + "/still"
	said, _, code := c.rt.start("/", nil, "venv", "--quiet", "--no-project", "--python", c.rt.python, "--", tree)
	if code != 0 {
		return failed(r, "uv cannot make an environment with "+c.rt.python, said, code, "fix the cause uv printed and retry")
	}
	sites, _ := filepath.Glob(tree + "/lib/*/site-packages")
	if len(sites) != 1 || lane.WriteFile(sites[0]+"/safe.pth", []byte("import sys; sys.flags.isolated or sys.exit("+strconv.Quote(stillSaid)+")\n")) != nil {
		return lane.Broken("cannot prepare lane storage", "fix temporary storage and retry")
	}
	c.rt.still = tree + "/bin/python"
	return nil
}

// sharedBuffer takes both streams of a child, which arrive in parallel.
type sharedBuffer struct {
	turn sync.Mutex
	text bytes.Buffer
}

func (b *sharedBuffer) Write(p []byte) (int, error) {
	b.turn.Lock()
	defer b.turn.Unlock()
	return b.text.Write(p)
}

func (b *sharedBuffer) Bytes() []byte { return b.text.Bytes() }

var versionLine = regexp.MustCompile(`(?m)^uv ([0-9]+)\.([0-9]+)\.([0-9]+)`)

// askVersion holds uv to the releases whose options the lane uses.
func (c *command) askVersion(r *lane.Run) *lane.Stop {
	said, _, code := c.rt.start("/", nil, "--version")
	found := versionLine.FindSubmatch(said)
	if code != 0 || found == nil {
		return failed(r, "the selected uv does not answer its own version", said, max(code, 1), "repair that uv and retry")
	}
	major, _ := strconv.Atoi(string(found[1]))
	minor, _ := strconv.Atoi(string(found[2]))
	if major == 0 && minor < 11 {
		return c.here(r, "uv "+string(found[1])+"."+string(found[2])+" (the lane follows uv 0.11 and later)")
	}
	return nil
}

// maxDiagnostic is how many of uv's lines a failure shows. An unsolvable set
// of requirements takes some tens.
const maxDiagnostic = 40

// say shows the end of what uv said, and reports whether it said anything.
func say(r *lane.Run, said []byte) bool {
	var lines []string
	for line := range strings.Lines(string(said)) {
		if text := strings.TrimRight(line, "\r\n"); strings.TrimSpace(laneredact.Text(text)) != "" {
			lines = append(lines, "uv: "+text)
		}
	}
	if len(lines) == 0 {
		return false
	}
	r.SayText(strings.Join(lines[max(0, len(lines)-maxDiagnostic):], "\n"))
	return true
}

// failed says why and stops with uv's status.
func failed(r *lane.Run, what string, said []byte, code int, todo string) *lane.Stop {
	where := "uv's own output is above"
	if !say(r, said) {
		where = "uv printed nothing"
	}
	return lane.Refuse(code, what+" (uv exit "+strconv.Itoa(code)+"); "+where, todo)
}

// --- the interpreter ----------------------------------------------------------

// pin is a request for an interpreter that names a version. uv also takes a
// path or the name of a program there, and starts it: a file of the project
// must not choose what runs before anything is judged.
var pin = regexp.MustCompile(`\A(?:(?:cpython|pypy|graalpy|python)[-@]?)?[0-9]+(?:\.[0-9]+){0,2}(?:(?:a|b|rc)[0-9]+)?(?:t|\+[a-z]+)?(?:-[a-z]+-[a-z0-9_]+-[a-z0-9]+)?\z|\A[<>=!~0-9., *]+\z`)

// pinned is the interpreter that the first .python-version from a directory up
// to the project's root asks for, and the file.
func pinned(from, root string) (request, name string) {
	for dir := from; ; dir = filepath.Dir(dir) {
		for _, base := range []string{".python-version", ".python-versions"} {
			raw, err := os.ReadFile(dir + "/" + base)
			if err != nil {
				continue
			}
			for text := range strings.Lines(string(raw)) {
				if text = strings.TrimSpace(text); text != "" && text[0] != '#' {
					return text, dir + "/" + base
				}
			}
		}
		if dir == root || len(dir) <= len(root) {
			return "", ""
		}
	}
}

// isPathRequest reports whether a --python / UV_PYTHON value names a file path
// rather than a version or bare executable name.
func isPathRequest(request string) bool {
	return strings.Contains(request, "/") || request == "." || request == ".."
}

// choosePython finds the interpreter of the environment as uv would: what the
// command asks for, then the project's .python-version, then the operator's
// global one, then the version of the environment that is there, always within
// the project's requires-python. None is ever downloaded, and no path below
// the project is ever handed to uv.
func (c *command) choosePython(r *lane.Run, requires, snapshot string) *lane.Stop {
	if c.rt.python != "" {
		return nil
	}
	request, from := c.line.python, "the command"
	if request == "" {
		request, from = pinned(c.start, r.Project)
	}
	if request == "" {
		if dir := c.rt.config(); dir != "" {
			request, from = pinned(dir, dir)
		}
	}
	var asks []string
	if request != "" {
		if from == "the command" {
			if isPathRequest(request) {
				candidate := join(c.directory, request)
				if lane.Inside(candidate, r.Project) {
					return r.Unsupported("a Python interpreter that lies in the project").As(lane.CommandForm)
				}
				request = candidate
			}
		} else if inside, own := rel(r.Project, from); own {
			if !pin.MatchString(request) {
				r.Collect("a "+filepath.Base(from)+" that names a program instead of a version, which uv would start", inside)
				return c.decide(r, snapshot)
			}
		} else if isPathRequest(request) {
			candidate := join(c.rt.config(), request)
			if lane.Inside(candidate, r.Project) {
				return r.Unsupported("a Python interpreter that lies in the project").As(lane.CommandForm)
			}
			request = candidate
		}
		asks = []string{request}
	} else {
		if have := environmentVersion(r.Project + "/" + treeName); have != "" {
			asks = append(asks, strings.TrimPrefix(requires+",=="+have+".*", ","))
		}
		asks = append(asks, requires)
	}
	var out []byte
	code := 0
	for _, ask := range asks {
		words := append([]string{"python", "find", "--system"}, c.line.pythonOptions...)
		if ask != "" {
			words = append(words, "--", ask)
		}
		if _, out, code = c.rt.start("/", nil, words...); code == 0 {
			break
		}
	}
	if code != 0 {
		what := "a Python that is not on this machine, which the lane does not download (" + from + " asks for " + request + ")"
		if request == "" {
			what = "a Python that is not on this machine, which the lane does not download (the project asks for " + requires + ")"
		}
		if base := filepath.Base(from); request != "" && strings.HasPrefix(base, ".python-version") {
			if inside, own := rel(r.Project, from); own {
				r.Collect(what, inside)
				return c.decide(r, snapshot)
			}
		}
		if c.line.python == "" && (request != "" || c.headManifest(r, r.Project).Table.Table("project").Text("requires-python") == c.root.Table.Table("project").Text("requires-python")) {
			return c.here(r, what)
		}
		return c.beyond(r, what)
	}
	chosen := strings.TrimSpace(string(out))
	real, err := filepath.EvalSymlinks(chosen)
	if err != nil || !plainProgram(real) || lane.Inside(real, r.Project) {
		return r.Unsupported("a Python interpreter that lies in the project").As(lane.CommandForm)
	}
	_, out, code = c.rt.start("/", nil, "python", "find", "--system", "--show-version", "--", chosen)
	if m := pythonNumber.FindStringSubmatch(string(out)); code == 0 && m != nil {
		c.rt.version = m[1]
	} else {
		return lane.Broken("the version of the interpreter "+chosen+" cannot be read", "repair it and retry")
	}
	c.rt.python = chosen
	c.rt.env = append(c.rt.env, "UV_PYTHON="+c.rt.python)
	return nil
}

var pythonNumber = regexp.MustCompile(`\A([0-9]+\.[0-9]+)`)

// environmentVersion is the major and minor version of the interpreter a
// virtual environment was made with, empty without one.
func environmentVersion(tree string) string {
	raw, err := os.ReadFile(tree + "/pyvenv.cfg")
	if err != nil {
		return ""
	}
	for line := range strings.Lines(string(raw)) {
		key, value, _ := strings.Cut(line, "=")
		if key = strings.TrimSpace(key); key == "version_info" || key == "version" {
			if m := pythonNumber.FindStringSubmatch(strings.TrimSpace(value)); m != nil {
				return m[1]
			}
		}
	}
	return ""
}

// config is the operator's directory of uv settings, from the roots record
// rather than the caller's environment.
func (rt *runtime) config() string {
	if home := rt.run.Gate.Host.Roots.Home; home != "" {
		return home + "/.config/uv"
	}
	return ""
}

// join is a path the caller wrote, from the directory uv works in.
func join(dir, name string) string {
	if filepath.IsAbs(name) {
		return name
	}
	return dir + "/" + name
}
