//go:build linux

package npm

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/seam"
)

// runtime is the Node and the npm of every run of one command, found once in
// the project's context: what the caller's npm would be there. Each phase
// starts that pair by its absolute path, whatever directory it runs in, so no
// version manager decides again.
type runtime struct {
	gate  *gate.Gate
	child runner
	// scratch holds the probe and its documents.
	scratch string

	// npm is the command: node and npm-cli.js, or the launcher of a version
	// manager. node runs the lane's own script, and dir is npm's directory.
	npm       []string
	node, dir string
	// env is the whole environment of the pair. Nothing is inherited that
	// environment does not name.
	env []string

	version string
	// allowRemote: this npm defines the option of that name.
	allowRemote bool
}

// runner runs a command to its end and returns its status: the lane's own,
// which a signal ends, or a plain one for safe doctor.
type runner func(cmd *exec.Cmd, limit time.Duration) int

// noGit is what npm is told to start for git: a git source is no package of a
// registry, and nothing of it can be judged.
const noGit = "/bin/false"

var errNoNpm = errors.New("no non-wrapper npm on PATH, or none that answers in this project")

// unfit is an npm that is there and that the lane cannot follow.
type unfit struct{ why string }

func (u unfit) Error() string { return u.why }

func outsideManager(launcher string) error {
	return unfit{"a version manager's npm answer outside the manager's installation directory (" + filepath.Base(launcher) + ")"}
}

// resolve finds the pair. Two forms are followed, and nothing else:
//
//   - npm's own command file, or a link to it, run by the Node beside the link;
//   - the launcher of a version manager in its installation directory, with its
//     Node beside it. The launcher is run as it is.
//
// The manager is reached through its shim, or vouches for the launcher that
// PATH names when an activated shell has the installation itself on PATH.
func (rt *runtime) resolve(project string) error {
	path, shim, err := rt.gate.Lookup("npm")
	if err != nil {
		return errNoNpm
	}
	if shim {
		return rt.resolveShim(path, project)
	}
	launcher, err := absolute(rt.gate, path)
	if err != nil || !plainProgram(launcher) {
		return errNoNpm
	}
	real, err := filepath.EvalSymlinks(launcher)
	if err != nil {
		return errNoNpm
	}
	node := filepath.Join(filepath.Dir(launcher), "node")
	if filepath.Base(real) == "npm-cli.js" && host.Executable(node) {
		rt.npm, rt.node = []string{node, real}, node
		if rt.dir, err = filepath.EvalSymlinks(filepath.Dir(real) + "/.."); err != nil {
			return unfit{"npm's own directory cannot be found"}
		}
		return nil
	}
	// The manager only vouches: its answer must be this same file, and then
	// nothing of its spelling is used. The Node and the npm beside another
	// name of the file could be the project's.
	answer, err := rt.askManager(project)
	var why unfit
	if errors.As(err, &why) {
		return why
	}
	if err != nil || !plainProgram(answer) || !sameFile(answer, launcher) {
		return unfit{"an npm launcher the lane cannot follow (it is neither a version manager's launcher nor npm's own CLI file with a Node beside it): " + filepath.Base(launcher)}
	}
	return rt.launcher(launcher)
}

// resolveShim asks the manager behind the shim which npm it runs here. The
// answer must lie in the installation directory beside the shims, read through
// every link: nothing the project or the environment says can move it.
func (rt *runtime) resolveShim(shim, project string) error {
	if !filepath.IsAbs(shim) {
		return unfit{"a version manager's shim found through a relative PATH entry"}
	}
	const unknown = "a version manager's shim whose installation directory cannot be established"
	shims := strings.TrimRight(shim[:strings.LastIndexByte(shim, '/')], "/")
	// Through a link, the directory that ".." names is not the one the
	// spelling shows.
	if !strings.HasSuffix(shims, "/shims") || strings.Contains(shims+"/", "/../") {
		return unfit{unknown}
	}
	installs, err := filepath.EvalSymlinks(strings.TrimSuffix(shims, "/shims") + "/installs")
	if err != nil || installs == "/" {
		return unfit{unknown}
	}
	answer, err := rt.askManager(project)
	var why unfit
	if errors.As(err, &why) {
		return why
	}
	if err != nil || !plainProgram(answer) {
		return errNoNpm
	}
	inside := func(path string) bool { return strings.HasPrefix(path, installs+"/") }
	real, err := filepath.EvalSymlinks(answer)
	if err != nil {
		return errNoNpm
	}
	// Not filepath.Dir, which takes a ".." after a link away by its spelling
	// and would start a launcher the manager did not name.
	bin, err := filepath.EvalSymlinks(answer[:strings.LastIndexByte(answer, '/')+1])
	if err != nil || !inside(bin) || !inside(real) {
		return outsideManager(answer)
	}
	if err := rt.launcher(bin + "/" + filepath.Base(answer)); err != nil {
		return err
	}
	if node, err := filepath.EvalSymlinks(rt.node); err != nil || !inside(node) || !inside(rt.dir) {
		return outsideManager(answer)
	}
	return nil
}

// launcher takes a version manager's launcher with what lies beside it.
func (rt *runtime) launcher(path string) error {
	bin := filepath.Dir(path)
	node := bin + "/node"
	if !plainProgram(node) {
		return unfit{"a version manager's npm launcher with no Node beside it"}
	}
	dir, err := filepath.EvalSymlinks(bin + "/../lib/node_modules/npm")
	if err != nil {
		return unfit{"a version manager's npm installation whose npm directory cannot be found (" + filepath.Base(path) + ")"}
	}
	rt.npm, rt.node, rt.dir = []string{path}, node, dir
	return nil
}

// askManager asks the real version manager, once, which npm it runs in the
// project.
func (rt *runtime) askManager(project string) (string, error) {
	manager, found, refusal := rt.gate.FindManager()
	if refusal != nil {
		return "", unfit{refusal.Reason}
	}
	if !found {
		return "", errNoNpm
	}
	cmd := rt.gate.Host.AsCaller(context.Background(), manager, "which", "npm")
	var answer bytes.Buffer
	cmd.Dir, cmd.Stdout = project, &answer
	if rt.child(cmd, managerLimit) != 0 {
		return "", errNoNpm
	}
	return strings.TrimRight(answer.String(), "\n"), nil
}

// managerLimit ends a manager that waits for something: a question, a lock, a
// download.
const managerLimit = time.Minute

func absolute(g *gate.Gate, path string) (string, error) {
	if filepath.IsAbs(path) {
		return path, nil
	}
	dir, err := filepath.Abs(g.Path(filepath.Dir(path)))
	if err != nil {
		return "", err
	}
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		return "", err
	}
	return filepath.Join(dir, filepath.Base(path)), nil
}

func plainProgram(path string) bool {
	info, err := os.Stat(path)
	return filepath.IsAbs(path) && err == nil && info.Mode().IsRegular() && host.Executable(path)
}

func sameFile(a, b string) bool {
	first, err := os.Stat(a)
	if err != nil {
		return false
	}
	second, err := os.Stat(b)
	return err == nil && os.SameFile(first, second)
}

// --- the environment ----------------------------------------------------------

// carriedNames are the variables every npm of the lane gets when the caller
// has them: where npm finds its user configuration and its cache, its locale,
// the omission that NODE_ENV=production gives it, and how it reaches a
// registry.
var carriedNames = []string{"HOME", "USER", "LOGNAME", "LANG", "LANGUAGE", "TZ", "TMPDIR", "NODE_ENV",
	"SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS",
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "no_proxy", "all_proxy"}

// ownSettings are npm's settings that the lane decides itself.
var ownSettings = []string{"npm_config_ignore_scripts", "npm_config_allow_scripts", "npm_config_strict_allow_scripts",
	"npm_config_dangerously_allow_all_scripts", "npm_config_git", "npm_config_allow_git", "npm_config_node_options"}

const optionNotCarried = "NODE_OPTIONS has an option that cannot be carried to the npm runs of the lane"

// environment builds the one environment of the pair. Whatever is not named
// here stays behind: a version manager's variables, a preload, an agent's
// socket.
func (rt *runtime) environment() error {
	caller := rt.gate.Host.Caller
	rt.env = []string{"PATH=" + filepath.Dir(rt.node) + ":/usr/local/bin:/usr/bin:/bin"}
	for _, name := range carriedNames {
		rt.carry(name)
	}
	for _, name := range caller.Names() {
		if key := settingName(name); strings.HasPrefix(key, "lc_") || strings.HasPrefix(key, "npm_config_") && !slices.Contains(ownSettings, key) {
			rt.carry(name)
		}
	}
	options, dropped := gate.NodeOptions(caller.Get("NODE_OPTIONS"))
	if dropped {
		return unfit{optionNotCarried}
	}
	if options != "" {
		rt.env = append(rt.env, "NODE_OPTIONS="+options)
	}
	return nil
}

// carry adds one variable of the caller.
func (rt *runtime) carry(name string) {
	value, set := rt.gate.Host.Caller.Lookup(name)
	if set && !slices.ContainsFunc(rt.env, func(entry string) bool { return strings.HasPrefix(entry, name+"=") }) {
		rt.env = append(rt.env, name+"="+value)
	}
}

// settingName is a variable as npm reads its name: in any case, with - or _.
func settingName(name string) string { return strings.ReplaceAll(strings.ToLower(name), "-", "_") }

// selectorNames are variables besides npm's own from which it takes the place
// of its global configuration. The lane's environment does not have them, so a
// value would be lost without a word.
var selectorNames = []string{"PREFIX", "DESTDIR"}

func selectors(env *callerenv.Env) (found []string) {
	for _, name := range selectorNames {
		if env.Get(name) != "" {
			found = append(found, name)
		}
	}
	return found
}

func workspaceSelectors(env *callerenv.Env) (found []string) {
	for _, name := range env.Names() {
		switch settingName(name) {
		case "npm_config_workspace", "npm_config_workspaces", "npm_config_include_workspace_root":
			if env.Get(name) != "" {
				found = append(found, name)
			}
		}
	}
	return found
}

// plainPath is a path npm reads as it is written: npm expands ~/ and ${NAME}
// and takes a relative one from the project.
var plainPath = regexp.MustCompile(`\A/[ -#%-z|~]*\z`)

// destinations are the variables that name a place npm reads its configuration
// from or writes to, and that is not a plain absolute path outside the
// project. An empty project judges the path alone.
func destinations(env *callerenv.Env, project string) (found []string) {
	for _, name := range env.Names() {
		switch settingName(name) {
		case "npm_config_cache", "npm_config_logs_dir", "npm_config_prefix", "npm_config_userconfig", "npm_config_globalconfig":
		default:
			continue
		}
		value := strings.Trim(env.Get(name), " \t\n\v\f\r")
		if env.Get(name) == "" {
			continue
		}
		if !plainPath.MatchString(value) || project != "" && lane.Inside(value, project) {
			found = append(found, name)
		}
	}
	return found
}

// --- running the pair ---------------------------------------------------------

//go:embed lane-probe.cjs
var probeScript []byte

const (
	probeName = "lane-probe.cjs"
	// configIn is the last question about the configuration and configOut its
	// answer. The script reads both again in front of npm.
	configIn  = "config.in"
	configOut = "config.out"
	// probeLimit is for a question that npm's own modules answer offline.
	probeLimit = 2 * time.Minute
)

func (rt *runtime) writeProbe() error {
	for _, dir := range []string{"neutral", "snapshot", "projection", "frozen"} {
		if err := os.MkdirAll(rt.scratch+"/"+dir, 0o700); err != nil {
			return err
		}
	}
	script := probeScript
	if other, ok := seam.Value("lane_probe"); ok {
		var err error
		if script, err = os.ReadFile(other); err != nil {
			return err
		}
	}
	return lane.WriteFile(rt.scratch+"/"+probeName, script)
}

func (rt *runtime) command(dir string, argv ...string) *exec.Cmd {
	return &exec.Cmd{Path: argv[0], Args: argv, Dir: dir, Env: rt.env}
}

// ask puts one question to the modules of the selected npm and returns the
// document it answers with. code is 0, 4 for a project npm itself rejects, or
// the script's status when it had no answer.
func (rt *runtime) ask(dir, mode string, question any) (answer []byte, code int) {
	raw, err := json.Marshal(question)
	if err != nil {
		return nil, 3
	}
	cmd := rt.command(dir, rt.node, rt.scratch+"/"+probeName, rt.dir, mode)
	var out bytes.Buffer
	cmd.Stdin, cmd.Stdout = bytes.NewReader(raw), &out
	code = rt.child(cmd, probeLimit)
	return out.Bytes(), code
}

// probe is ask with the answer decoded.
func (rt *runtime) probe(dir, mode string, question, answer any) (code int) {
	raw, code := rt.ask(dir, mode, question)
	if (code == 0 || code == 4) && json.Unmarshal(raw, answer) != nil {
		return 3
	}
	return code
}

// run starts npm itself. The script in front of it takes the values that the
// operator's configuration carries from the environment out of what npm
// prints.
func (rt *runtime) run(dir string, limit time.Duration, args ...string) (said []byte, code int) {
	argv := append([]string{rt.node, rt.scratch + "/" + probeName, rt.dir, "npm-run", rt.scratch + "/" + configIn}, rt.npm...)
	cmd := rt.command(dir, append(argv, args...)...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	code = rt.child(cmd, limit)
	return out.Bytes(), code
}
