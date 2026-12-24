//go:build linux

package pnpm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
)

// runtime is the pnpm of every run of one command, found once and started by
// its absolute path in an environment that is built from nothing.
type runtime struct {
	gate  *gate.Gate
	child func(cmd *exec.Cmd, limit time.Duration) int

	path, version string
	major         int
	env           []string
	// settings are the options of the command that every run gets.
	settings []string
	// asked are the settings of the caller's environment, by their name in a
	// file, and placed the variables among them that only say where or how
	// packages are put down.
	asked, placed []string
	// secrets are the values the environment carries for the operator's own
	// npmrc. No output of pnpm is shown with one.
	secrets []string
}

const (
	pnpmLimit   = time.Hour
	answerLimit = time.Minute
)

var (
	errNoPnpm = errors.New("no non-wrapper pnpm on PATH, or none that answers in this project")
	exact     = regexp.MustCompile(`\A[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?\z`)
)

type unfit struct{ why string }

func (u unfit) Error() string { return u.why }

// resolve finds the program the caller's pnpm is in this project. A version
// manager's shim is asked once, and its answer must lie among the manager's
// own installations. No program of the project is taken for pnpm.
func (rt *runtime) resolve(project string) error {
	path, err := rt.program("pnpm", project)
	if err != nil {
		return err
	}
	rt.path = path
	return nil
}

func (rt *runtime) program(name, project string) (string, error) {
	path, shim, err := rt.gate.Lookup(name)
	if err != nil {
		return "", errNoPnpm
	}
	if !shim && (!filepath.IsAbs(path) || lane.Inside(path, project)) {
		// A script of the project has node_modules/.bin first on PATH. The
		// lane starts no program of the project, and takes the next one.
		caller := rt.gate.Host.Caller.Clone()
		caller.Set("PATH", strings.Join(slices.DeleteFunc(filepath.SplitList(caller.Get("PATH")), func(dir string) bool {
			return !filepath.IsAbs(dir) || lane.Inside(dir, project)
		}), ":"))
		path, shim, err = rt.gate.In(rt.gate.Dir, caller).Lookup(name)
		if err != nil || !shim && (!filepath.IsAbs(path) || lane.Inside(path, project)) {
			return "", unfit{"a " + name + " that PATH finds in the project or through a relative entry, and no other,"}
		}
	}
	if !shim {
		return path, nil
	}
	installs, err := filepath.EvalSymlinks(filepath.Join(filepath.Dir(path), "../installs"))
	if err != nil || filepath.Base(filepath.Dir(path)) != "shims" {
		return "", unfit{"a version manager's shim whose installation directory cannot be established"}
	}
	manager, found, refusal := rt.gate.FindManager()
	if refusal != nil {
		return "", unfit{refusal.Reason}
	}
	if !found {
		return "", errNoPnpm
	}
	cmd := rt.gate.Host.AsCaller(context.Background(), manager, "which", name)
	var answer bytes.Buffer
	cmd.Dir, cmd.Stdout = project, &answer
	if rt.child(cmd, answerLimit) != 0 {
		return "", errNoPnpm
	}
	path = strings.TrimRight(answer.String(), "\n")
	real, err := filepath.EvalSymlinks(path)
	if err != nil || !filepath.IsAbs(path) || !host.Executable(path) {
		return "", errNoPnpm
	}
	if !strings.HasPrefix(real, installs+"/") {
		return "", unfit{"a version manager's " + name + " answer outside the manager's installation directory"}
	}
	return path, nil
}

// corepack reports whether the pnpm is corepack's, which fetches the version
// a project names before anything can be judged.
func (rt *runtime) corepack() bool {
	real, err := filepath.EvalSymlinks(rt.path)
	return err == nil && strings.Contains(real, "/corepack/")
}

// ask reads the version, where no project can name another one.
func (rt *runtime) ask(dir string) error {
	answer, code := rt.output(dir, answerLimit, "--version")
	version := strings.TrimSpace(string(answer))
	if code != 0 || !exact.MatchString(version) {
		return errNoPnpm
	}
	rt.version = version
	rt.major, _ = strconv.Atoi(version[:strings.IndexByte(version, '.')])
	return nil
}

// adopt takes the pnpm of another version that pnpm fetched before for a
// project that names it.
func (rt *runtime) adopt(version, scratch string) bool {
	caller := rt.gate.Host.Caller
	data := caller.Get("XDG_DATA_HOME")
	if !filepath.IsAbs(data) {
		data = caller.Get("HOME") + "/.local/share"
	}
	arch := map[string]string{"amd64": "x64", "arm64": "arm64"}[goruntime.GOARCH]
	for _, name := range []string{"exe", "exe.linux-" + arch, "linux-" + arch} {
		found, _ := filepath.Glob(data + "/pnpm/package-manager-store/v*/links/@pnpm/" + name + "/" + version + "/*/node_modules/@pnpm/" + name + "/pnpm")
		for _, path := range found {
			other := *rt
			other.settings = nil
			if other.path = path; host.Executable(path) && other.ask(scratch) == nil && other.version == version {
				other.settings = rt.settings
				*rt = other
				return true
			}
		}
	}
	return false
}

// carriedNames are the variables every pnpm of the lane gets when the caller
// has them: where pnpm finds the user's configuration, the locale, and how it
// reaches a registry.
var carriedNames = []string{"HOME", "USER", "LOGNAME", "LANG", "LANGUAGE", "TZ", "TMPDIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
	"SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS",
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "no_proxy", "all_proxy"}

const settingPrefix = "pnpm_config_"

// own are the settings the lane decides. A script, a hook or another pnpm
// never starts, and the store is the lane's: pnpm takes a file of its store by
// its date, so a store that others write to can hold what no lockfile names.
func own(r *lane.Run) []string {
	var env []string
	for _, setting := range [][2]string{
		{"ignore_scripts", "true"}, {"ignore_pnpmfile", "true"}, {"pm_on_fail", "ignore"}, {"verify_deps_before_run", "false"},
		{"update_notifier", "false"}, {"side_effects_cache", "false"}, {"package_import_method", "copy"},
		{"store_dir", r.Storage.Dir("pnpm-store")}, {"cache_dir", r.Storage.Dir("pnpm-cache")}, {"state_dir", r.Storage.Dir("pnpm-state")},
	} {
		env = append(env, settingPrefix+setting[0]+"="+setting[1])
	}
	return env
}

// decided are the settings of the caller's environment that own or the
// resolution replaces.
var decided = []string{"ignore_scripts", "ignore_pnpmfile", "pm_on_fail", "verify_deps_before_run", "update_notifier", "side_effects_cache",
	"package_import_method", "store_dir", "cache_dir", "state_dir", "frozen_lockfile", "prefer_frozen_lockfile", "reporter", "loglevel"}

// laneDecides reports whether a setting in effect, by its name in a file, is
// one of those.
func laneDecides(key string) bool {
	return slices.ContainsFunc(decided, func(name string) bool { return camel(name) == key })
}

// environment builds the environment. A setting of pnpm in the caller's is
// carried, and judged with the others in effect.
// auth is the file of credentials the command names.
func (rt *runtime) environment(r *lane.Run, auth string) error {
	caller := rt.gate.Host.Caller
	path := "/usr/local/bin:/usr/bin:/bin"
	if node, err := rt.program("node", r.Project); err == nil {
		path = filepath.Dir(node) + ":" + path
	}
	rt.env = []string{"PATH=" + path, "CI=true"}
	for _, name := range carriedNames {
		rt.carry(name)
	}
	for _, name := range caller.Names() {
		key := strings.ReplaceAll(strings.ToLower(name), "-", "_")
		if strings.HasPrefix(key, "lc_") {
			rt.carry(name)
		}
		if setting, ok := strings.CutPrefix(key, settingPrefix); ok && !slices.Contains(decided, setting) && !slices.Contains(authNames, key) && caller.Get(name) != "" {
			known := camel(setting)
			if placing(known) {
				rt.placed = append(rt.placed, name)
				continue
			}
			// pnpm lists the settings in effect without some it does read.
			if !follows(known) {
				return unfit{"the environment variable " + name + ", a pnpm setting the lane does not know and which can change what is installed,"}
			}
			rt.asked = append(rt.asked, known)
			rt.carry(name)
		}
		if slices.Contains(authNames, key) && auth == "" && caller.Get(name) != "" {
			rt.env = append(rt.env, name+"="+absolute(rt.gate, caller.Get(name)))
		}
	}
	if auth != "" {
		rt.env = append(rt.env, "npm_config_userconfig="+absolute(rt.gate, auth))
	}
	options, dropped := gate.NodeOptions(caller.Get("NODE_OPTIONS"))
	if dropped {
		r.Say("the pnpm runs of the lane do without an option of NODE_OPTIONS that can load code or that safe does not know")
	}
	if options != "" {
		rt.env = append(rt.env, "NODE_OPTIONS="+options)
	}
	rt.env = append(rt.env, own(r)...)
	return nil
}

func (rt *runtime) carry(name string) {
	value, set := rt.gate.Host.Caller.Lookup(name)
	if set && !slices.ContainsFunc(rt.env, func(entry string) bool { return strings.HasPrefix(entry, name+"=") }) {
		rt.env = append(rt.env, name+"="+value)
	}
}

// authNames are the variables that have pnpm read its credentials and
// registries from a file the caller chooses.
var authNames = []string{"npm_config_userconfig", "npm_config_globalconfig", "pnpm_config_userconfig", "pnpm_config_npmrc_auth_file", "pnpm_config_globalconfig"}

// elsewhere are the files they name.
func elsewhere(env *callerenv.Env) (files []string) {
	for _, name := range env.Names() {
		if slices.Contains(authNames, strings.ReplaceAll(strings.ToLower(name), "-", "_")) {
			files = append(files, env.Get(name))
		}
	}
	return files
}

// --- the operator's credentials ----------------------------------------------

var (
	reference  = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)[^}]*\}`)
	credential = regexp.MustCompile(`\A//[^=\s]+:(_authToken|_auth|_password|username|keyfile|certfile|cafile)\z`)
	// control are the names that steer a program and are no credential.
	control = regexp.MustCompile(`(?i)\A(PATH|HOME|PWD|SHELL|IFS|ENV|BASH_ENV|CI|NODE_(OPTIONS|PATH|ENV|EXTRA_CA_CERTS|TLS_REJECT_UNAUTHORIZED|REPL_.*|V8_COVERAGE|DEBUG)|LD_.*|DYLD_.*|XDG_.*|npm_config_.*|pnpm_.*|SAFE_.*|GIT_.*|.*_PROXY)\z`)
)

// credentials carries the variables that the operator's own files take a
// registry credential from. Only pnpm's expansion of those files makes a
// variable carried: never a file of the project, nor one of chosen, the files
// the caller names. text is a setting the lane cannot carry, by its name.
func (rt *runtime) credentials(chosen []string) (text string) {
	home := rt.gate.Host.Caller.Get("HOME")
	config := rt.gate.Host.Caller.Get("XDG_CONFIG_HOME")
	if !filepath.IsAbs(config) {
		config = home + "/.config"
	}
	own := []string{home + "/.npmrc", config + "/pnpm/auth.ini", config + "/pnpm/rc"}
	for _, file := range slices.Concat(own, chosen) {
		raw, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		for line := range strings.Lines(string(raw)) {
			line = strings.TrimSpace(line)
			if line == "" || line[0] == '#' || line[0] == ';' {
				continue
			}
			key, value, _ := strings.Cut(line, "=")
			key = strings.TrimSpace(key)
			if found := reference.FindStringSubmatch(key); found != nil {
				return "a setting of " + filepath.Base(file) + " whose name expands ${" + found[1] + "}"
			}
			if !slices.Contains(own, file) {
				if strings.Contains(strings.ToLower(key), "tokenhelper") || reference.MatchString(value) && takes(key) {
					return "the setting " + key + " of " + filepath.Base(file) + ", a file the command or the environment names in place of the user's own: the lane takes a variable or a program from the user's own files only; put the setting in ~/.npmrc, or unset what names that file"
				}
				continue
			}
			// Since pnpm 11 the other settings of these files have no effect.
			if !takes(key) {
				continue
			}
			for _, found := range reference.FindAllStringSubmatch(value, -1) {
				if !credential.MatchString(key) || control.MatchString(found[1]) {
					return "the setting " + key + " of the user's " + filepath.Base(file) + ", which expands ${" + found[1] + "}: the lane carries a variable for a registry credential only"
				}
				rt.carry(found[1])
				if secret := rt.gate.Host.Caller.Get(found[1]); secret != "" {
					rt.secrets = append(rt.secrets, secret)
				}
			}
		}
	}
	return ""
}

// takes reports whether pnpm reads a setting from an npmrc: registries,
// credentials, and how to reach them.
func takes(key string) bool {
	return strings.Contains(key, ":") || slices.Contains([]string{"registry", "ca", "cafile", "cert", "key", "proxy", "http-proxy", "https-proxy", "no-proxy", "noproxy", "local-address", "strict-ssl"}, strings.ToLower(key))
}

func (rt *runtime) conceal(said []byte) []byte {
	for _, secret := range rt.secrets {
		said = bytes.ReplaceAll(said, []byte(secret), []byte("[credential]"))
	}
	return said
}

// --- running it ----------------------------------------------------------------

func (rt *runtime) command(dir string, extra []string, args ...string) *exec.Cmd {
	return &exec.Cmd{Path: rt.path, Args: slices.Concat([]string{rt.path}, rt.settings, args), Dir: dir, Env: slices.Concat(rt.env, extra)}
}

// run is one pnpm command, with what it said on both outputs.
func (rt *runtime) run(dir string, extra []string, args ...string) (said []byte, code int) {
	cmd := rt.command(dir, extra, args...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	code = rt.child(cmd, pnpmLimit)
	return rt.conceal(out.Bytes()), code
}

func (rt *runtime) output(dir string, limit time.Duration, args ...string) (answer []byte, code int) {
	cmd := rt.command(dir, nil, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	code = rt.child(cmd, limit)
	return out.Bytes(), code
}

// effective are the settings pnpm says are in effect in a directory. It leaves
// out those nobody set.
func (rt *runtime) effective(dir string) (map[string]json.RawMessage, bool) {
	answer, code := rt.output(dir, answerLimit, "config", "list", "--json")
	var settings map[string]json.RawMessage
	return settings, code == 0 && json.Unmarshal(answer, &settings) == nil && settings != nil
}

// machine is the platform pnpm chooses optional packages for.
func machine() platform {
	p := platform{os: goruntime.GOOS, cpu: goruntime.GOARCH}
	if cpu, ok := map[string]string{"amd64": "x64", "386": "ia32", "ppc64le": "ppc64", "mipsle": "mipsel"}[p.cpu]; ok {
		p.cpu = cpu
	}
	found := func(patterns ...string) bool {
		return slices.ContainsFunc(patterns, func(pattern string) bool {
			paths, _ := filepath.Glob(pattern)
			return len(paths) > 0
		})
	}
	switch {
	case found("/lib64/ld-linux-*", "/lib/ld-linux-*", "/lib/*/ld-linux-*"):
		p.libc = "glibc"
	case found("/lib/ld-musl-*"):
		p.libc = "musl"
	}
	return p
}
