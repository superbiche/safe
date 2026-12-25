//go:build linux

package pnpm

import (
	"bytes"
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
	// startup marks an environment variable that names a program to start
	// before judgement.
	startup bool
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

// resolve finds the program the caller's pnpm is in this project.
func (rt *runtime) resolve(project string) error {
	path, err := rt.program("pnpm", project)
	if err != nil {
		return err
	}
	rt.path = path
	return nil
}

func lookedUp(g *gate.Gate, name string) bool {
	_, _, err := g.Lookup(name)
	return err == nil
}

func (rt *runtime) program(name, project string) (string, error) {
	from := rt.gate
	if path, shim, err := from.Lookup(name); err == nil && !shim && (!filepath.IsAbs(path) || lane.Inside(path, project)) {
		// A script of the project has node_modules/.bin first on PATH. The
		// lane starts no program of the project, and takes the next one.
		caller := from.Host.Caller.Clone()
		caller.Set("PATH", strings.Join(slices.DeleteFunc(filepath.SplitList(caller.Get("PATH")), func(dir string) bool {
			return !filepath.IsAbs(dir) || lane.Inside(dir, project)
		}), ":"))
		if next := from.In(from.Dir, caller); lookedUp(next, name) {
			from = next
		}
	}
	path, why := lane.Program(from, rt.child, name, project)
	switch {
	case why != "":
		return "", unfit{why}
	case path == "":
		return "", errNoPnpm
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

// underHome reports whether path resolves to home or a directory below it.
func underHome(path, home string) bool {
	realPath, realHome := lane.Physical(path), lane.Physical(home)
	return realPath != "" && realHome != "" && (realPath == realHome || strings.HasPrefix(realPath, strings.TrimSuffix(realHome, "/")+"/"))
}

// adopt takes the pnpm of another version that pnpm fetched before for a
// project that names it. Only binaries inside the operator's own home
// directory and outside the project are ever started.
func (rt *runtime) adopt(version, scratch, project string) bool {
	realHome := lane.Physical(rt.gate.Host.Roots.Home)
	if realHome == "" {
		return false
	}
	caller := rt.gate.Host.Caller
	data := realHome + "/.local/share"
	if xdg := caller.Get("XDG_DATA_HOME"); xdg != "" {
		if !underHome(xdg, realHome) || lane.Inside(xdg, project) {
			return false
		}
		data = xdg
	}
	arch := map[string]string{"amd64": "x64", "arm64": "arm64"}[goruntime.GOARCH]
	for _, name := range []string{"exe", "exe.linux-" + arch, "linux-" + arch} {
		found, _ := filepath.Glob(data + "/pnpm/package-manager-store/v*/links/@pnpm/" + name + "/" + version + "/*/node_modules/@pnpm/" + name + "/pnpm")
		for _, path := range found {
			real, err := filepath.EvalSymlinks(path)
			if err != nil || !underHome(real, realHome) || lane.Inside(real, project) {
				continue
			}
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
			if isTokenHelper(setting) {
				rt.startup = true
				return unfit{"the environment variable " + name + ", a credential helper program, which is taken from the user's own configuration only"}
			}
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
)

// credentials carries the variables that the operator's own files take a
// registry credential from. Only pnpm's expansion of files anchored to the
// operator's home (Roots.Home) makes a variable carried: never a file of the
// project, nor one of chosen or a caller-chosen HOME/XDG_CONFIG_HOME. text is
// a setting the lane cannot carry, by its name.
func (rt *runtime) credentials(chosen []string) (text string) {
	realHome := lane.Physical(rt.gate.Host.Roots.Home)
	home := rt.gate.Host.Caller.Get("HOME")
	config := rt.gate.Host.Caller.Get("XDG_CONFIG_HOME")
	if !filepath.IsAbs(config) {
		config = home + "/.config"
	}
	homeFiles := []string{home + "/.npmrc", config + "/pnpm/auth.ini", config + "/pnpm/rc"}
	var own []string
	if realHome != "" && lane.Physical(home) == realHome {
		own = append(own, home+"/.npmrc")
	}
	if underHome(config, realHome) {
		own = append(own, config+"/pnpm/auth.ini", config+"/pnpm/rc")
	}
	for _, file := range slices.Concat(homeFiles, chosen) {
		raw, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		isOwn := slices.Contains(own, file) && !slices.Contains(chosen, file)
		fromCallerHome := !isOwn && !slices.Contains(chosen, file)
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
			if !isOwn {
				if isTokenHelper(key) || reference.MatchString(value) && takes(key) || fromCallerHome && networkSetting(key) {
					return "the setting " + key + " of " + filepath.Base(file) + ", a file the command or the environment names in place of the user's own: the lane takes a variable or a program from the user's own files only; put the setting in ~/.npmrc, or unset what names that file"
				}
				continue
			}
			// Since pnpm 11 the other settings of these files have no effect.
			if !takes(key) {
				continue
			}
			for _, found := range reference.FindAllStringSubmatch(value, -1) {
				if !credential.MatchString(key) || lane.Steers(found[1]) {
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

// networkSetting reports whether an npmrc key sets TLS, certificates or proxy
// transport, which a caller-chosen HOME or XDG_CONFIG_HOME may never supply.
func networkSetting(key string) bool {
	lower := strings.ToLower(key)
	if slices.Contains([]string{"ca", "cafile", "cert", "key", "strict-ssl", "proxy", "http-proxy", "https-proxy", "no-proxy", "noproxy", "local-address"}, lower) {
		return true
	}
	if strings.HasPrefix(lower, "//") {
		if at := strings.LastIndexByte(lower, ':'); at >= 0 {
			return slices.Contains([]string{"cafile", "certfile", "keyfile"}, lower[at+1:])
		}
	}
	return false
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
