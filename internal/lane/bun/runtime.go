//go:build linux

package bun

import (
	"bytes"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/lane"
)

// runtime is the Bun of every run of one command, found once and started by
// its absolute path in an environment that is built from nothing. Its home
// directory and its settings are the lane's.
type runtime struct {
	child         func(cmd *exec.Cmd, limit time.Duration) int
	path, version string
	scratch       string
	env           []string
	// secrets are the values the environment carries. No output of Bun is shown
	// with one.
	secrets []string
}

const (
	bunLimit    = time.Hour
	answerLimit = time.Minute
)

var release = regexp.MustCompile(`\A[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.+-]+)?\z`)

// carriedNames are the variables every Bun of the lane gets when the caller has
// them: the locale, and how it reaches a registry.
var carriedNames = words(`USER LOGNAME LANG LANGUAGE TZ SSL_CERT_FILE SSL_CERT_DIR NODE_EXTRA_CA_CERTS
	HTTP_PROXY HTTPS_PROXY NO_PROXY ALL_PROXY http_proxy https_proxy no_proxy all_proxy`)

// environment builds what every Bun inherits. carries are the variables that the
// operator's own files take a credential from.
func (rt *runtime) environment(caller *callerenv.Env, carries []string) {
	rt.env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + rt.scratch + "/home", "TMPDIR=" + rt.scratch + "/tmp", "BUN_TMPDIR=" + rt.scratch + "/tmp",
		"NO_COLOR=1", "DO_NOT_TRACK=1", "BUN_RUNTIME_TRANSPILER_CACHE_PATH=0"}
	names := slices.Concat(carriedNames, carries)
	for _, name := range caller.Names() {
		if strings.HasPrefix(name, "LC_") {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	for _, name := range slices.Compact(names) {
		if value, set := caller.Lookup(name); set {
			rt.env = append(rt.env, name+"="+value)
			if value != "" && slices.Contains(carries, name) {
				rt.secrets = append(rt.secrets, value)
			}
		}
	}
}

// setting is the part of a variable's name after the prefix by which Bun takes
// one of its settings from the environment.
func setting(name string) string {
	upper := strings.ToUpper(name)
	for _, prefix := range []string{"BUN_CONFIG_", "NPM_CONFIG_"} {
		if rest, ok := strings.CutPrefix(upper, prefix); ok {
			return rest
		}
	}
	return ""
}

// chosen reads the settings of Bun in the caller's environment: a registry, and
// what the lane cannot take from there.
func chosen(caller *callerenv.Env) (registry, refused string) {
	if caller.Get("BUN_OPTIONS") != "" {
		return "", "the environment variable BUN_OPTIONS, whose options reach every Bun; unset it and retry"
	}
	for _, name := range caller.Names() {
		switch rest := setting(name); {
		case caller.Get(name) == "":
		case rest == "TOKEN":
			return "", "the environment variable " + name + "; put the credential in ~/.npmrc (it can take it from a variable of another name) and retry"
		case strings.HasPrefix(rest, "SKIP_"), rest == "YARN_LOCKFILE":
			return "", "the environment variable " + name + ", which has Bun leave out a part of the installation; unset it and retry"
		case rest == "REGISTRY" && (registry == "" || strings.HasPrefix(name, "BUN_")):
			registry = caller.Get(name)
		}
	}
	return registry, ""
}

func (rt *runtime) argv(verb string, args ...string) []string {
	return append([]string{rt.path, verb, "--config=" + rt.scratch + "/bunfig.toml"}, args...)
}

// run is one Bun command on a cache, with what it said on both outputs.
func (rt *runtime) run(dir, cache, verb string, args ...string) (said []byte, code int) {
	var out bytes.Buffer
	cmd := &exec.Cmd{Path: rt.path, Args: rt.argv(verb, args...), Dir: dir, Env: append(slices.Clone(rt.env), cacheVariable+cache), Stdout: &out, Stderr: &out}
	code = rt.child(cmd, bunLimit)
	said = out.Bytes()
	for _, secret := range rt.secrets {
		said = bytes.ReplaceAll(said, []byte(secret), []byte("[credential]"))
	}
	return said, code
}

const cacheVariable = "BUN_INSTALL_CACHE_DIR="

func (rt *runtime) ask(args ...string) (answer string, code int) {
	var out bytes.Buffer
	cmd := &exec.Cmd{Path: rt.path, Args: append([]string{rt.path}, args...), Dir: rt.scratch + "/neutral", Env: rt.env, Stdout: &out}
	code = rt.child(cmd, answerLimit)
	return strings.TrimSpace(out.String()), code
}

// write puts the lane's settings down for the next runs.
func (rt *runtime) write(s settings, window int, exempt []string) error {
	if err := lane.WriteFile(rt.scratch+"/home/.npmrc", s.npmrc()); err != nil {
		return err
	}
	return lane.WriteFile(rt.scratch+"/bunfig.toml", s.config(window, exempt))
}
