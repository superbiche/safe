//go:build linux

package composer

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
)

// runtime is the PHP and the Composer of every run of one command, found once
// in the project's context and started by absolute path.
type runtime struct {
	run           *lane.Run
	php, composer string
	// env is the whole environment of the pair: nothing is inherited that
	// environment does not name.
	env []string
	// home is Composer's own directory, with the operator's settings and
	// credentials. cache is safe's: what is in it, a Composer of the lane
	// fetched.
	home, cache string
	// major and minor are Composer's version.
	major, minor int
	// secrets are credential values concealed from every Composer output.
	secrets []string
}

func (rt *runtime) addSecrets(values ...string) {
	for _, value := range values {
		if value != "" && !slices.Contains(rt.secrets, value) {
			rt.secrets = append(rt.secrets, value)
		}
	}
	slices.SortFunc(rt.secrets, func(a, b string) int { return len(b) - len(a) })
}

func (rt *runtime) conceal(said []byte) []byte {
	for _, secret := range rt.secrets {
		said = bytes.ReplaceAll(said, []byte(secret), []byte("[credential]"))
	}
	return said
}

var errNoComposer = errors.New("no non-wrapper composer on PATH, or none that answers in this project")

// unfit is a Composer that is there and that the lane cannot follow.
type unfit struct {
	why string
	// refuse stops the command without routing to one-shot, even on an
	// established project.
	refuse bool
}

func (u unfit) Error() string { return u.why }

// resolve finds Composer and the PHP its first line names. Composer is a PHP
// file, alone or an archive: a wrapper around one is not followed, since what
// it adds to the command would be unknown.
func (rt *runtime) resolve() error {
	composer, err := rt.find("composer")
	if err != nil {
		return err
	}
	interpreter, err := interpreterOf(composer)
	if err != nil {
		return err
	}
	php := interpreter
	if !filepath.IsAbs(php) {
		if php, err = rt.find(interpreter); err != nil {
			var odd unfit
			if errors.As(err, &odd) {
				return odd
			}
			return unfit{why: "a Composer whose PHP (" + interpreter + ") is not on PATH"}
		}
	} else {
		real, err := filepath.EvalSymlinks(php)
		if err != nil || !plainProgram(real) {
			return unfit{why: "a Composer whose PHP (" + interpreter + ") cannot be started"}
		}
		if lane.Inside(real, rt.run.Project) {
			return unfit{why: "a Composer whose PHP (" + interpreter + ") lies in the project", refuse: true}
		}
		php = real
	}
	if !plainProgram(php) {
		return unfit{why: "a Composer whose PHP (" + interpreter + ") cannot be started"}
	}
	rt.php, rt.composer = php, composer
	return nil
}

// find is the real file behind a name on the caller's PATH, resolved through
// lane.Program so relative PATH entries, project binaries and version-manager
// answers outside the manager's installations are refused.
func (rt *runtime) find(tool string) (string, error) {
	path, why := lane.Program(rt.run.Gate, rt.run.Child, tool, rt.run.Project)
	if why != "" {
		return "", unfit{why: why, refuse: true}
	}
	if path == "" {
		return "", errNoComposer
	}
	real, err := filepath.EvalSymlinks(path)
	if err == nil {
		real, err = filepath.Abs(real)
	}
	if err != nil || !plainProgram(real) {
		return "", errNoComposer
	}
	if lane.Inside(real, rt.run.Project) {
		return "", unfit{why: "a " + tool + " that lies in the project", refuse: true}
	}
	return real, nil
}

func plainProgram(path string) bool {
	info, err := os.Stat(path)
	return filepath.IsAbs(path) && err == nil && info.Mode().IsRegular() && host.Executable(path)
}

var phpName = regexp.MustCompile(`\Aphp[0-9.]*\z`)

// interpreterOf reads the PHP that a Composer file names: a path, or a name to
// look up.
func interpreterOf(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", errNoComposer
	}
	defer file.Close()
	head := make([]byte, 256)
	n, _ := file.Read(head)
	first, _, _ := strings.Cut(string(head[:n]), "\n")
	other := unfit{why: "a composer that is not a PHP file with its interpreter on the first line"}
	if strings.HasPrefix(first, "<?php") {
		return "php", nil
	}
	words := strings.Fields(strings.TrimPrefix(first, "#!"))
	if !strings.HasPrefix(first, "#!") || len(words) == 0 {
		return "", other
	}
	program := words[0]
	if filepath.Base(program) == "env" {
		words = slices.DeleteFunc(words[1:], func(word string) bool { return strings.HasPrefix(word, "-") })
		if len(words) == 0 {
			return "", other
		}
		program = words[0]
	}
	if !phpName.MatchString(filepath.Base(program)) || !filepath.IsAbs(program) && strings.Contains(program, "/") {
		return "", other
	}
	return program, nil
}

// --- the environment ----------------------------------------------------------

// carriedNames are the variables of the caller that every Composer of the lane
// gets: its locale, how it reaches a registry, and Composer's own that change
// what is resolved or how, as an option would.
var carriedNames = []string{"HOME", "USER", "LOGNAME", "LANG", "LANGUAGE", "TZ", "TMPDIR",
	"SSL_CERT_FILE", "SSL_CERT_DIR", "CURL_CA_BUNDLE",
	"SSH_AUTH_SOCK", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy", "all_proxy", "ALL_PROXY",
	"COMPOSER_AUTH", "COMPOSER_ALLOW_SUPERUSER", "COMPOSER_ALLOW_XDEBUG", "COMPOSER_DISABLE_XDEBUG_WARN", "COMPOSER_MEMORY_LIMIT",
	"COMPOSER_MAX_PARALLEL_HTTP", "COMPOSER_MAX_PARALLEL_PROCESSES", "COMPOSER_IPRESOLVE", "COMPOSER_PROCESS_TIMEOUT", "COMPOSER_HTTP_STALL_TIMEOUT",
	"COMPOSER_DISABLE_NETWORK", "COMPOSER_ROOT_VERSION", "COMPOSER_BIN_COMPAT",
	"COMPOSER_PREFER_STABLE", "COMPOSER_PREFER_LOWEST", "COMPOSER_PREFER_DEV_OVER_PRERELEASE", "COMPOSER_MINIMAL_CHANGES",
	"COMPOSER_WITH_DEPENDENCIES", "COMPOSER_WITH_ALL_DEPENDENCIES", "COMPOSER_IGNORE_PLATFORM_REQ", "COMPOSER_IGNORE_PLATFORM_REQS",
	"COMPOSER_CAFILE", "COMPOSER_CAPATH", "PHPRC", "PHP_INI_SCAN_DIR"}

// places are the variables that name something PHP or Composer reads when it
// starts. Such a place may be the operator's, never the project's.
var places = []string{"COMPOSER_HOME", "COMPOSER_CAFILE", "COMPOSER_CAPATH", "PHPRC", "PHP_INI_SCAN_DIR"}

// layouts are the variables that move a file the lane works on, with the value
// that moves nothing.
var layouts = map[string]string{"COMPOSER": "composer.json", "COMPOSER_VENDOR_DIR": "vendor", "COMPOSER_BIN_DIR": "vendor/bin"}

// startup is the first variable that has PHP or Composer read or write in a
// place the lane does not allow.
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

func environment(r *lane.Run) *lane.Stop {
	env := r.Gate.Host.Caller
	if name := startup(env, r.Project); name != "" {
		return r.Unsupported("the environment variable " + name + ", which names a place in the project, or a relative one, that Composer reads when it starts")
	}
	for name, usual := range layouts {
		if value := env.Get(name); value != "" && strings.TrimPrefix(value, "./") != usual {
			return r.Unsupported("the environment variable " + name + ", which moves a file of the project (unset it and retry)").As(lane.CommandForm)
		}
	}
	return nil
}

// StartupInput: PHP reads its settings, and Composer its home, before the
// lane can look at either.
func (c *command) StartupInput(r *lane.Run) bool {
	return startup(r.Gate.Host.Caller, r.Project) != ""
}

// environment builds the one environment of the pair. The settings that a
// variable decides are decided here, so that the project's own cannot move
// Composer's cache, or make it ask a question.
func (rt *runtime) environment(noCache bool) error {
	caller, scratch := rt.run.Gate.Host.Caller, rt.run.Scratch
	rt.env = []string{"PATH=" + filepath.Dir(rt.php) + ":/usr/local/bin:/usr/bin:/bin"}
	for _, name := range caller.Names() {
		if slices.Contains(carriedNames, name) || strings.HasPrefix(name, "LC_") {
			rt.env = append(rt.env, name+"="+caller.Get(name))
		}
	}
	rt.cache = rt.run.Storage.Dir("composer-cache")
	if noCache {
		rt.cache = scratch + "/cache"
	}
	// Without a directory of the operator's, Composer would make one.
	if rt.home = operatorHome(caller); rt.home == "" {
		rt.home = scratch + "/home"
	}
	for _, dir := range []string{"neutral", "snapshot", "projection", "frozen", "home", "cache"} {
		if err := os.MkdirAll(scratch+"/"+dir, 0o700); err != nil {
			return err
		}
	}
	rt.env = append(rt.env, "COMPOSER_HOME="+rt.home, "COMPOSER_DATA_DIR="+rt.home, "COMPOSER_CACHE_DIR="+rt.cache,
		"COMPOSER_CACHE_FILES_DIR="+rt.cache+"/files", "COMPOSER_CACHE_REPO_DIR="+rt.cache+"/repo", "COMPOSER_CACHE_VCS_DIR="+rt.cache+"/vcs",
		"COMPOSER_CACHE_READ_ONLY=0", "COMPOSER_NO_INTERACTION=1", "COMPOSER_NO_AUDIT=1", "COMPOSER_FUND=0", "COMPOSER_HTACCESS_PROTECT=0",
		// A clone goes over TLS or SSH, which sources.go holds every address
		// to, then from Composer's cache by its path. None of them asks anything.
		"GIT_ALLOW_PROTOCOL=https:ssh:file", "GIT_TERMINAL_PROMPT=0", "GIT_SSH_COMMAND=ssh -oBatchMode=yes")
	return nil
}

// operatorHome is the directory Composer would take: the first that exists.
func operatorHome(env *callerenv.Env) string {
	if named := env.Get("COMPOSER_HOME"); named != "" && named != "0" {
		return named
	}
	user := strings.TrimRight(env.Get("HOME"), "/")
	if !filepath.IsAbs(user) {
		return ""
	}
	xdg := env.Get("XDG_CONFIG_HOME")
	if !filepath.IsAbs(xdg) {
		xdg = user + "/.config"
	}
	// A distribution can have turned the second place off (Fedora). ~/.composer
	// is where Composer writes there, so it wins when both exist.
	for _, dir := range []string{user + "/.composer", xdg + "/composer"} {
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			return dir
		}
	}
	return ""
}

// --- running the pair ---------------------------------------------------------

// words is a command line of the pair.
func (rt *runtime) words(args []string) []string {
	return append([]string{rt.php, rt.composer}, args...)
}

// composerLimit ends a Composer that will not end.
const composerLimit = time.Hour

// start runs Composer in a directory, with variables of its own on top of the
// environment.
func (rt *runtime) start(dir string, more []string, args ...string) (said []byte, code int) {
	words := rt.words(args)
	cmd := &exec.Cmd{Path: words[0], Args: words, Dir: dir, Env: slices.Concat(rt.env, more)}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	code = rt.run.Child(cmd, composerLimit)
	return rt.conceal(out.Bytes()), code
}

var versionLine = regexp.MustCompile(`(?m)^Composer version ([0-9]+)\.([0-9]+)`)

func (rt *runtime) askVersion(r *lane.Run) *lane.Stop {
	said, code := rt.start(r.Scratch+"/neutral", nil, "--version", "--no-ansi", "--no-plugins", "--no-interaction")
	found := versionLine.FindSubmatch(said)
	if code != 0 || found == nil {
		return rt.failed(r, "the selected Composer does not answer its own version", said, max(code, 1), "repair that Composer and retry")
	}
	rt.major, _ = strconv.Atoi(string(found[1]))
	rt.minor, _ = strconv.Atoi(string(found[2]))
	if rt.major != 2 || rt.minor < 2 {
		return r.OutOfReach("Composer " + string(found[1]) + "." + string(found[2]) + " (the lane follows 2.2 and later releases of Composer 2)")
	}
	return nil
}

// gitProgram is the git that Composer finds in the lane's environment.
func (rt *runtime) gitProgram() string {
	for _, dir := range filepath.SplitList(strings.TrimPrefix(rt.env[0], "PATH=")) {
		if plainProgram(dir + "/git") {
			return dir + "/git"
		}
	}
	return "/usr/bin/git"
}

func (rt *runtime) atLeast(minor int) bool { return rt.minor >= minor }

// cooldown has Composer leave out the versions the operator's window holds
// back, so that it takes an older one instead of a plan that must wait. It is
// an aid: safe's own reading decides.
func (rt *runtime) cooldown(policy projectlane.ReleasePolicy) []string {
	if !rt.atLeast(11) {
		return nil
	}
	return []string{"COMPOSER_POLICY_COOLDOWN_PERIOD=" + strconv.Itoa(policy.CooldownDays*24*3600), "COMPOSER_POLICY_COOLDOWN_BLOCK=1"}
}

// maxDiagnostic is how many of Composer's lines a failure shows. An unsolvable
// set of requirements takes some tens.
const maxDiagnostic = 40

// failed shows the end of what Composer said and stops with its status.
func (rt *runtime) failed(r *lane.Run, what string, said []byte, code int, todo string) *lane.Stop {
	var lines []string
	for line := range strings.Lines(string(rt.conceal(said))) {
		if text := laneredact.Text(strings.TrimRight(line, "\r\n")); strings.TrimSpace(text) != "" {
			lines = append(lines, text)
		}
	}
	for _, line := range lines[max(0, len(lines)-maxDiagnostic):] {
		r.Gate.Host.Errorf("composer: %s", line)
	}
	where := "Composer's own output is above"
	if len(lines) == 0 {
		where = "Composer printed nothing"
	}
	return lane.Refuse(code, what+" (composer exit "+strconv.Itoa(code)+"); "+where, todo)
}
