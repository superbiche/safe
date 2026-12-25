//go:build linux

package yarn

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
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
	"github.com/superbiche/safe/internal/projectlane"
)

// runtime is the Node and the Yarn of every run of one command, found once in
// the project's context: what the caller's Yarn would be there. Yarn is one
// file of JavaScript, and the lane always starts it as `node <file>`, so that
// no launcher, version manager or yarnPath decides again.
type runtime struct {
	gate  *gate.Gate
	child func(cmd *exec.Cmd, limit time.Duration) int

	node, release string
	version       string
	// scratch is the command's own directory, rc the name of the settings file
	// Yarn reads there, one that no directory above a project can have.
	scratch, rc string
	// env is the whole environment but for the settings the lane imposes.
	env []string
	// imposed are those settings, as variables, for this Yarn.
	imposed []string
	// carried are the values that must not be printed.
	carried []string
	// uncarried are caller YARN_* variables outside the explicit allow-list;
	// they route an established project to the one-shot route instead of being
	// silently dropped or passed to Yarn.
	uncarried []string
}

// unfit is a Yarn that is there and that the lane cannot follow.
type unfit struct{ why string }

func (u unfit) Error() string { return u.why }

var errNoYarn = errors.New("no non-wrapper yarn on PATH, or none that answers in this project")

// find finds the Yarn that PATH names, behind the version manager's shim or
// corepack's when that is what stands there. chosen is the release a yarnPath
// selects: that Yarn would start it, so it is the one that runs.
func (rt *runtime) find(project string, manifest []byte, chosen string) error {
	path, shim, err := rt.gate.Lookup("yarn")
	if err != nil {
		return errNoYarn
	}
	if rt.release = chosen; chosen == "" {
		if shim {
			if path, err = rt.managed("yarn", project); err != nil {
				return err
			}
		}
		real, err := program(path, project)
		if err != nil {
			return err
		}
		if rt.release, err = releaseOf(real, manifest, rt.gate.Host.Caller); err != nil {
			return err
		}
	}
	node, managed, err := rt.gate.Lookup("node")
	if err != nil {
		return unfit{"a yarn with no node on PATH"}
	}
	if managed {
		if node, err = rt.managed("node", project); err != nil {
			return err
		}
	}
	rt.node, err = program(node, project)
	return err
}

// program is the file behind a name on PATH. One that is in the project, or
// that an entry of PATH finds from the current directory, is the project's
// choice.
func program(path, project string) (string, error) {
	real, err := filepath.EvalSymlinks(path)
	info, statErr := os.Stat(path)
	switch {
	case !filepath.IsAbs(path):
		return "", unfit{"a " + filepath.Base(path) + " found through a relative PATH entry"}
	case err != nil || statErr != nil || !info.Mode().IsRegular() || !host.Executable(path):
		return "", errNoYarn
	case lane.Inside(real, project) || lane.Inside(filepath.Dir(path), project):
		return "", unfit{"a " + filepath.Base(path) + " that is a file of the project"}
	}
	return real, nil
}

// managerLimit ends a version manager that waits for a question or a download.
const managerLimit = time.Minute

// managed asks the version manager which program its shim starts here.
func (rt *runtime) managed(tool, project string) (string, error) {
	manager, found, refusal := rt.gate.FindManager()
	if refusal != nil {
		return "", unfit{refusal.Reason}
	}
	if !found {
		return "", errNoYarn
	}
	cmd := rt.gate.Host.AsCaller(context.Background(), manager, "which", tool)
	var answer bytes.Buffer
	cmd.Dir, cmd.Stdout = project, &answer
	if rt.child(cmd, managerLimit) != 0 {
		return "", errNoYarn
	}
	return strings.TrimRight(answer.String(), "\n"), nil
}

var releaseName = regexp.MustCompile(`\Ayarn(?:-[0-9A-Za-z.+-]+)?\.c?js\z`)

// launcherSize is far above the two lines that start the file beside them.
const launcherSize = 4096

// releaseOf is the file of JavaScript behind a yarn program.
func releaseOf(real string, manifest []byte, env *callerenv.Env) (string, error) {
	dir := filepath.Dir(real)
	if strings.HasSuffix(dir, "/corepack/dist") {
		return corepackRelease(manifest, env)
	}
	if releaseName.MatchString(filepath.Base(real)) {
		return real, nil
	}
	// The launcher of a version manager's installation.
	beside := dir + "/yarn.js"
	if info, err := os.Stat(real); err == nil && info.Size() <= launcherSize && lane.Regular(beside) {
		if raw, err := os.ReadFile(real); err == nil && bytes.HasPrefix(raw, []byte("#!")) && bytes.Contains(raw, []byte("yarn.js")) {
			return beside, nil
		}
	}
	return "", unfit{"a yarn program the lane cannot follow (it is neither Yarn's own file nor a launcher beside it): " + filepath.Base(real)}
}

// corepackRelease is the Yarn that corepack has for the project's
// packageManager. The lane has corepack download nothing.
func corepackRelease(manifest []byte, env *callerenv.Env) (string, error) {
	var doc struct {
		PackageManager string `json:"packageManager"`
	}
	json.Unmarshal(manifest, &doc)
	version, isYarn := strings.CutPrefix(doc.PackageManager, "yarn@")
	version, _, _ = strings.Cut(version, "+")
	if !isYarn || !projectlane.StrictVersion(version) {
		return "", unfit{"a yarn that corepack chooses, in a project whose packageManager names no exact version of Yarn"}
	}
	home := env.Get("COREPACK_HOME")
	if home == "" {
		if home = env.Get("XDG_CACHE_HOME"); home == "" {
			home = env.Get("HOME") + "/.cache"
		}
		home += "/node/corepack"
	}
	release := home + "/v1/yarn/" + version + "/yarn.js"
	if !filepath.IsAbs(release) || !lane.Regular(release) {
		return "", unfit{"yarn@" + version + ", which corepack chooses and has not downloaded yet (corepack install downloads it)"}
	}
	return release, nil
}

// --- the environment ----------------------------------------------------------

// carriedNames are the variables every Yarn of the lane gets when the caller
// has them.
var carriedNames = words(`USER LOGNAME LANG LANGUAGE TZ SSL_CERT_FILE SSL_CERT_DIR NODE_EXTRA_CA_CERTS
	HTTP_PROXY HTTPS_PROXY NO_PROXY ALL_PROXY http_proxy https_proxy no_proxy all_proxy`)

// choosing are the settings that load code or that choose which files Yarn
// reads: in the environment they are the caller's, before anything is judged.
var choosing = words(`plugins yarnPath rcFilename lockfileFilename cacheKeyOverride injectEnvironmentFiles`)

// carriedYarn are the YARN_* settings the lane carries from the caller's
// environment. Security-sensitive settings (enableStrictSsl,
// unsafeHttpWhitelist, defaultProtocol, npmPreapprovedPackages, credentials,
// certificate files, scopes/registries, packageExtensions) and unknown settings
// are never carried.
var carriedYarn = words(`nodeLinker nmHoistingLimits nmSelfReferences compressionLevel defaultLanguageName
	defaultSemverRangePrefix enableTransparentWorkspaces preferReuse tsEnableAutoTypes
	enableImmutableInstalls npmMinimalAgeGate npmRegistryServer npmAlwaysAuth httpProxy httpsProxy`)

// settingOf is the setting a variable of Yarn's gives, empty for another
// variable: YARN_NODE_LINKER is nodeLinker, in any case.
func settingOf(name string) string {
	rest, ok := strings.CutPrefix(strings.ToLower(name), "yarn_")
	if !ok {
		return ""
	}
	parts := strings.Split(rest, "_")
	for i, part := range parts[1:] {
		if part != "" {
			parts[i+1] = strings.ToUpper(part[:1]) + part[1:]
		}
	}
	return strings.Join(parts, "")
}

var capital = regexp.MustCompile(`[A-Z]`)

func variableOf(setting string) string {
	return "YARN_" + strings.ToUpper(capital.ReplaceAllString(setting, "_$0"))
}

// randomName is one that no file of a project can have been given in advance.
func randomName() string {
	bytes := make([]byte, 8)
	rand.Read(bytes)
	return ".safe-yarnrc-" + hex.EncodeToString(bytes) + ".yml"
}

// open makes the directories of the runs, and keeps the release that a project
// brings as it was read: a file of the project can change while it is running.
func (rt *runtime) open(scratch string, release []byte) error {
	rt.scratch, rt.rc = scratch, randomName()
	for _, name := range []string{"bin", "home", "tmp", "neutral"} {
		if err := os.MkdirAll(scratch+"/"+name, 0o700); err != nil {
			return err
		}
	}
	if release == nil {
		return nil
	}
	copied := scratch + "/release/" + filepath.Base(rt.release)
	rt.release = copied
	return lane.WriteFile(copied, release)
}

// environment builds what every run of Yarn inherits. Its home directory is in
// the scratch directory and holds the lane's copy of the operator's settings.
func (rt *runtime) environment(carries []string) error {
	caller := rt.gate.Host.Caller
	rt.env = []string{"PATH=" + rt.scratch + "/bin", "HOME=" + rt.scratch + "/home", "TMPDIR=" + rt.scratch + "/tmp",
		"YARN_IGNORE_PATH=1", "YARN_RC_FILENAME=" + rt.rc}
	carry := func(name string) {
		if value, set := caller.Lookup(name); set {
			rt.env = append(rt.env, name+"="+value)
		}
	}
	for _, name := range carriedNames {
		carry(name)
	}
	for _, name := range caller.Names() {
		setting := settingOf(name)
		value := caller.Get(name)
		switch {
		case strings.HasPrefix(name, "LC_"):
			carry(name)
		case setting == "" || setting == "ignorePath" || setting == "ignoreCwd" || slices.Contains(owned, setting):
		case slices.Contains(carries, name):
			// Carried and concealed below through the operator's own ~/.yarnrc.yml.
		case slices.Contains(choosing, setting) && value != "":
			return unfit{"the environment variable " + name + ", which chooses what Yarn loads or reads; unset it and retry"}
		case value == "":
		case setting == "npmRegistryServer":
			rt.env = append(rt.env, name+"="+server(value))
		case slices.Contains(carriedYarn, setting):
			carry(name)
			if setting == "httpProxy" || setting == "httpsProxy" {
				if parsed, err := url.Parse(value); err == nil && parsed.User != nil {
					if pass, ok := parsed.User.Password(); ok && pass != "" {
						rt.carried = append(rt.carried, pass)
					}
					if raw := parsed.User.String(); raw != "" {
						rt.carried = append(rt.carried, raw)
					}
				}
			}
		default:
			rt.uncarried = append(rt.uncarried, name)
		}
	}
	for _, name := range carries {
		carry(name)
		if value := caller.Get(name); value != "" {
			rt.carried = append(rt.carried, value)
		}
	}
	options, dropped := gate.NodeOptions(caller.Get("NODE_OPTIONS"))
	if dropped {
		return unfit{"the environment (NODE_OPTIONS has an option that cannot be carried to the Yarn runs of the lane)"}
	}
	if options != "" {
		rt.env = append(rt.env, "NODE_OPTIONS="+options)
	}
	return nil
}

// impose sets what the lane decides itself, over every settings file. A Yarn
// stops on a variable for a setting it does not have, so known is asked first.
func (rt *runtime) impose(known map[string]setting, values map[string]string) {
	for _, name := range sortedNames(values) {
		if _, ok := known[name]; !ok {
			continue
		}
		variable := variableOf(name)
		rt.imposed = slices.DeleteFunc(rt.imposed, func(entry string) bool { return strings.HasPrefix(entry, variable+"=") })
		rt.imposed = append(rt.imposed, variable+"="+values[name])
	}
}

func sortedNames[V any](m map[string]V) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// ours are the settings of every run. The cache is the lane's own: the bytes in
// it came from a registry through a Yarn of the lane, and Yarn holds each
// archive to the checksum of the lockfile whenever it opens one.
func ours(folder string) map[string]string {
	return map[string]string{
		"enableScripts": "false", "enableConstraintsChecks": "false", "enableTelemetry": "false",
		"enableProgressBars": "false", "enableColors": "false", "enableHyperlinks": "false", "enableTips": "false", "enableMessageNames": "true",
		"enableInlineBuilds": "false", "preferInteractive": "false",
		"globalFolder": folder, "enableGlobalCache": "true", "enableCacheClean": "false", "enableImmutableCache": "false", "checksumBehavior": "throw",
		"enableImmutableInstalls": "false", "enableHardenedMode": "false", "nmMode": "classic",
	}
}

// --- running it ---------------------------------------------------------------

const (
	// yarnLimit ends a Yarn that will not end: a large project on a slow
	// registry takes minutes.
	yarnLimit = time.Hour
	// askLimit is for a question that Yarn answers offline.
	askLimit = 5 * time.Minute
)

func (rt *runtime) argv(args ...string) []string {
	return append([]string{rt.node, rt.release}, args...)
}

func (rt *runtime) environ() []string {
	return slices.Concat(rt.env, rt.imposed)
}

// run starts Yarn and returns what it printed, without the values that the
// operator's settings take from the environment.
func (rt *runtime) run(dir string, limit time.Duration, args ...string) (out []byte, code int) {
	argv := rt.argv(args...)
	cmd := &exec.Cmd{Path: argv[0], Args: argv, Dir: dir, Env: rt.environ()}
	var said bytes.Buffer
	cmd.Stdout, cmd.Stderr = &said, &said
	code = rt.child(cmd, limit)
	return rt.hide(said.Bytes()), code
}

func (rt *runtime) hide(out []byte) []byte {
	for _, value := range rt.carried {
		if len(value) > 3 {
			out = bytes.ReplaceAll(out, []byte(value), []byte("[hidden]"))
		}
	}
	return out
}

var versionLine = regexp.MustCompile(`\A[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?\z`)

// readVersion asks Yarn for its version, in an empty directory.
func (rt *runtime) readVersion() error {
	out, code := rt.run(rt.scratch+"/neutral", askLimit, "--version")
	rt.version = strings.TrimSpace(string(out))
	if code != 0 || !versionLine.MatchString(rt.version) {
		return unfit{"a yarn that does not say its version"}
	}
	return nil
}

func (rt *runtime) classic() bool {
	return strings.HasPrefix(rt.version, "0.") || strings.HasPrefix(rt.version, "1.")
}

// setting is one setting as Yarn has it in effect.
type setting struct {
	Key       string          `json:"key"`
	Effective json.RawMessage `json:"effective"`
	Default   json.RawMessage `json:"default"`
}

func (s setting) text() string {
	raw := s.Effective
	if len(raw) == 0 {
		raw = s.Default
	}
	var text string
	if json.Unmarshal(raw, &text) != nil {
		return strings.TrimSpace(string(raw))
	}
	return text
}

// settings asks Yarn for the settings it knows and their values in a directory.
// said is Yarn's own error when it takes none of them.
func (rt *runtime) settings(dir string) (known map[string]setting, said []byte) {
	out, code := rt.run(dir, askLimit, "config", "--json")
	known = map[string]setting{}
	for line := range bytes.Lines(out) {
		var s setting
		if json.Unmarshal(line, &s) == nil && s.Key != "" {
			known[s.Key] = s
		}
	}
	if code != 0 || len(known["nodeLinker"].Default) == 0 {
		return nil, out
	}
	return known, nil
}
