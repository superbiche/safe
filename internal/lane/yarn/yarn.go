//go:build linux

package yarn

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/releases"
)

// The lane follows Yarn 3 from 3.3, the oldest one measured, and Yarn 4.
// Another major version is a change of settings that nobody has read yet.
const (
	oldest      = 3
	oldestMinor = 3
	newest      = 4
)

const configFile = ".yarnrc.yml"

type command struct {
	args []string
	line line
	rt   runtime

	// within is the directory of the command below the project, "" for the
	// project itself.
	within string
	// snapshot is the project as it was read, projection the copy Yarn
	// resolves in.
	snapshot, projection string
	// live is the digest of each file of the project the command rests on, and
	// files are those that were copied.
	live  map[string]string
	files []string
	// raw are the files that were read before the lock.
	raw map[string][]byte

	project, home settings
	// above says what keeps a settings file further up from the lane.
	above string
	// wrong stops a command of Yarn Berry: a file that Yarn Classic does not
	// read, or that the gate takes as it always did.
	wrong *lane.Stop
	// focuser is the project's plugin that gives Yarn 3 workspaces focus.
	focuser *plugin
	// causes: something about the project is collected.
	causes bool
	// unread: a cause for which no Yarn of the lane may run here.
	unread bool
	// startup: the environment chooses a file that Yarn loads.
	startup bool

	known   map[string]setting
	from    projectlane.Registries
	members []member
	names   []string // the packages of a registry that the files name
	exempt  []string // the names Yarn's release-age filter lets through
	own     bool     // the project's own release-age window is the longer one

	// format and cacheKey are those of the lockfile on disk, and before is its
	// text. moved is the settings file with what a newer Yarn adds to it.
	format        int
	cacheKey      string
	before, moved []byte
	added         []string

	// asked is what Yarn is given, and told its recorded answer to that.
	asked string
	told  []byte

	plan    *plan
	changed []string
	// at is where each package of the plan is in the installed tree.
	at map[string][]string
	// origOperands keeps caller operands before @latest translation so Again
	// rewrites the original command line cleanly.
	origOperands []string
}

type member struct{ dir, name string }

// Covers gives the full name of a command the lane judges, or "".
func Covers(args []string) string {
	verb := readLine(args).verb
	if verb == "focus" {
		return "workspaces focus"
	}
	return verb
}

// Run takes a Yarn command through the lane.
func Run(g *gate.Gate, args []string) gate.LaneResult {
	name := Covers(args)
	if name == "" {
		return gate.LaneResult{HandOver: true}
	}
	return lane.Do(g, &command{args: args, line: readLine(args)}, name)
}

func (*command) Tool() string                { return "yarn" }
func (*command) Ecosystem() string           { return "npm" }
func (*command) Manifest() string            { return "package.json" }
func (*command) Lockfile() string            { return "yarn.lock" }
func (*command) Exact(version string) bool   { return projectlane.ExactVersion(version) }
func (*command) Releases() releases.Registry { return releases.NPM }
func (*command) TreeDir() string             { return "node_modules" }
func (*command) TreeRecord() string          { return "node_modules/" + stateFile }

// stateFile is Yarn's own record of a node_modules directory.
const stateFile = ".yarn-state.yml"

func (*command) Covered() string {
	return "change the command, or the project, to a form the lane covers (yarn install, add, up, remove, dedupe or workspaces focus on registry packages), then retry"
}

func (*command) CoveredProject() string {
	return fmt.Sprintf("registry packages, workspaces and patches, nodeLinker: node-modules, a lockfile of the Yarn that runs, Yarn %d.%d to %d", oldest, oldestMinor, newest)
}

// Again keeps a command that names packages. For another one it is a yarn up,
// which moves a package wherever the project names it.
func (c *command) Again(_ *lane.Run, picks []lane.Pick) []string {
	var named, now []string
	for _, pick := range picks {
		if !pick.Direct {
			// Only a resolution in package.json reaches it.
			return nil
		}
		name := cmp.Or(pick.Alias, pick.Name)
		for _, word := range slices.Concat(c.line.operands, c.origOperands) {
			if d, ok := splitIdent(word); ok && d.name == name || word == name {
				if !slices.Contains(named, word) {
					named = append(named, word)
				}
			}
		}
		if pick.Alias != "" {
			name += "@npm:" + pick.Name
		}
		now = append(now, name+"@"+pick.Version)
	}
	if c.line.verb == "add" || c.line.verb == "up" {
		return append([]string{"yarn"}, lane.Reworded(c.args, named, now)...)
	}
	words := []string{"yarn", "up"}
	if c.line.lockOnly {
		words = append(words, "--mode=update-lockfile")
	}
	return append(words, now...)
}

func (c *command) StartupInput(*lane.Run) bool { return c.startup }

// Route finds the project, the settings files and the Yarn that would run.
// Yarn Classic writes no lockfile without installing, so its commands stay
// with the gate.
func (c *command) Route(r *lane.Run) *lane.Stop {
	if stop := c.locate(r); stop != nil {
		return stop
	}
	store := projectlane.OneShotStore{Home: r.Gate.Host.Roots.Home, Config: r.Gate.Host.Roots.Config}
	if !r.Gate.AuditOnly && store.VerifyAnswer([]byte(r.Project+"\n"), []byte(r.Project+"/node_modules\n")) == projectlane.OneShotPinned {
		return r.OneShot("the operator put this project on the one-shot route (safe run one-shot-project list)")
	}
	if stop := r.Prepare(); stop != nil {
		return stop
	}
	c.configuration(r)
	return c.start(r)
}

// locate finds the project as Yarn does: the nearest directory above with a
// yarn.lock, or else the highest one with a package.json.
func (c *command) locate(r *lane.Run) *lane.Stop {
	dir, err := syscall.Getwd()
	if r.Gate.Dir != "" {
		dir = r.Gate.Path(".")
	}
	named := c.line.dir
	if named == "" {
		named = r.Gate.Selectors.ProjectDir
	}
	if err == nil {
		if !filepath.IsAbs(named) {
			named = filepath.Join(dir, named)
		}
		if dir, err = filepath.EvalSymlinks(named); os.IsNotExist(err) {
			// There is no project to judge. The ordinary gate holds the command, and
			// Yarn says what it makes of the directory.
			return &lane.Stop{Route: lane.HandOver}
		}
	}
	if err != nil || !filepath.IsAbs(dir) {
		return lane.Refuse(host.Policy, "the project directory cannot be read", "retry from the project root")
	}
	if strings.ContainsAny(dir, "\n\r") {
		return lane.Refuse(host.Policy, "the project's path contains a newline, so it cannot be captured exactly", "run the command from a directory whose path has no newline")
	}
	for at := dir; ; at = filepath.Dir(at) {
		if lane.Exists(at + "/yarn.lock") {
			r.Project = at
			break
		}
		if lane.Exists(at + "/package.json") {
			r.Project = at
		}
		if at == "/" {
			break
		}
	}
	if r.Project == "" {
		return &lane.Stop{Route: lane.HandOver}
	}
	if c.within, _ = filepath.Rel(r.Project, dir); c.within == "." {
		c.within = ""
	}
	return nil
}

// configuration reads package.json and the settings files. Yarn merges every
// .yarnrc.yml from the command's directory up, and the one of the home
// directory.
func (c *command) configuration(r *lane.Run) {
	c.raw, c.live = map[string][]byte{}, map[string]string{}
	for _, name := range []string{"package.json", configFile} {
		file := r.Project + "/" + name
		c.live[name] = "absent"
		if !lane.Exists(file) {
			continue
		}
		raw, err := lane.ReadFile(file)
		if err != nil {
			c.wrong = r.Unsupported("a " + name + " that is a link, a special file or not readable")
			continue
		}
		c.raw[name], c.live[name] = raw, lane.Digest(raw)
	}
	env := r.Gate.Host.Caller
	var err error
	if c.project, err = projectSettings(c.raw[configFile], env.Lookup); err != nil {
		c.outside(r, "a "+configFile+" that safe does not read ("+err.Error()+")", configFile)
	}
	home := env.Get("HOME")
	for at := filepath.Dir(r.Project); ; at = filepath.Dir(at) {
		if file := at + "/" + configFile; lane.Exists(file) && !same(at, home) && c.above == "" {
			raw, err := os.ReadFile(file)
			var far settings
			if err == nil {
				far, err = projectSettings(raw, env.Lookup)
			}
			what := ""
			if err != nil {
				what = "something safe does not read"
			} else {
				what = c.project.under(far)
			}
			if what != "" {
				c.above = what + " in " + file
			}
		}
		if at == "/" {
			break
		}
	}
	if home == "" || !lane.Exists(home+"/"+configFile) || same(home, r.Project) {
		return
	}
	raw, err := os.ReadFile(home + "/" + configFile)
	if err == nil {
		if same(home, r.Gate.Host.Roots.Home) {
			c.home, err = homeSettings(raw, home, env.Lookup)
		} else {
			c.home, err = projectSettings(raw, env.Lookup)
		}
	}
	if err != nil {
		c.wrong = lane.Refuse(host.Policy, "the "+configFile+" of the home directory cannot be read ("+err.Error()+")", "repair that file and retry")
	} else if !same(home, r.Gate.Host.Roots.Home) && (c.home.release != "" || len(c.home.outside) > 0) {
		c.wrong = r.Unsupported("a " + configFile + " with restricted settings or yarnPath, in a home directory the caller chose")
	}
}

func same(a, b string) bool { return b != "" && lane.Physical(a) == lane.Physical(b) }

func (c *command) collect(r *lane.Run, text string, files ...string) {
	c.causes = true
	r.Collect(laneredact.Text(text), files...)
}

// outside notes a cause for which Yarn cannot be run on the project at all.
func (c *command) outside(r *lane.Run, text string, files ...string) {
	c.collect(r, text, files...)
	c.unread = true
}

// berry reports whether the project itself says that it is not Yarn Classic's.
func (c *command) berry(project string) bool {
	if c.live[configFile] != "absent" {
		return true
	}
	if version, ok := strings.CutPrefix(packageManager(c.raw["package.json"]), "yarn@"); ok {
		return !strings.HasPrefix(version, "0.") && !strings.HasPrefix(version, "1.")
	}
	raw, err := lane.ReadFile(project + "/yarn.lock")
	return err == nil && !legacyMark.Match(raw) && len(raw) > 0
}

func packageManager(manifest []byte) string {
	var doc struct {
		PackageManager string `json:"packageManager"`
	}
	json.Unmarshal(manifest, &doc)
	return doc.PackageManager
}

// start finds Yarn and gives it its environment and its places.
func (c *command) start(r *lane.Run) *lane.Stop {
	c.rt = runtime{gate: r.Gate, child: r.Child}
	chosen, stop := c.chosen(r)
	if stop != nil {
		return stop
	}
	var err error
	if !c.unread {
		err = c.rt.find(r.Project, c.raw["package.json"], chosen)
	}
	switch {
	case err == errNoYarn:
		return &lane.Stop{Code: 127, Line: "safe: gate: yarn: command not found (" + err.Error() + ")"}
	case err != nil && !c.berry(r.Project):
		return &lane.Stop{Route: lane.HandOver}
	case err != nil:
		return r.Unsupported(err.Error()).As(lane.ManagerCapability)
	}
	if r.Storage.Prepare("yarn", "state") != nil {
		return lane.Broken("safe's lane storage cannot be established as private", "fix the safe data directory and retry — safe doctor")
	}
	if stop := r.OpenScratch(); stop != nil {
		return stop
	}
	c.snapshot, c.projection = r.Scratch+"/snapshot", r.Scratch+"/projection"
	release := c.raw[strings.TrimPrefix(chosen, r.Project+"/")]
	if err := c.rt.open(r.Scratch, release); err != nil {
		return lane.Broken("cannot prepare lane storage", "fix temporary storage and retry")
	}
	if c.unread {
		// The Yarn that would run cannot be told, so none does.
		return c.wrong
	}
	if err := c.rt.environment(c.home.carries); err != nil {
		if !c.berry(r.Project) && c.rt.readVersion() == nil && c.rt.classic() {
			return &lane.Stop{Route: lane.HandOver}
		}
		c.startup = true
		return r.Unsupported(err.Error())
	}
	if err := c.rt.readVersion(); err != nil {
		if !c.berry(r.Project) {
			return &lane.Stop{Route: lane.HandOver}
		}
		return r.Unsupported(err.Error()).As(lane.ManagerCapability)
	}
	if c.rt.classic() {
		return &lane.Stop{Route: lane.HandOver}
	}
	r.Conceal(c.rt.carried...)
	if c.wrong != nil {
		return c.wrong
	}
	if r.Gate.AuditOnly {
		return r.StartedElsewhere()
	}
	for _, name := range c.rt.uncarried {
		c.outside(r, "the environment variable "+name+", which the lane cannot carry", "package.json", "yarn.lock", configFile)
	}
	major, minor := numbers(c.rt.version)
	if major < oldest || major == oldest && minor < oldestMinor || major > newest {
		c.outside(r, fmt.Sprintf("Yarn %s (the lane follows Yarn %d.%d to %d)", c.rt.version, oldest, oldestMinor, newest), "package.json", configFile)
	}
	if c.line.verb == "focus" && major == 3 {
		return c.focusPlugin(r)
	}
	return nil
}

// focusPlugin finds the plugin that gives Yarn 3 the command. It is the one
// plugin the lane loads: the committed one, for the install alone, after the
// judgement.
func (c *command) focusPlugin(r *lane.Run) *lane.Stop {
	at := slices.IndexFunc(c.project.plugins, func(p plugin) bool { return p.name() == "workspace-tools" })
	if at < 0 {
		return lane.Refuse(1, "Yarn 3 has workspaces focus only with its plugin workspace-tools, and the project does not have it", "add the plugin (yarn plugin import workspace-tools) and commit it, then retry")
	}
	found := c.project.plugins[at]
	rel := path.Clean(found.path)
	if !projectlane.ValidWorkspaceRel(rel) || !lane.Regular(r.Project+"/"+rel) {
		return r.Unsupported("a plugin that is no file of the project")
	}
	if why := c.committed(r, rel); why != "" {
		return lane.Refuse(host.Policy, "yarn workspaces focus runs the plugin "+rel+", and "+why, "commit the file once you trust it, then retry").As(lane.ProjectShape)
	}
	if head, why := c.committedConfig(r); why != "" {
		return lane.Refuse(host.Policy, "yarn workspaces focus runs the plugin "+rel+", and "+why, "commit "+configFile+" once you trust it, then retry").As(lane.ProjectShape)
	} else if !slices.ContainsFunc(head.plugins, func(p plugin) bool { return p.name() == "workspace-tools" && path.Clean(p.path) == rel }) {
		return lane.Refuse(host.Policy, "yarn workspaces focus runs the plugin "+rel+", and that plugin is not committed in "+configFile, "commit "+configFile+" once you trust it, then retry").As(lane.ProjectShape)
	}
	c.focuser = &plugin{path: r.Scratch + "/plugins/" + path.Base(rel), spec: found.spec}
	if lane.WriteFile(c.focuser.path, c.raw[rel]) != nil {
		return lane.Broken("cannot prepare lane storage", "fix temporary storage and retry")
	}
	return nil
}

func numbers(version string) (major, minor int) {
	parts := strings.SplitN(version, ".", 3)
	if len(parts) == 3 {
		major, _ = strconv.Atoi(parts[0])
		minor, _ = strconv.Atoi(parts[1])
	}
	return major, minor
}

// chosen is the Yarn that a yarnPath selects, empty without one.
//
// The file is code of the project, and it runs before anything is judged. The
// one in the head commit is what the project has always run; another one is
// what somebody just put there, and no Yarn of the lane starts it.
func (c *command) chosen(r *lane.Run) (string, *lane.Stop) {
	if on := strings.ToLower(r.Gate.Host.Caller.Get("YARN_IGNORE_PATH")); on == "1" || on == "true" || c.unread {
		return "", nil
	}
	if c.project.release == "" {
		return c.home.release, nil
	}
	rel := path.Clean(strings.TrimPrefix(c.project.release, r.Project+"/"))
	file := r.Project + "/" + rel
	if !filepath.IsLocal(rel) || !projectlane.ValidWorkspaceRel(rel) || lane.Physical(file) != file {
		c.outside(r, "a yarnPath that names no file of the project", configFile)
		return "", nil
	}
	if !lane.Regular(file) {
		return "", lane.Refuse(host.Policy, "the project's yarnPath names "+rel+", which is not there", "restore the file, or remove yarnPath from "+configFile+", then retry")
	}
	if why := c.committed(r, rel); why != "" {
		return "", lane.Refuse(host.Policy, "the project's yarnPath runs "+rel+", and "+why+": it is code that would run before anything is judged", "commit the file once you trust it, then retry").As(lane.ProjectShape)
	}
	if head, why := c.committedConfig(r); why != "" {
		return "", lane.Refuse(host.Policy, "the project's yarnPath runs "+rel+", and "+why+": it is code that would run before anything is judged", "commit "+configFile+" once you trust it, then retry").As(lane.ProjectShape)
	} else if head.release == "" || path.Clean(strings.TrimPrefix(head.release, r.Project+"/")) != rel {
		return "", lane.Refuse(host.Policy, "the project's yarnPath runs "+rel+", and that yarnPath is not committed in "+configFile+": it is code that would run before anything is judged", "commit "+configFile+" once you trust it, then retry").As(lane.ProjectShape)
	}
	return file, nil
}

// committedConfig reads the committed .yarnrc.yml at HEAD so a yarnPath or
// workspace-tools plugin cannot be introduced by an uncommitted edit.
func (c *command) committedConfig(r *lane.Run) (settings, string) {
	head, err := lane.ReadCommitted(r.Gate.Host, r.Project, configFile)
	switch {
	case err != nil:
		return settings{}, "the committed " + configFile + " cannot be read (" + err.Error() + ")"
	case !head.Repository:
		return settings{}, "the project is not in a git work tree, so nothing says that " + configFile + " was there before"
	case !head.Found:
		return settings{}, configFile + " is not committed"
	}
	parsed, err := projectSettings(head.Raw, r.Gate.Host.Caller.Lookup)
	if err != nil {
		return settings{}, "the committed " + configFile + " cannot be read (" + err.Error() + ")"
	}
	return parsed, ""
}

// committed says why a file of the project is not the one of the head commit,
// and nothing when it is. The bytes are kept: they are what runs.
func (c *command) committed(r *lane.Run, rel string) string {
	raw, err := lane.ReadFile(r.Project + "/" + rel)
	if err != nil {
		return "it cannot be read"
	}
	head, err := lane.ReadCommitted(r.Gate.Host, r.Project, rel)
	switch {
	case err != nil:
		return "the committed one cannot be read (" + err.Error() + ")"
	case !head.Repository:
		return "the project is not in a git work tree, so nothing says that it was there before"
	case !head.Found:
		return "it is not committed"
	case string(head.Raw) != string(raw):
		return "it differs from the committed one"
	}
	c.raw[rel], c.live[rel] = raw, lane.Digest(raw)
	return ""
}

// --- the scripts that did not run ---------------------------------------------

func (c *command) RunScripts(paths []string, truncated bool) string {
	var names []string
	for _, at := range paths {
		names = append(names, packageAt(at))
	}
	slices.Sort(names)
	text := "yarn rebuild " + strings.Join(slices.Compact(names), " ")
	if truncated {
		text += " (the listed packages; yarn rebuild with no argument rebuilds every package of the tree)"
	}
	if !c.scripts() {
		text += "; Yarn runs the scripts of a package only with enableScripts: true, or when dependenciesMeta of the project's package.json has built: true for it"
	}
	return text
}

// packageAt is the name a package is installed under.
func packageAt(at string) string {
	return at[strings.LastIndex(at, "node_modules/")+len("node_modules/"):]
}

// scripts reports whether Yarn itself would run the scripts of packages here.
func (c *command) scripts() bool {
	for _, value := range []string{c.rt.gate.Host.Caller.Get("YARN_ENABLE_SCRIPTS"), c.project.scripts, c.home.scripts, c.known["enableScripts"].text()} {
		if value != "" {
			return value == "true" || value == "1"
		}
	}
	return true
}

func (c *command) RunOwnScripts(dir string, events []string) string {
	var lines []string
	for _, event := range events {
		line := "yarn run " + event
		if dir != "" {
			line = "yarn --cwd " + dir + " run " + event
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "; ")
}
