//go:build linux

// Package npm is npm's half of the project lane. Package lane decides what may
// be installed; this one tells it what an npm command means and lets the real
// npm do the two things only npm can do: write a lockfile, and install one.
//
// npm runs with the project's configuration, on machines where that
// configuration comes from whoever wrote the project. So:
//
//   - the caller's npm and Node are found once and started by absolute path, in
//     an environment that is built from nothing (runtime.go);
//   - a word of the command that the lane cannot give to the projection and to
//     the frozen install alike is refused (arguments.go), and so is a place
//     where npm would read or write before anything is judged;
//   - the project's files are copied once, and every check and every npm run
//     reads the copy (read.go);
//   - npm's own loader says which settings are in effect. A setting that loads
//     code, expands a variable where it has no business or reads differently
//     from one run to the next is refused. A registry credential may come from
//     the environment, through the operator's own files only (config.go);
//   - the frozen install reads the same configuration once more, in the
//     staging directory, before npm starts there.
//
// No npm of the lane runs a script, and none installs onto a tree that exists.
package npm

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/gate/npmgate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/releases"
)

// command is one npm command in the lane.
type command struct {
	// args are the caller's words, word the one that names the command and at
	// its position, from 1.
	args []string
	word string
	at   int
	// words are the same with the command first and without --prefix, whose
	// directory is the project then. The lane builds its own npm lines from
	// them, so npm never reads the order the caller wrote.
	words    []string
	prefixed bool
	// here is the directory the command was typed in.
	here string

	rt runtime
	// startup: npm's own reading found a setting that loads a file at
	// start-up.
	startup bool

	// What parse read.
	projected, carried, specs []string
	// specPos is the index in projected of each specs entry; origSpecs keeps
	// translated arguments as the caller typed them so Again can replace them.
	specPos   []int
	origSpecs []string
	// shown are the options that change what npm prints and nothing else.
	shown  []string
	saves  bool
	choice choice

	// The three copies of the project: as it was read, where npm writes the
	// plan, and where the frozen install is tried.
	snapshot, projection, frozen string
	// live is the digest of each file the command rests on.
	live      map[string]string
	hasLock   bool
	hasConfig bool
	// unadmitted: the project's .npmrc has a line no npm of the lane may read.
	unadmitted bool

	// alone: the project declares no workspaces and is no member of any above,
	// and npm is told not to look. rooted: the project declares workspaces.
	alone, rooted bool
	// entered: the command was typed in a member, and the project is the root
	// above it. looked counts the directories above that were read.
	entered           bool
	looked            int
	members           []member
	selected, targets []string
	// changed are the manifests npm rewrote, kept the others.
	changed, kept []string

	// excludes are the names npm's release-age filter does not hold back:
	// safe's own reading judges their versions.
	excludes  []string
	selection projectlane.Selection
	// ownCache: npm's cache is in the command's scratch directory.
	ownCache bool
}

// Run takes an npm project command through the lane.
func Run(g *gate.Gate, args []string) gate.LaneResult {
	word, at, _ := npmgate.Locate(args)
	verb := npmgate.Canonical(word)
	if verb == "" {
		verb = word
	}
	return lane.Do(g, &command{args: args, word: word, at: at}, verb)
}

func (*command) Tool() string      { return "npm" }
func (*command) Ecosystem() string { return "npm" }
func (*command) Manifest() string  { return "package.json" }
func (*command) Lockfile() string  { return "package-lock.json" }

func (*command) Covered() string {
	return "change the command, or the project, to a form the lane covers (npm install or npm update on registry packages), then retry"
}

func (*command) CoveredProject() string {
	return "registry dependencies, a version 2 or 3 lockfile, an npm the lane supports"
}

func (*command) Exact(version string) bool   { return projectlane.ExactVersion(version) }
func (*command) Releases() releases.Registry { return releases.NPM }
func (*command) TreeDir() string             { return "node_modules" }
func (*command) TreeRecord() string          { return "node_modules/.package-lock.json" }

// Graph marks, in the plan alone, the entries npm will not install.
func (c *command) Graph(r *lane.Run, lockfile string, hosts projectlane.Hosts) (projectlane.Graph, error) {
	graph, err := projectlane.LoadGraph(lockfile, hosts)
	if err != nil || lockfile != r.Plan.Lockfile {
		return graph, err
	}
	raw, err := lane.ReadFile(lockfile)
	if err != nil {
		return graph, err
	}
	graph.MarkExtraneous(raw, c.selection.LegacyPeers)
	return graph, nil
}

func (*command) Scripts(r *lane.Run, manifest string, request projectlane.ScriptsRequest) (projectlane.ScriptsReport, error) {
	return projectlane.ReadScriptsFiles(r.Plan.Lockfile, "", manifest, request)
}

func (*command) RunScripts(paths []string, truncated bool) string {
	line := "npm rebuild " + strings.Join(paths, " ")
	if truncated {
		line += " (the listed packages; npm rebuild with no argument rebuilds every package of the tree, those already present included)"
	}
	return line + "; npm decides what it runs: its own script policy applies, and it can skip a script that a lockfile entry does not declare"
}

// RunOwnScripts gives one `npm run` for each event. With --ignore-scripts npm
// runs the named script alone.
func (*command) RunOwnScripts(member string, events []string) string {
	var lines []string
	for _, event := range events {
		line := "npm run " + event
		if member != "" {
			line += " -w " + member
		}
		lines = append(lines, line+" --ignore-scripts")
	}
	if member != "" {
		return strings.Join(lines, "; ")
	}
	return strings.Join(lines, "; ") +
		"; an explicitly named script runs whatever npm's script policy says and its pre- and post- scripts do not (measured on npm 11.20.0 and 12.2.1, also with ignore-scripts=true in the user configuration)"
}

// covered are the npm commands the lane judges.
var covered = []string{"install", "update", "ci", "dedupe", "prune"}

// Route decides from the words, the environment and the runtime, in this
// order: what the ordinary gate or the operator's standing decision takes,
// then every place npm could read or write too early, then npm itself.
func (c *command) Route(r *lane.Run) *lane.Stop {
	global := plainGlobal(c.args)
	if !global {
		if stop := c.locate(r); stop != nil {
			return stop
		}
		if c.pinned(r) {
			return r.OneShot("the operator put this project on the one-shot route (safe run one-shot-project list)")
		}
	}
	if stop := globalForm(r, c.args); stop != nil {
		return stop
	}
	if global {
		return &lane.Stop{Route: lane.HandOver}
	}
	if stop := r.Prepare(); stop != nil {
		return stop
	}
	if stop := destinationOption(r, c.args); stop != nil {
		return stop
	}
	if stop := environment(r); stop != nil {
		return stop
	}
	if stop := c.start(r); stop != nil {
		return stop
	}
	if stop := c.named(r); stop != nil {
		return stop
	}
	return c.above(r)
}

// locate names the project by its physical path.
func (c *command) locate(r *lane.Run) *lane.Stop {
	dir, err := syscall.Getwd()
	if err == nil && r.Gate.Dir != "" {
		dir, err = filepath.EvalSymlinks(r.Gate.Path("."))
	}
	if err != nil || !filepath.IsAbs(dir) {
		return lane.Refuse(host.Policy, "the project directory cannot be read", "retry from the project root")
	}
	if strings.Contains(dir, "\n") {
		return lane.Refuse(host.Policy, "the project's path contains a newline, so it cannot be captured exactly (it could name a sibling directory)", "run the command from a directory whose path has no newline")
	}
	c.here = dir
	c.words = c.commandFirst()
	words, to, found := withoutPrefix(c.words)
	if !found {
		r.Project = nearest(dir)
		return nil
	}
	if !filepath.IsAbs(to) {
		to = filepath.Join(dir, to)
	}
	if r.Project, err = filepath.EvalSymlinks(to); err != nil {
		return lane.Refuse(host.Policy, "the directory of --prefix ("+laneredact.Text(to)+") cannot be read", "name a directory that exists")
	}
	c.words, c.prefixed = words, true
	return nil
}

func (c *command) commandFirst() []string {
	if c.at == 0 {
		return c.args
	}
	return slices.Concat([]string{c.word}, c.args[:c.at-1], c.args[c.at:])
}

// nearest is the directory npm works on: the first one, from here up, with a
// manifest or an installed tree. Whether that one is a workspace of another is
// a question for above.
func nearest(here string) string {
	for dir := here; ; dir = filepath.Dir(dir) {
		manifest, noManifest := os.Stat(dir + "/package.json")
		tree, noTree := os.Stat(dir + "/node_modules")
		if noManifest == nil && !manifest.IsDir() || noTree == nil && tree.IsDir() {
			return dir
		}
		if dir == "/" {
			return here
		}
	}
}

// environment refuses the variables that make npm read or write somewhere
// else.
func environment(r *lane.Run) *lane.Stop {
	env := r.Gate.Host.Caller
	if found := selectors(env); found != nil {
		return r.Unsupported("the environment variable " + found[0] + ", which selects where npm reads its configuration from and would be dropped from the environment the lane gives npm; unset it and retry")
	}
	if found := workspaceSelectors(env); found != nil {
		return r.Unsupported("a workspace selection set by environment variable " + found[0] + " (unset it and pass -w or --workspaces on the command line)").As(lane.CommandForm)
	}
	if found := destinations(env, r.Project); found != nil {
		return r.Unsupported("the environment setting " + found[0] + ", which points into the project where npm would write before publication")
	}
	return nil
}

// start finds npm and gives it its environment and its places.
func (c *command) start(r *lane.Run) *lane.Stop {
	c.rt = runtime{gate: r.Gate, child: r.Child}
	switch err := c.rt.resolve(c.here); {
	case err == errNoNpm:
		return &lane.Stop{Code: 127, Line: "safe: gate: npm: command not found (" + err.Error() + ")"}
	case err != nil:
		return r.Unsupported(err.Error())
	}
	if err := c.rt.environment(); err != nil {
		return r.Unsupported("the environment (" + err.Error() + ")")
	}
	if r.Storage.Prepare("npm-cache", "npm-logs", "state") != nil {
		return lane.Broken("safe's lane storage cannot be established as private", "fix the safe data directory and retry — safe doctor")
	}
	if stop := r.OpenScratch(); stop != nil {
		return stop
	}
	c.rt.scratch = r.Scratch
	c.snapshot, c.projection, c.frozen = r.Scratch+"/snapshot", r.Scratch+"/projection", r.Scratch+"/frozen"
	if c.rt.writeProbe() != nil {
		return lane.Broken("cannot prepare lane storage", "fix temporary storage and retry")
	}
	return nil
}

// named holds safe's reading of the command word to npm's own.
func (c *command) named(r *lane.Run) *lane.Stop {
	command, err := c.rt.deref(c.word)
	switch {
	case err != nil:
		return lane.Broken("the selected npm's command resolution cannot be asked", breakageAbove)
	case command == "":
		return &lane.Stop{Route: lane.Unresolved}
	case command != r.Verb:
		return lane.Broken("safe reads this command as npm "+r.Verb+" and the selected npm resolves it to npm "+command+": safe's command table does not match this npm",
			"type the command's full name, or update safe, then retry")
	case r.Gate.AuditOnly:
		return r.StartedElsewhere()
	case !slices.Contains(covered, r.Verb):
		return lane.Refuse(host.Policy, "npm "+r.Verb+" is not routed by the project lane", "use npm install, update, ci, dedupe or prune, which the lane covers, then retry")
	}
	return nil
}
