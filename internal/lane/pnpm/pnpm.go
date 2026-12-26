//go:build linux

// Package pnpm is pnpm's half of the project lane. Package lane decides what
// may be installed; this one tells it what a pnpm command means, and lets the
// real pnpm write a lockfile and install one.
//
//   - The caller's pnpm is found once and started by its absolute path, in an
//     environment built from nothing (runtime.go). It never fetches or starts
//     another version of itself.
//   - The files of the project are copied once and read before any pnpm runs
//     (read.go, settings.go). A pnpmfile and the configuration dependencies are
//     code that pnpm loads to resolve: with one of them no pnpm of the lane
//     runs, and the command takes the one-shot route from an established
//     project, or is refused. So does any setting the lane does not know.
//   - pnpm then says which settings are in effect, wherever they come from.
//   - The resolution runs in a copy of the manifests, with --lockfile-only and
//     scripts off (resolve.go).
//   - pnpm takes a file of its store by its date and not by its content, so the
//     lane has a store that only it writes to, and copies out of it. An archive
//     enters that store against the hash of the judged lockfile.
//   - The installed tree is walked as Node reads it and held to the lockfile
//     before it is published (tree.go).
package pnpm

import (
	"cmp"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/releases"
)

// The first and the last major version the lane follows. Another one is a
// change of layout or of settings that nobody has read yet.
const (
	oldest = 11
	newest = 12
)

type command struct {
	args []string
	line commandLine
	rt   runtime

	// within is the directory of the command below the project, "" for the
	// project itself.
	within string
	// snapshot is the project as it was read, projection the copy pnpm resolves
	// in.
	snapshot, projection string
	live                 map[string]string
	files                []string
	workspace            workspaceFile
	members              []string
	bins                 []string
	names                []string // the registry packages the files name
	unread               bool     // a cause for which no pnpm may run here
	bare                 bool     // the project has no package.json of its own
	// placed is why pnpm itself installs the judged lockfile after the lane:
	// the options and settings that say where or how, or which part.
	placed []string
	hands  bool

	// window is the project's own release-age window in minutes, and exempt
	// what it lets through. excludes are what the lane lets through.
	window   int
	windowed bool // somebody set one: 0 turns the filter off, no setting does not
	exempt   []string
	excludes []string
	// age holds the project's settings of that filter as pnpm says them.
	age            map[string]json.RawMessage
	linker         string
	userScriptsOff bool // the operator's own pnpm configuration keeps scripts off
	noBuilds       bool // the settings in effect keep scripts off
	rebuilt        bool // Finish ran pnpm rebuild on the verified tree
	ownStore       bool // a setting of the user or the project chooses the store
	from           registries

	plan    *lockfile
	changed []string
	// at is where each package of the plan is in the installed tree.
	at map[string][]string
	// rebuilds are the names of the packages the scripts report lists.
	rebuilds map[string]string
	// origSpecs keeps caller specs before @latest translation so Again rewrites
	// the original command line cleanly.
	origSpecs []string
}

// Run takes a pnpm project command through the lane.
func Run(g *gate.Gate, args []string) gate.LaneResult {
	line := parse(args)
	if line.verb == "" || line.global {
		return gate.LaneResult{HandOver: true}
	}
	c := &command{args: args, line: line}
	result := lane.Do(g, c, line.verb)
	if c.hands && !result.HandOver && result.Code == 0 {
		h := *g.Host
		caller := h.Caller.Clone()
		if options, dropped := gate.NodeOptions(caller.Get("NODE_OPTIONS")); dropped {
			if options == "" {
				caller.Unset("NODE_OPTIONS")
			} else {
				caller.Set("NODE_OPTIONS", options)
			}
		}
		caller.Set("pnpm_config_ignore_pnpmfile", "true")
		h.Caller = caller
		next := *g
		next.Host = &h
		result.Code = next.Exec("pnpm", line.install()...)
	}
	return result
}

// place notes why the installation is pnpm's own.
func (c *command) place(why string) {
	if !slices.Contains(c.placed, why) {
		c.placed = append(c.placed, why)
	}
}

// ungated ends a refusal of pnpm remove that is about the form of the command
// or of the project. It names nothing to install, and the ordinary gate has
// always let it through: it goes there.
func (c *command) ungated(r *lane.Run, stop *lane.Stop) *lane.Stop {
	if stop != nil && stop.Route == lane.Refused && stop.Kind != "" && c.line.verb == "remove" {
		return r.OneShot(stop.Stake)
	}
	return stop
}

func (*command) Tool() string                { return "pnpm" }
func (*command) Ecosystem() string           { return "npm" }
func (*command) Manifest() string            { return "package.json" }
func (*command) Lockfile() string            { return "pnpm-lock.yaml" }
func (*command) Exact(version string) bool   { return projectlane.ExactVersion(version) }
func (*command) Releases() releases.Registry { return releases.NPM }
func (*command) TreeDir() string             { return "node_modules" }
func (*command) TreeRecord() string          { return "node_modules/.pnpm/lock.yaml" }

func (*command) Covered() string {
	return "change the command, or the project, to a form the lane covers (pnpm install, add, update, remove, dedupe, prune or ci on registry packages), then retry"
}

func (*command) CoveredProject() string {
	return fmt.Sprintf("registry packages and workspaces, a version 9 lockfile, no pnpmfile and no configDependencies, pnpm %d or %d", oldest, newest)
}

// Again keeps a command that names packages. For another one it is a pnpm add,
// which leaves a package in the group of dependencies it is in.
func (c *command) Again(r *lane.Run, picks []lane.Pick) []string {
	var named, now []string
	for _, pick := range picks {
		if !pick.Direct {
			// Only an override in pnpm-workspace.yaml reaches it.
			return nil
		}
		name := cmp.Or(pick.Alias, pick.Name)
		for _, spec := range slices.Concat(c.line.specs, c.origSpecs) {
			if asked, _, versioned := cutKey(spec); versioned && asked == name || spec == name {
				if !slices.Contains(named, spec) {
					named = append(named, spec)
				}
			}
		}
		if pick.Alias != "" {
			name += "@npm:" + pick.Name
		}
		now = append(now, name+"@"+pick.Version)
	}
	if (c.line.verb == "add" || c.line.verb == "update") && len(c.line.specs) > 0 {
		return append([]string{"pnpm"}, lane.Reworded(c.args, named, now)...)
	}
	words := []string{"pnpm", "add"}
	if c.line.lockOnly {
		words = append(words, "--lockfile-only")
	}
	switch dir := picks[0].Dir; {
	case dir == "" && len(c.members) > 0:
		words = append(words, "--workspace-root")
	case dir != c.within:
		if below, err := filepath.Rel("/"+c.within, "/"+dir); err == nil {
			if !strings.HasPrefix(below, ".") {
				below = "./" + below
			}
			words = append(words, "--filter="+below)
		}
	}
	return append(words, now...)
}

// StartupInput: pnpm would load a file of the caller's choice before the lane
// can look at it.
func (c *command) StartupInput(r *lane.Run) bool {
	_, dropped := gate.NodeOptions(r.Gate.Host.Caller.Get("NODE_OPTIONS"))
	return c.line.startup || c.rt.startup || dropped || len(c.chosen(r)) > 0
}

// chosen are the files of credentials and registries the caller names in place
// of the user's own.
func (c *command) chosen(r *lane.Run) (files []string) {
	for _, file := range append(elsewhere(r.Gate.Host.Caller), c.line.auth) {
		if file != "" {
			files = append(files, absolute(r.Gate, file))
		}
	}
	return files
}

// absolute is a file the caller names, for a pnpm that runs somewhere else.
func absolute(g *gate.Gate, file string) string {
	if file = g.Path(file); !filepath.IsAbs(file) {
		here, _ := syscall.Getwd()
		file = filepath.Join(here, file)
	}
	return file
}

// Route decides from the words, the environment and the pnpm that would run.
func (c *command) Route(r *lane.Run) *lane.Stop { return c.ungated(r, c.route(r)) }

func (c *command) route(r *lane.Run) *lane.Stop {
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
	switch {
	case c.line.verb == "install-test":
		return r.OneShot("its test phase runs project code")
	case c.line.fruitless != "":
		return r.OneShot(c.line.fruitless)
	case r.Gate.AuditOnly:
		return r.StartedElsewhere()
	case c.line.refused != "":
		return r.Unsupported(c.line.refused).As(lane.CommandForm)
	}
	return c.start(r)
}

// locate names the project: the workspace that holds the command's directory,
// or that directory.
func (c *command) locate(r *lane.Run) *lane.Stop {
	dir, err := syscall.Getwd()
	named := c.line.dir
	if named == "" {
		named = r.Gate.Selectors.ProjectDir
	}
	if r.Gate.Dir != "" {
		dir = r.Gate.Path(".")
	}
	if err == nil {
		if !filepath.IsAbs(named) {
			named = filepath.Join(dir, named)
		}
		dir, err = filepath.EvalSymlinks(named)
	}
	if err != nil || !filepath.IsAbs(dir) {
		return lane.Refuse(host.Policy, "the project directory cannot be read", "retry from the project root")
	}
	if strings.ContainsAny(dir, "\n\r") {
		return lane.Refuse(host.Policy, "the project's path contains a newline, so it cannot be captured exactly", "run the command from a directory whose path has no newline")
	}
	r.Project = dir
	if c.line.alone {
		return nil
	}
	for at := dir; ; at = filepath.Dir(at) {
		if lane.Exists(at + "/pnpm-workspace.yaml") {
			r.Project = at
			if c.within, _ = filepath.Rel(at, dir); c.within == "." {
				c.within = ""
			}
			return nil
		}
		if at == "/" {
			return nil
		}
	}
}

// start finds pnpm and gives it its environment and its places.
func (c *command) start(r *lane.Run) *lane.Stop {
	c.rt = runtime{gate: r.Gate, child: r.Child}
	switch err := c.rt.resolve(r.Project); {
	case err == errNoPnpm:
		return &lane.Stop{Code: 127, Line: "safe: gate: pnpm: command not found (" + err.Error() + ")"}
	case err != nil:
		return r.Unsupported(err.Error()).As(lane.ManagerCapability)
	}
	if r.Storage.Prepare("pnpm-store", "pnpm-cache", "pnpm-state", "state") != nil {
		return lane.Broken("safe's lane storage cannot be established as private", "fix the safe data directory and retry — safe doctor")
	}
	files := c.chosen(r)
	if err := c.rt.environment(r, c.line.auth); err != nil {
		return r.Unsupported(err.Error()).As(lane.ManagerSetting)
	}
	for _, name := range c.rt.placed {
		c.place("the variable " + name)
	}
	if text := c.rt.credentials(files, r.Project); text != "" {
		return r.Unsupported(text).As(lane.ManagerSetting)
	}
	for _, setting := range c.line.settings {
		if name, value, _ := strings.Cut(setting, "="); strings.Contains(name, "//") {
			c.rt.secrets = append(c.rt.secrets, value)
		}
	}
	r.Conceal(c.rt.secrets...)
	if len(c.line.placed) > 0 {
		c.place(strings.Join(c.line.placed, " "))
	}
	if c.line.offline && selecting(c.line.verb) {
		r.Say("--offline: the lane asks the registry for what the command introduces, and the evidence about it")
	}
	if stop := r.OpenScratch(); stop != nil {
		return stop
	}
	// pnpm names a new manifest after its directory.
	c.snapshot, c.projection = r.Scratch+"/snapshot", r.Scratch+"/projection/"+filepath.Base(r.Project)
	if lane.WriteFile(r.Scratch+"/neutral/package.json", []byte("{}\n")) != nil {
		return lane.Broken("cannot prepare lane storage", "fix temporary storage and retry")
	}
	if c.rt.corepack() {
		// Its version is the project's to say, and it fetches it.
		r.Collect("a pnpm that corepack fetches", "package.json")
		c.unread = true
		return nil
	}
	if c.rt.ask(r.Scratch+"/neutral") != nil {
		return &lane.Stop{Code: 127, Line: "safe: gate: pnpm: command not found (" + errNoPnpm.Error() + ")"}
	}
	c.rt.settings = c.line.settings
	return nil
}

// pin chooses the pnpm for a project that names one. pnpm would fetch the
// named version unjudged; the lane takes it when it is on this machine already,
// and otherwise lets the pnpm at hand write the same lockfile format.
func (c *command) pin(r *lane.Run, m manifest) {
	if c.unread {
		return
	}
	if m.manager != "" && m.manager != "pnpm" {
		r.Collect("a project whose package manager is "+laneredact.Text(m.manager), "package.json")
		c.unread = true
		return
	}
	major := c.rt.major
	if exact.MatchString(m.pin) && m.pin != c.rt.version {
		found := c.rt.adopt(m.pin, r.Scratch+"/neutral", r.Project)
		if major = majorOf(m.pin); !found && major >= oldest && major <= newest && c.rt.major >= oldest && c.rt.major <= newest {
			r.Say("the project names pnpm %s, which is not on this machine; pnpm %s runs in its place and nothing fetches the other one", m.pin, c.rt.version)
		} else if !found {
			major = min(major, c.rt.major)
		}
	}
	if major < oldest || major > newest {
		version := c.rt.version
		if exact.MatchString(m.pin) {
			version = m.pin
		}
		r.Collect(fmt.Sprintf("pnpm %s (the lane follows pnpm %d and %d)", version, oldest, newest), "package.json", "pnpm-lock.yaml")
		c.unread = true
	}
}

func majorOf(version string) (major int) {
	fmt.Sscanf(version, "%d", &major)
	return major
}

func (c *command) RunScripts(paths []string, truncated bool) string {
	var names, waiting []string
	for _, path := range paths {
		name := c.rebuilds[strings.TrimPrefix(path, "./")]
		if name == "" || slices.Contains(names, name) {
			continue
		}
		names = append(names, name)
		if !slices.Contains(c.workspace.allowed, name) {
			waiting = append(waiting, name)
		}
	}
	slices.Sort(names)
	line := "pnpm rebuild " + strings.Join(names, " ")
	if c.noBuilds {
		line += " --config.ignore-scripts=false"
	}
	if truncated {
		line += " (the listed packages)"
	}
	if len(waiting) > 0 {
		slices.Sort(waiting)
		line += "; pnpm runs the scripts of a package only when allowBuilds of pnpm-workspace.yaml has it as true, which is not so for " + strings.Join(waiting, ", ")
	}
	return line
}

func (*command) RunOwnScripts(member string, events []string) string {
	var lines []string
	for _, event := range events {
		line := "pnpm run " + event
		if member != "" {
			line = "pnpm -C " + member + " run " + event
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "; ")
}
