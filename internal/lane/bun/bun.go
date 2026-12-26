//go:build linux

// Package bun is Bun's half of the project lane. Package lane decides what may
// be installed; this one tells it what a Bun command means, and lets the real
// Bun write a lockfile and install one.
//
//   - The caller's Bun is found once and started by its absolute path, in an
//     environment built from nothing (runtime.go).
//   - The files of the project are copied once and read before any Bun runs
//     (read.go). Bun gets settings of the lane's own making (settings.go), with
//     no file of the project or of the home directory.
//   - The resolution runs in a copy of the manifests, with --lockfile-only and
//     scripts off (resolve.go).
//   - Bun checks an archive against the lockfile only when it downloads it, so
//     each install has a cache of its own, filled by hash (store.go).
//   - The installed tree is walked as Node reads it and held to the lockfile
//     before it is published (tree.go).
package bun

import (
	"cmp"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/releases"
)

// The versions of Bun the lane follows: those that were measured. Another one
// can have settings that nobody has read yet.
const (
	major       = 1
	oldestMinor = 4
	newestMinor = 5
)

type command struct {
	args []string
	line commandLine
	rt   runtime

	// within is the directory of the command below the project, "" for the
	// project itself.
	within string
	// snapshot is the project as it was read, projection the copy Bun resolves
	// in.
	snapshot, projection string
	live                 map[string]string
	files                []string
	settings             settings
	registry             string // of the environment, over every file
	from                 projectlane.Registries
	names                []string // the registry packages the files name
	excludes             []string // the names Bun's release-age filter lets through

	plan    *lockfile
	changed []string
	// at is where each package of the plan is in the installed tree.
	at map[string][]string
	// waiting are the scripts of the packages the report lists, by their place.
	waiting map[string]unrun
	// origSpecs keeps caller specs before @latest translation so Again rewrites
	// the original command line cleanly.
	origSpecs []string
}

type unrun struct {
	name   string
	events []string
	gyp    bool
}

// Run takes a Bun project command through the lane.
func Run(g *gate.Gate, args []string) gate.LaneResult {
	if Covers(args) == "" {
		return gate.LaneResult{HandOver: true}
	}
	line := parse(args)
	return lane.Do(g, &command{args: args, line: line}, line.verb)
}

func (*command) Tool() string                { return "bun" }
func (*command) Ecosystem() string           { return "npm" }
func (*command) Manifest() string            { return "package.json" }
func (*command) Lockfile() string            { return "bun.lock" }
func (*command) Exact(version string) bool   { return projectlane.ExactVersion(version) }
func (*command) Releases() releases.Registry { return releases.NPM }
func (*command) TreeDir() string             { return "node_modules" }
func (*command) TreeRecord() string          { return "" }

func (*command) Covered() string {
	return "change the command, or the project, to a form the lane covers (bun install, ci, add, update or remove on registry packages), then retry"
}

func (*command) CoveredProject() string {
	return fmt.Sprintf("registry packages and workspaces, a text lockfile (bun.lock), no security scanner, Bun %d.%d or %d.%d", major, oldestMinor, major, newestMinor)
}

// Again keeps a command that adds packages. For another one it is a bun add,
// which leaves a package in the group of dependencies it is in.
func (c *command) Again(_ *lane.Run, picks []lane.Pick) []string {
	var named, now []string
	for _, pick := range picks {
		if !pick.Direct {
			// Only an override in package.json reaches it.
			return nil
		}
		name := cmp.Or(pick.Alias, pick.Name)
		for _, word := range slices.Concat(c.line.specs, c.origSpecs) {
			if s, ok := argument(word); ok && s.name == name {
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
	if c.line.verb == "add" {
		return append([]string{"bun"}, lane.Reworded(c.args, named, now)...)
	}
	words := []string{"bun", "add"}
	if c.line.lockOnly {
		words = append(words, "--lockfile-only")
	}
	if dir := picks[0].Dir; dir != c.within {
		below, err := filepath.Rel("/"+c.within, "/"+dir)
		if err != nil {
			return nil
		}
		words = append(words, "--cwd="+below)
	}
	return append(words, now...)
}

// StartupInput: Bun would take options of the caller's choice before the lane
// can look at them.
func (*command) StartupInput(r *lane.Run) bool { return r.Gate.Host.Caller.Get("BUN_OPTIONS") != "" }

// Route decides from the words, the environment and the Bun that would run.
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
	registry, refused := chosen(r.Gate.Host.Caller)
	c.registry = registry
	switch {
	case refused != "":
		return r.Unsupported(refused)
	case r.Gate.AuditOnly:
		return r.StartedElsewhere()
	case c.line.refused != "":
		return r.Unsupported(c.line.refused).As(lane.CommandForm)
	}
	return c.start(r)
}

// locate names the project as Bun does: the nearest directory above with a
// package.json, or the workspace that directory belongs to.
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
		if dir, err = filepath.EvalSymlinks(named); os.IsNotExist(err) {
			// Bun says what it makes of a directory that is not there.
			return &lane.Stop{Route: lane.HandOver}
		}
	}
	if err != nil || !filepath.IsAbs(dir) {
		return lane.Refuse(host.Policy, "the project directory cannot be read", "retry from the project root")
	}
	if strings.ContainsAny(dir, "\n\r") {
		return lane.Refuse(host.Policy, "the project's path contains a newline, so it cannot be captured exactly", "run the command from a directory whose path has no newline")
	}
	r.Project = dir
	for at := dir; ; at = filepath.Dir(at) {
		if lane.Exists(at + "/package.json") {
			r.Project = at
			break
		}
		if at == "/" {
			return nil
		}
	}
	member := r.Project
	for at := filepath.Dir(member); at != "/"; at = filepath.Dir(at) {
		if !lane.Regular(at + "/package.json") {
			continue
		}
		rel, _ := filepath.Rel(at, member)
		found, err := projectlane.DiscoverWorkspaces(at, "", projectlane.WorkspaceLimits{})
		if err != nil || !found.HasWorkspaces || !slices.ContainsFunc(found.Patterns, func(pattern string) bool { return fits(pattern, rel) }) {
			continue
		}
		r.Project, c.within = at, rel
		break
	}
	return nil
}

// fits holds a directory to a workspace pattern: names, * and **.
func fits(pattern, dir string) bool {
	parts, names := strings.Split(path.Clean(pattern), "/"), strings.Split(dir, "/")
	var from func(p, n int) bool
	from = func(p, n int) bool {
		if p == len(parts) {
			return n == len(names)
		}
		if parts[p] == "**" {
			return from(p+1, n) || n < len(names) && from(p, n+1)
		}
		if n == len(names) {
			return false
		}
		ok, err := path.Match(parts[p], names[n])
		return ok && err == nil && from(p+1, n+1)
	}
	return from(0, 0)
}

// start finds Bun and gives it its places.
func (c *command) start(r *lane.Run) *lane.Stop {
	path, why := lane.Program(r.Gate, r.Child, "bun", r.Project)
	switch {
	case why != "":
		return r.Unsupported(why)
	case path == "":
		return &lane.Stop{Code: 127, Line: "safe: gate: bun: command not found (no non-wrapper bun on PATH, or none that answers in this project)"}
	}
	if r.Storage.Prepare("bun-packages", "bun-manifests", "state") != nil {
		return lane.Broken("safe's lane storage cannot be established as private", "fix the safe data directory and retry — safe doctor")
	}
	if stop := r.OpenScratch(); stop != nil {
		return stop
	}
	c.rt = runtime{child: r.Child, path: path, scratch: r.Scratch}
	c.snapshot, c.projection = r.Scratch+"/snapshot", r.Scratch+"/projection"
	for _, dir := range []string{"/home", "/tmp", "/neutral"} {
		if os.MkdirAll(r.Scratch+dir, 0o700) != nil {
			return lane.Broken("cannot prepare lane storage", "fix temporary storage and retry")
		}
	}
	// Bun answers some questions in a project only.
	if lane.WriteFile(r.Scratch+"/neutral/package.json", []byte("{}\n")) != nil {
		return lane.Broken("cannot prepare the settings of Bun", "fix temporary storage and retry")
	}
	c.rt.environment(r.Gate.Host.Caller, nil)
	version, code := c.rt.ask("--version")
	if code != 0 || !release.MatchString(version) {
		return &lane.Stop{Code: 127, Line: "safe: gate: bun: command not found (the bun on PATH does not say its version)"}
	}
	c.rt.version = version
	var first, second int
	fmt.Sscanf(version, "%d.%d", &first, &second)
	if first != major || second < oldestMinor || second > newestMinor {
		return r.Unsupported(fmt.Sprintf("Bun %s (the lane follows Bun %d.%d and %d.%d)", version, major, oldestMinor, major, newestMinor)).As(lane.ManagerCapability)
	}
	return nil
}

// RunScripts names the commands for the scripts that did not run. bun pm trust
// runs those of a package and has Bun trust it from then on; it refuses one
// that Bun trusts already, whose scripts are then run one by one.
func (c *command) RunScripts(paths []string, truncated bool) string {
	trusted := c.plan.trusted
	if c.plan.defaults {
		trusted = c.trustedByBun()
	}
	var ask, lines []string
	for _, at := range paths {
		at = strings.TrimPrefix(at, "./")
		w, ok := c.waiting[at]
		switch {
		case !ok || slices.Contains(ask, w.name):
		case !slices.Contains(trusted, w.name):
			ask = append(ask, w.name)
		case w.gyp && !slices.Contains(w.events, "install"):
			lines = append(lines, "node-gyp rebuild --directory "+at)
		default:
			for _, event := range w.events {
				lines = append(lines, "bun run --cwd "+at+" "+event)
			}
		}
	}
	if len(ask) > 0 {
		slices.Sort(ask)
		lines = append([]string{"bun pm trust " + strings.Join(ask, " ")}, lines...)
	}
	line := strings.Join(lines, "; ")
	if truncated {
		line += " (the listed packages)"
	}
	if len(ask) > 0 {
		line += "; bun pm trust also adds the names to trustedDependencies of package.json"
	}
	return line
}

// trustedByBun is Bun's own list, which holds in a project that has none.
func (c *command) trustedByBun() (names []string) {
	answer, _ := c.rt.ask("pm", "default-trusted")
	for line := range strings.Lines(answer) {
		if name, ok := strings.CutPrefix(strings.TrimSpace(line), "- "); ok {
			names = append(names, name)
		}
	}
	return names
}

func (*command) RunOwnScripts(member string, events []string) string {
	var lines []string
	for _, event := range events {
		line := "bun run " + event
		if member != "" {
			line = "bun run --cwd " + member + " " + event
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "; ")
}
