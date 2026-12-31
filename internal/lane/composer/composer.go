//go:build linux

// Package composer is Composer's half of the project lane. Package lane
// decides what may be installed; this one tells it what a Composer command
// means and lets the real Composer do the two things only Composer can do:
// write a composer.lock, and install one.
//
// No Composer of the lane loads a plugin or runs a script, and each runs in an
// environment built from nothing, with a cache of safe's own (runtime.go). The
// project's files are copied once and every check reads the copy (read.go). A
// setting, a repository or a plugin with which another tree could come out than
// the one judged is a shape the lane does not cover: today's gate keeps that
// project.
//
// A composer.lock has no digest of its archives: it names a commit. What the
// lane holds instead, and what stays unproved, is in tree.go.
package composer

import (
	"cmp"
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

// command is one Composer command in the lane.
type command struct {
	args []string
	line line
	rt   runtime

	// The copies of the project: as it was read, where Composer writes the
	// plan, and where the frozen install is tried.
	snapshot, projection, frozen string
	// live is the digest of each file the command rests on.
	live          map[string]string
	hasLock, auth bool

	settings settings
	// own is the project's composer.json, and known what a plan is compared
	// with (sources.go).
	own   manifest
	known *states
	// patches are what composer-patches puts in the packages of the plan.
	patches map[string][]patch
	// plan is what the judged composer.lock lists, and events what Composer
	// would have run around the installation.
	plan   *lockfile
	events []string
	links  []string
	// hasOtherRepos / packagistDisabled keep bare-package @latest translation
	// from sending non-Packagist names to repo.packagist.org.
	hasOtherRepos     bool
	packagistDisabled bool
	// origOperands keeps caller operands before @latest/cooldown translation so
	// Again rewrites the original command line cleanly.
	origOperands []string
}

// Run takes a Composer project command through the lane. args are the words
// after "composer".
func Run(g *gate.Gate, args []string) gate.LaneResult {
	c := &command{args: args}
	c.line = readLine(args)
	return lane.Do(g, c, c.line.verb)
}

// Covers gives the command that a line is, when the lane judges it. The line
// must have it by its full name and without "global": the gate asks for the
// full name of an abbreviated one, and the global project has no lockfile to
// compare with.
func Covers(args []string) string {
	if l := readLine(args); slices.Contains(covered, l.verb) && !l.inert {
		return l.verb
	}
	return ""
}

var covered = []string{"install", "update", "require", "remove", "reinstall"}

const ecosystem = "composer"

func (*command) Tool() string      { return "composer" }
func (*command) Ecosystem() string { return ecosystem }
func (*command) Manifest() string  { return "composer.json" }
func (*command) Lockfile() string  { return "composer.lock" }
func (*command) TreeDir() string   { return "vendor" }

// TreeRecord is empty: no package of Composer's has an install script, so
// there is no introduction to tell from the previous tree.
func (*command) TreeRecord() string { return "" }

func (*command) Covered() string {
	return "change the command, or the project, to a form the lane covers (composer install, update, require or remove with the default vendor directory), then retry"
}

func (*command) CoveredProject() string {
	return "packages with a commit or an archive over TLS or SSH, path packages inside the project, the default vendor directory, plugins that change no installed package"
}

func (*command) Exact(version string) bool {
	eco, _ := projectlane.EcosystemOf(ecosystem)
	return eco.ValidVersion(version)
}

func (*command) Releases() releases.Registry { return packagist(nil) }

// Again keeps a composer require. For another command it is a composer update
// that holds the packages to the versions, whoever brings them; composer.json
// keeps its constraint. Another major version is outside of that constraint,
// so it takes a composer require.
func (c *command) Again(r *lane.Run, picks []lane.Pick) []string {
	now, beyond, direct := map[string]string{}, false, true
	for _, pick := range picks {
		now[pick.Name] = pick.Version
		beyond, direct = beyond || pick.CrossesMajor, direct && pick.Direct
	}
	words := []string{"composer"}
	if c.line.verb == "require" {
		var operands []string
		for _, root := range c.line.named() {
			version := cmp.Or(now[root.Name], root.Version)
			delete(now, root.Name)
			operands = append(operands, strings.TrimSuffix(root.Name+":"+version, ":"))
		}
		for _, pick := range picks {
			if now[pick.Name] != "" {
				operands = append(operands, pick.Name+":"+pick.Version)
			}
		}
		old := c.line.operands
		if len(c.origOperands) > 0 {
			old = c.origOperands
		}
		return append(words, lane.Reworded(c.args, old, operands)...)
	}
	if c.line.dir != "" {
		words = append(words, "--working-dir="+c.line.dir)
	}
	if !beyond {
		words = append(words, "update")
		// Put the exact constraint on each partial-update operand. A --with
		// solver constraint does not name a version for the cooldown gate.
		for _, pick := range picks {
			words = append(words, pick.Name+":"+pick.Version)
		}
		return append(words, "--with-dependencies")
	}
	manifest, err := readManifest(r.Plan.Manifest)
	if err != nil || !direct {
		return nil
	}
	words = append(words, "require")
	dev := 0
	for _, pick := range picks {
		if _, found := manifest.object.object("require-dev")[pick.Name]; found {
			dev++
		}
		words = append(words, pick.Name+":"+pick.Version)
	}
	switch dev {
	case 0:
	case len(picks):
		words = append(words, "--dev")
	default:
		return nil
	}
	return words
}

// Fetch is for the archives of packages that bundle others. Composer has none.
func (*command) Fetch(*lane.Run, string, string, string) {}

func (c *command) Route(r *lane.Run) *lane.Stop {
	if c.line.inert {
		return &lane.Stop{Route: lane.HandOver}
	}
	if stop := c.locate(r); stop != nil {
		return stop
	}
	if pinned(r) {
		return r.OneShot("the operator put this project on the one-shot route (safe run one-shot-project list)")
	}
	if stop := r.Prepare(); stop != nil {
		return stop
	}
	if stop := environment(r); stop != nil {
		return stop
	}
	if stop := c.line.stop(r); stop != nil {
		return stop
	}
	c.rt = runtime{run: r}
	switch err := c.rt.resolve(); {
	case err == errNoComposer:
		return &lane.Stop{Code: 127, Line: "safe: gate: composer: command not found (" + err.Error() + ")"}
	case err != nil:
		if odd, ok := err.(unfit); ok && odd.refuse {
			return r.Unsupported(odd.why)
		}
		return r.OutOfReach(err.Error())
	}
	if r.Storage.Prepare("composer-cache", "composer-archives", "state") != nil {
		return lane.Broken("safe's lane storage cannot be established as private", "fix the safe data directory and retry — safe doctor")
	}
	if stop := r.OpenScratch(); stop != nil {
		return stop
	}
	c.snapshot, c.projection, c.frozen = r.Scratch+"/snapshot", r.Scratch+"/projection", r.Scratch+"/frozen"
	if err := c.rt.environment(c.line.noCache); err != nil {
		return lane.Broken("cannot prepare lane storage", "fix temporary storage and retry")
	}
	return c.rt.askVersion(r)
}

// locate names the project by its physical path: --working-dir, or the
// directory of the command.
func (c *command) locate(r *lane.Run) *lane.Stop {
	dir, err := syscall.Getwd()
	if c.line.dir != "" {
		dir, err = filepath.EvalSymlinks(r.Gate.Path(c.line.dir))
	} else if err == nil && r.Gate.Dir != "" {
		dir, err = filepath.EvalSymlinks(r.Gate.Path("."))
	}
	if err == nil {
		dir, err = filepath.Abs(dir)
	}
	if err != nil {
		return lane.Refuse(host.Policy, "the project directory cannot be read", "retry from the project root")
	}
	if strings.Contains(dir, "\n") {
		return lane.Refuse(host.Policy, "the project's path contains a newline", "run the command from a directory whose path has no newline")
	}
	r.Project = dir
	return nil
}

// pinned reports whether the operator put this project on the one-shot route.
func pinned(r *lane.Run) bool {
	roots := r.Gate.Host.Roots
	switch (projectlane.OneShotStore{Home: roots.Home, Config: roots.Config}).CheckDir(r.Project) {
	case projectlane.OneShotPinned:
		return true
	case projectlane.OneShotReplaced:
		r.Say("a one-shot decision names this path, but another directory stands on it now, so it is not honoured (safe run one-shot-project list)")
	}
	return false
}

// Graph reads a composer.lock. An entry the lane cannot hold to its source is
// kept as one of no kind: Read and Resolve end the command before a plan has
// one, and in a baseline it is only what the plan is compared with.
func (c *command) Graph(r *lane.Run, path string, hosts projectlane.Hosts) (projectlane.Graph, error) {
	raw, err := lane.ReadFile(path)
	if err != nil {
		return projectlane.Graph{}, err
	}
	lock, err := readLock(raw)
	if err != nil {
		return projectlane.Graph{}, err
	}
	var named []string
	if manifest, err := readManifest(r.Plan.Manifest); err == nil {
		named = manifest.requires()
	}
	artifacts := make([]projectlane.Artifact, 0, len(lock.packages))
	for _, p := range lock.packages {
		a := projectlane.Artifact{Name: p.name, Version: p.version, Source: p.address(), Hash: p.hash(), Path: p.path(), Dev: p.dev, Unattested: p.unattested()}
		switch {
		case p.problem() != "":
			a.Kind, a.Unattested = projectlane.KindUnknown, ""
		case p.local():
			a.Kind = projectlane.KindLocal
		case p.packagist:
			a.Registry = registryHost
		}
		if a.Unattested != "" && path == r.Plan.Lockfile {
			a.Established = c.states(r).established(p)
		}
		if slices.Contains(named, p.name) {
			a.NamedBy = []string{""}
		}
		for _, name := range p.requires {
			for _, other := range lock.packages {
				if other.name == name || slices.Contains(other.provides, name) {
					a.Needs = append(a.Needs, other.path())
				}
			}
		}
		artifacts = append(artifacts, a)
	}
	return projectlane.NewGraph(ecosystem, artifacts, hosts)
}

// Publication is the judged composer.lock with the composer.json that goes
// with it. Every file the command rests on must still be what was read.
func (c *command) Publication(r *lane.Run) (projectlane.BindRequest, *lane.Stop) {
	request := projectlane.BindRequest{Live: c.live, Layout: &projectlane.TreeLayout{Root: c.TreeDir(), Assumptions: assumptions}}
	add := func(to *[]projectlane.File, from, name string) *lane.Stop {
		raw, err := lane.ReadFile(from + "/" + name)
		if err != nil {
			return lane.Broken("the judged "+name+" cannot be read back", "fix temporary storage and retry")
		}
		*to = append(*to, projectlane.File{Rel: name, Content: raw})
		return nil
	}
	for _, name := range []string{c.Lockfile(), c.Manifest()} {
		if stop := add(&request.Publish, c.projection, name); stop != nil {
			return request, stop
		}
	}
	if r.Plan.LockOnly {
		return request, nil
	}
	if c.auth {
		if stop := add(&request.Copy, c.snapshot, authFile); stop != nil {
			return request, stop
		}
	}
	request.Env, request.Argv = c.rt.env, c.rt.words(c.line.install())
	request.Layout.Links = c.links
	request.Layout.Check = c.treeCheck(r)
	return request, nil
}

// Admit has nothing to add: Resolve ends the command on an entry of the plan
// that the lane cannot hold to its registry, and the graph binds the others.
func (*command) Admit(*lane.Run) *lane.Stop { return nil }

// --- what did not run ---------------------------------------------------------

// Scripts reports the events of the project's own scripts and of its plugins.
// Composer runs no script of another package.
func (c *command) Scripts(r *lane.Run, manifest string, request projectlane.ScriptsRequest) (projectlane.ScriptsReport, error) {
	report := projectlane.ScriptsReport{SchemaVersion: 3, Source: projectlane.ScriptsLock, Previous: "none",
		Packages: []projectlane.ScriptPackage{}, Unread: []projectlane.ScriptPackage{}}
	if request.TreeRoot != "" {
		report.Source = projectlane.ScriptsSource
	}
	if manifest != "" {
		report.Root = &projectlane.RootScripts{Events: c.events}
	}
	return report, nil
}

func (*command) RunScripts([]string, bool) string { return "" }

// RunOwnScripts gives the commands in the order Composer has the events. The
// events around the autoloader need the dump itself: a plugin can add to what
// it writes.
func (c *command) RunOwnScripts(_ string, events []string) string {
	at := ""
	if c.line.dir != "" {
		at = " --working-dir=" + gate.ShellWord(c.line.dir)
	}
	dev := ""
	if c.line.noDev {
		dev = " --no-dev"
	}
	var lines []string
	for _, event := range events {
		text := "composer run-script" + dev + at + " " + event
		if strings.HasSuffix(event, "-autoload-dump") {
			text = "composer dump-autoload" + strings.Join(append([]string{""}, c.line.autoloader...), " ") + dev + at
		}
		if !slices.Contains(lines, text) {
			lines = append(lines, text)
		}
	}
	text := strings.Join(lines, "; ")
	if plugins := c.settings.plugins; len(plugins) > 0 {
		text += "; the plugins " + strings.Join(plugins, ", ") + " run with them"
	}
	return laneredact.Text(text)
}
