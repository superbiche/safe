//go:build linux

// Package uv is uv's half of the project lane. Package lane decides what may
// be installed; this one tells it what a uv command means and lets the real uv
// do the two things only uv can do: write a uv.lock, and install one.
//
// No uv of the lane runs code of a package or of the project before the plan is
// judged: a resolution that needs a build stops, because the interpreter it is
// given runs nothing (plan, in runtime.go), and the judged installation takes
// wheels only (resolve.go). Each uv runs in an environment built from
// nothing, with a cache of safe's own and the interpreter the lane found
// (runtime.go). The project's files are copied once and every check reads the
// copy (project.go). A setting, an index or a source with which something else
// could come out than what is judged is a shape the lane does not cover:
// today's gate keeps that project (beyond.go).
//
// The project's own packages are its own code. uv builds them once the judged
// environment is in place, with build requirements that were judged with the
// plan and nothing else (build.go).
//
// How the environment is held to the plan, and what stays unproved, is in
// tree.go. uv run has the shortest way through: see fresh.
package uv

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/releases"
	"github.com/superbiche/safe/internal/tomlread"
)

// command is one uv command in the lane.
type command struct {
	args []string
	line line
	rt   runtime

	// directory is where uv goes first and start where it looks for the
	// project. projectDir is the root of the workspace.
	directory, start, projectDir string
	// The copies: the project as it was read, by its relative paths, and where
	// uv writes the plan, by absolute ones.
	snapshot, projection string
	// taken is the digest of each file the command rests on, by its absolute
	// path, and members are the directories of the workspace.
	taken   map[string]string
	members []string
	hasLock bool

	root manifest
	// settings are the ones in effect, and fromFile those of a uv.toml or of a
	// directory above.
	settings, fromFile tomlread.Table
	// ownAge: the project or the command has a release-age filter of its own.
	ownAge, compiled bool

	before, plan *lockfile
	// headLock is the uv.lock of the head commit, once it was asked for.
	headLock *lockfile
	headRead bool
	// noted are the causes collected since the last decision, and higher the file
	// above the project that uv takes its settings from.
	noted []noted
	// commits are the files of the head commits that were asked for.
	commits map[string]lane.Committed
	higher  string
	// wanted are the packages of the plan this machine gets, and own the
	// project's own among what uv installs.
	wanted, own []installed
	builds      []build
}

// Run takes a uv project command through the lane. args are the words after
// "uv".
func Run(g *gate.Gate, args []string) gate.LaneResult {
	c := &command{args: args, taken: map[string]string{}}
	c.line = readLine(args)
	return lane.Do(g, c, c.line.verb)
}

// Covers gives the command that a line is, when the lane judges it.
func Covers(args []string) string {
	if l := readLine(args); verbLetter[l.verb] != "" && !l.idle() {
		return l.verb
	}
	return ""
}

const ecosystem = "python"

func (*command) Tool() string      { return "uv" }
func (*command) Ecosystem() string { return ecosystem }
func (*command) Manifest() string  { return "pyproject.toml" }
func (*command) Lockfile() string  { return "uv.lock" }
func (*command) TreeDir() string   { return treeName }

// TreeRecord is empty: a wheel has no install script, so there is no
// introduction to tell from the previous environment.
func (*command) TreeRecord() string { return "" }

func (*command) Covered() string {
	return "change the command, or the project, to a form the lane covers (uv sync, add, remove, lock or run on packages with wheels from PyPI or a registered index), then retry"
}

func (*command) CoveredProject() string {
	return "packages with wheels from PyPI or from an index the operator registered, sources that are directories of this machine, the default .venv"
}

func (*command) Exact(version string) bool {
	eco, _ := projectlane.EcosystemOf(ecosystem)
	return eco.ValidVersion(version)
}

func (*command) Releases() releases.Registry { return pypi }

// Fetch is for the archives of packages that bundle others. Python has none.
func (*command) Fetch(*lane.Run, string, string, string) {}

func (c *command) Route(r *lane.Run) *lane.Stop {
	c.line.environment(r.Gate.Host.Caller.Get)
	if c.line.idle() {
		return &lane.Stop{Route: lane.HandOver}
	}
	if stop := c.locate(r); stop != nil {
		return stop
	}
	if c.line.verb == "run" && c.standsAlone() {
		return &lane.Stop{Route: lane.HandOver}
	}
	scope := enclosingWorkspace(r.Project)
	if name := startup(r.Gate.Host.Caller, scope); name != "" {
		return c.beyond(r, "the environment variable "+name+", which names a place in the project, or a relative one, that uv reads when it starts")
	}
	c.rt = runtime{run: r}
	if stop := c.findUV(r, scope); stop != nil {
		return stop
	}
	if stop := r.Prepare(); stop != nil {
		return stop
	}
	if r.Storage.Prepare("uv-cache", "state") != nil {
		return lane.Broken("safe's lane storage cannot be established as private", "fix the safe data directory and retry — safe doctor")
	}
	c.rt.environmentFor(scope, r.Storage.Dir("uv-cache"), false, nil)
	if stop := c.findRoot(r); stop != nil {
		return stop
	}
	if r.Project != scope {
		if name := startup(r.Gate.Host.Caller, r.Project); name != "" {
			return c.beyond(r, "the environment variable "+name+", which names a place in the project, or a relative one, that uv reads when it starts")
		}
		if stop := c.findUV(r, r.Project); stop != nil {
			return stop
		}
		c.rt.environment(r.Storage.Dir("uv-cache"), false, nil)
	}
	if oneShot(r) {
		return r.OneShot("the operator put this project on the one-shot route (safe run one-shot-project list)")
	}
	if name := redirected(r); name != "" {
		return c.beyond(r, "the environment variable "+name)
	}
	if what := c.line.foreign(); what != "" {
		return c.beyond(r, what)
	}
	if c.line.python != "" {
		if stop := c.choosePython(r, "", r.Project); stop != nil {
			return stop
		}
	}
	if c.line.verb == "run" {
		r.Plan.Then = slices.Concat(c.args[:c.line.after], []string{"--no-sync"}, c.args[c.line.after:])
		if c.fresh(r) {
			return &lane.Stop{Route: lane.HandOver, Args: r.Plan.Then}
		}
	}
	if c.line.offline {
		return c.beyond(r, "an installation without the network, from uv's own cache,")
	}
	if stop := c.askVersion(r); stop != nil {
		return stop
	}
	if stop := r.Prepare(); stop != nil { // the root can be above the first guess
		return stop
	}
	if r.Scratch == "" {
		if stop := r.OpenScratch(); stop != nil {
			return stop
		}
	}
	c.projectDir, c.snapshot, c.projection = r.Project, r.Scratch+"/snapshot", r.Scratch+"/projection"
	for _, dir := range []string{r.Scratch + "/neutral", r.Scratch + "/cache", c.snapshot, c.work(), c.at(r.Project)} {
		if os.MkdirAll(dir, 0o700) != nil {
			return lane.Broken("cannot prepare lane storage", "fix temporary storage and retry")
		}
	}
	return nil
}

// findUV resolves uv on PATH through lane.Program, rejecting any binary inside
// scope or outside a version manager's installation directory.
func (c *command) findUV(r *lane.Run, scope string) *lane.Stop {
	uv, why := lane.Program(r.Gate, r.Child, "uv", scope)
	switch {
	case why != "":
		return r.Unsupported(why)
	case uv == "":
		return &lane.Stop{Code: 127, Line: "safe: gate: uv: command not found (" + errNoUV.Error() + ")"}
	case lane.Inside(uv, scope):
		return r.Unsupported("a uv that PATH finds in the project or through a relative entry")
	}
	c.rt.uv = uv
	return nil
}

// oneShot reports whether the operator put this project on the one-shot route.
func oneShot(r *lane.Run) bool {
	roots := r.Gate.Host.Roots
	switch (projectlane.OneShotStore{Home: roots.Home, Config: roots.Config}).CheckDir(r.Project) {
	case projectlane.OneShotPinned:
		return true
	case projectlane.OneShotReplaced:
		r.Say("a one-shot decision names this path, but another directory stands on it now, so it is not honoured (safe run one-shot-project list)")
	}
	return false
}

// standsAlone reports whether uv run starts a script with its own list of
// dependencies: uv then leaves the project aside.
func (c *command) standsAlone() bool {
	if c.line.module || c.line.rest >= len(c.args) {
		return false
	}
	raw, err := os.ReadFile(join(c.directory, c.args[c.line.rest]))
	return err == nil && slices.ContainsFunc(strings.Split(string(raw), "\n"), func(line string) bool {
		return strings.TrimRight(line, " \t\r") == "# /// script"
	})
}

// fresh reports whether uv run has nothing to install: this uv.lock has a
// current judged record, still fits the project and the environment that is
// there fits uv.lock, by uv's own two checks, which reach no network and build
// nothing. There is nothing to judge then, and the command goes on at once.
func (c *command) fresh(r *lane.Run) bool {
	if !c.judged(r) {
		return false
	}
	if request, _ := pinned(c.start, r.Project); request != "" && !pin.MatchString(request) {
		return false // these uv would start what it names
	}
	tree := r.Project + "/" + treeName
	python, err := filepath.EvalSymlinks(tree + "/bin/python")
	if err != nil || lane.Inside(python, r.Project) || len(c.line.upgrades) > 0 {
		return false
	}
	if python3, err := filepath.EvalSymlinks(tree + "/bin/python3"); err == nil && lane.Inside(python3, r.Project) {
		return false
	}
	if c.rt.python == "" {
		if c.choosePython(r, c.projectRequires(r), r.Project) != nil {
			return false
		}
	}
	if r.OpenScratch() != nil || c.stopBuilds(r) != nil {
		return false
	}
	more := []string{"--offline"}
	if !c.line.frozen {
		if _, _, code := c.rt.plan(c.start, slices.Concat([]string{"lock", "--check", "--no-build"}, c.line.resolution, more)...); code != 0 {
			return false
		}
	}
	if !c.line.exact {
		more = append(more, "--inexact")
	}
	// This one neither resolves nor builds, and it holds the environment to the
	// interpreter it is given.
	_, _, code := c.rt.start(c.start, nil, syncWords(c.line.selection, append(more, "--check")...)...)
	return code == 0
}

// judged reports whether uv.lock on disk was already judged under the current
// blocklist and private registries.
func (c *command) judged(r *lane.Run) bool {
	store, err := lane.JudgedStore(r.Gate, ecosystem)
	if err != nil {
		return false
	}
	raw, err := lane.ReadFile(r.Project + "/" + c.Lockfile())
	if err != nil {
		return false
	}
	if _, found := store.Find(raw, r.Project); found {
		return true
	}
	if _, found := store.Find(raw, ""); !found {
		return false
	}
	committed, err := lane.ReadCommitted(r.Gate.Host, r.Project, c.Lockfile())
	if err != nil || !committed.Found || !bytes.Equal(committed.Raw, raw) {
		return false
	}
	_ = store.Keep(raw, r.Project, nil)
	return true
}

// keepJudged records that the judged uv.lock now in the project was cleared on
// complete evidence so a later uv run can take the fast path.
func (c *command) keepJudged(r *lane.Run) {
	if !r.Recorded() {
		return
	}
	store, err := lane.JudgedStore(r.Gate, ecosystem)
	if err != nil {
		return
	}
	raw, err := lane.ReadFile(r.Plan.Lockfile)
	if err != nil {
		return
	}
	if err := store.Keep(raw, r.Project, nil); err != nil {
		r.Say("the judgement could not be kept (%v): the next uv run judges uv.lock again", err)
	}
}

// projectRequires reads requires-python from the project's manifest or lockfile
// when choosing the interpreter before Read snapshots them.
func (c *command) projectRequires(r *lane.Run) string {
	if m, err := readManifest(r.Project + "/pyproject.toml"); err == nil {
		if req := m.Table.Table("project").Text("requires-python"); req != "" {
			return req
		}
	}
	if raw, err := lane.ReadFile(r.Project + "/uv.lock"); err == nil {
		if lock, err := readLock(raw); err == nil {
			return lock.python
		}
	}
	return ""
}

// Read establishes everything the plan rests on: the one copy of the project's
// files, the settings in effect, the interpreter and the baseline. What only
// the project's shape keeps the lane from judging is collected, and decides
// the route once every check was made.
func (c *command) Read(r *lane.Run) *lane.Stop {
	r.Plan.DryRun = c.line.dryRun
	switch {
	case c.line.verb == "lock":
		r.Plan.LockOnly, r.Plan.LockOnlyOption = true, "uv lock"
	case c.line.noSync:
		r.Plan.LockOnly, r.Plan.LockOnlyOption = true, "--no-sync"
	}
	if stop := c.readRequirements(r); stop != nil {
		return stop
	}
	if stop := c.copyProject(r); stop != nil {
		return stop
	}
	if !host.Executable(r.Gate.Host.Dir + "/safe-audit") {
		return lane.Missing("the advisory reader is unavailable", "rerun install.sh")
	}
	policy, err := lane.Cooldown(r.Config)
	if err != nil {
		return lane.Refuse(host.Policy, "the configuration key install.cooldown_days is "+laneredact.Text(err.Error())+", which the lane cannot honour (a whole number of days from 0 to 36500)",
			"set install.cooldown_days in the operator's run configuration to a whole number of days from 0 to 36500 (0 disables the cooldown), then retry")
	}
	r.Policy = policy
	if _, stop := r.ChooseBaseline(r.Plan.Before, func(raw []byte) bool { _, err := readLock(raw); return err == nil }); stop != nil {
		return stop
	}
	if c.root, err = readManifest(r.Plan.Manifest); err != nil {
		return c.beyond(r, "a pyproject.toml that safe cannot read ("+err.Error()+")")
	}
	if stop := c.configure(r); stop != nil {
		return stop
	}
	requires := c.root.Table.Table("project").Text("requires-python")
	if c.hasLock {
		raw, err := lane.ReadFile(r.Plan.Before)
		if err == nil {
			c.before, err = readLock(raw)
		}
		if err != nil {
			return c.beyond(r, "a uv.lock that safe cannot read ("+err.Error()+")")
		}
		if requires == "" || len(c.members) > 1 {
			requires = c.before.python
		}
	}
	if stop := c.decide(r, c.snapshot); stop != nil {
		return stop
	}
	credentials, stop := c.credentials(r)
	if stop != nil {
		return stop
	}
	cache := r.Storage.Dir("uv-cache")
	if c.line.noCache {
		cache = r.Scratch + "/cache"
	}
	c.rt.environment(cache, c.keyring(r, c.args[:c.line.rest]), credentials)
	c.compiled = c.settings["compile-bytecode"] == true || slices.Contains(c.line.selection, "--compile-bytecode") || r.Gate.Host.Caller.Get("UV_COMPILE_BYTECODE") != ""
	if stop := c.choosePython(r, requires, c.snapshot); stop != nil {
		return stop
	}
	return c.stopBuilds(r)
}

// Graph reads a uv.lock. The project's own packages are not in it: they are no
// artifact. An entry the lane cannot hold to an index is kept as one of no
// registry: Resolve ends the command before a plan has one, and in a baseline
// it is only what the plan is compared with.
//
// The build requirements of the project's own packages count as artifacts of
// the plan. In a baseline they count when the committed project asks for the
// same ones.
func (c *command) Graph(r *lane.Run, file string, hosts projectlane.Hosts) (projectlane.Graph, error) {
	raw, err := lane.ReadFile(file)
	if err != nil {
		return projectlane.Graph{}, err
	}
	lock, err := readLock(raw)
	if err != nil {
		return projectlane.Graph{}, err
	}
	var artifacts []projectlane.Artifact
	add := func(a projectlane.Artifact) {
		if !slices.ContainsFunc(artifacts, func(b projectlane.Artifact) bool { return a.Path == b.Path }) {
			artifacts = append(artifacts, a)
		}
	}
	for _, p := range lock.packages {
		if !p.local() {
			add(p.artifact())
		}
	}
	for _, b := range c.builds {
		if file != r.Plan.Lockfile && !b.committed {
			continue
		}
		for _, p := range b.packages {
			a := p.artifact()
			a.Path, a.NamedBy = "build/"+a.Path, nil
			add(a)
		}
	}
	return projectlane.NewGraph(ecosystem, artifacts, hosts)
}

// Publication is the judged uv.lock with the manifests that go with it. Every
// file the command rests on must still be what was read.
func (c *command) Publication(r *lane.Run) (projectlane.BindRequest, *lane.Stop) {
	request := projectlane.BindRequest{Live: map[string]string{}, Layout: &projectlane.TreeLayout{Root: treeName, Assumptions: assumptions}}
	if stop := c.unchanged(r); stop != nil {
		return request, stop
	}
	for name, digest := range c.taken {
		if inside, own := rel(r.Project, name); own {
			request.Live[inside] = digest
		}
	}
	for _, name := range append(c.manifests(r), c.Lockfile()) {
		raw, err := lane.ReadFile(c.at(r.Project + "/" + name))
		if err != nil {
			return request, lane.Broken("the judged "+name+" cannot be read back", "fix temporary storage and retry")
		}
		judged := projectlane.File{Rel: name, Content: raw}
		if name == c.Lockfile() || name == c.Manifest() || lane.Digest(raw) != request.Live[name] {
			request.Publish = append(request.Publish, judged)
		} else {
			request.Copy = append(request.Copy, judged)
		}
	}
	if r.Plan.LockOnly {
		return request, nil
	}
	if raw, err := lane.ReadFile(c.snapshot + "/uv.toml"); err == nil {
		request.Copy = append(request.Copy, projectlane.File{Rel: "uv.toml", Content: raw})
	}
	if stop := c.fetchBuilds(r); stop != nil {
		return request, stop
	}
	words := c.sync("--no-build", "--no-install-local")
	// uv makes an environment that can be moved only when it is asked to by
	// name. The staging directory then gives way to the project's.
	request.Argv = append([]string{"/bin/sh", "-c", `"$0" venv --quiet --relocatable --no-project ` + treeName + ` && exec "$0" "$@"`, c.rt.uv}, words...)
	request.Env = c.rt.env
	request.Layout.Check = c.treeCheck()
	return request, nil
}

// Admit has nothing to add: Resolve ends the command on an entry of the plan
// that the lane cannot hold to an index, and the graph binds the others.
func (*command) Admit(*lane.Run) *lane.Stop { return nil }

// Scripts: a wheel has none, and uv has no event of the project's.
func (*command) Scripts(*lane.Run, string, projectlane.ScriptsRequest) (projectlane.ScriptsReport, error) {
	return projectlane.ScriptsReport{SchemaVersion: 3, Source: projectlane.ScriptsLock, Previous: "none",
		Packages: []projectlane.ScriptPackage{}, Unread: []projectlane.ScriptPackage{}}, nil
}

func (*command) RunScripts([]string, bool) string      { return "" }
func (*command) RunOwnScripts(string, []string) string { return "" }
