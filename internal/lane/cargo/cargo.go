//go:build linux

// Package cargo is Cargo's half of the project lane. Package lane decides what
// may be fetched and built; this one tells it what a cargo command means for
// the crates of a project.
//
// A build compiles the crates of Cargo.lock, and runs the build scripts and
// the procedural macros among them. So none starts before that Cargo.lock was
// judged, and it starts with --locked: cargo then compiles that Cargo.lock or
// stops. Building is what the user asked for, so nothing of it is held back
// afterwards.
//
// Builds run all day. The first question is therefore whether this Cargo.lock
// was judged with these manifests (ready.go): if so cargo starts at once, with
// no scan, no question and no network. Otherwise cargo works out the crates in
// a copy of the manifests, where it fetches the registry's index and no crate
// (resolve.go), and the lane judges what that Cargo.lock adds to the baseline.
//
// Cargo.lock has the digest of each crate of a registry, and cargo checks it.
// What the lane adds is that the digest of a new crate is the one crates.io
// has in its index. What stays unproved is in assumptions.
package cargo

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/releases"
	"github.com/superbiche/safe/internal/tomlread"
)

const (
	ecosystem = "cargo"
	lockName  = "Cargo.lock"
	// registryHost has the index of crates.io: each version with its digest
	// and the time crates.io published it.
	registryHost = "index.crates.io"
)

// assumptions say what the check takes as given.
var assumptions = []string{
	"cargo_trusted: the cargo command is the operator's; it holds each crate to the digest in Cargo.lock before it compiles it",
	"git_rests_on_the_commit: a crate of a git repository is held to its commit, which has no public record",
	"other_registries_rest_on_cargo_lock: a crate of another registry than crates.io is held to the digest that its first download had",
	"the_plan_is_every_platform: Cargo.lock lists the crates of every platform and feature, and a build compiles some of them",
}

// command is one cargo command in the lane.
type command struct {
	gate *gate.Gate
	line line
	home string
	*project
	// odd is why the lane cannot read a manifest of the project.
	odd error
	// ready: this Cargo.lock was judged, and nothing has to be.
	ready bool
	// said is what cargo printed when it wrote the plan.
	said []byte
	// base is the copy of the project, a tree below the scratch directory.
	base string
	plan *lockfile
	// known are the crates of the baseline.
	known *lockfile
	// changed are the manifests that the command writes, by directory.
	changed map[string][]byte
}

// Covers gives the full name of a command the lane judges.
func Covers(args []string) string { return readLine(args).verb }

// Run takes a cargo command through the lane.
func Run(g *gate.Gate, args []string) gate.LaneResult {
	c := &command{gate: g, line: readLine(args)}
	if !c.look() {
		return gate.LaneResult{HandOver: true}
	}
	if c.odd == nil && !c.line.changes() && c.judged() {
		return gate.LaneResult{Code: g.Exec("cargo", c.line.start()...)}
	}
	result := lane.Do(g, c, c.line.verb)
	if !c.ready && (result.HandOver || result.Unresolved || result.Code != 0) {
		return result
	}
	if c.line.changes() {
		return gate.LaneResult{}
	}
	return gate.LaneResult{Code: g.Exec("cargo", c.line.start()...)}
}

// Again keeps a cargo add. For another command it is the cargo update of the
// one crate that Cargo.lock has, or the cargo add of crates that the package
// names itself. No command reaches a crate that only comes with another.
func (c *command) Again(_ *lane.Run, picks []lane.Pick) []string {
	var named, now []string
	for _, pick := range picks {
		now = append(now, pick.Name+"@="+pick.Version)
		for _, word := range c.line.named {
			if name, _, _ := strings.Cut(word, "@"); name == pick.Name {
				named = append(named, word)
			}
		}
	}
	words := append([]string{"cargo"}, c.line.before...)
	if c.line.verb == "add" {
		if len(named) != len(picks) {
			return nil
		}
		return append(append(words, "add"), lane.Reworded(c.line.after, named, now)...)
	}
	var where []string
	if c.line.manifest != "" {
		where = []string{"--manifest-path", c.line.manifest}
	}
	if pick := picks[0]; len(picks) == 1 && !pick.CrossesMajor && c.known != nil && len(c.known.find(pick.Name)) == 1 {
		return append(append(words, "update", pick.Name, "--precise", pick.Version), where...)
	}
	if slices.ContainsFunc(picks, func(pick lane.Pick) bool { return !pick.Direct || !c.asksFor(pick.Name) }) {
		return nil
	}
	return append(append(append(words, "add"), now...), where...)
}

// asksFor reports whether the package names a crate where cargo add puts it.
func (c *command) asksFor(name string) bool {
	doc, err := tomlread.Parse(c.manifests[c.at])
	if err != nil {
		return false
	}
	switch entry := doc.Table("dependencies")[name].(type) {
	case string:
		return true
	case tomlread.Table:
		return entry.Text("version") != "" && entry.Text("package") == ""
	}
	return false
}

// look finds the project. false: there is none, or cargo refuses it.
func (c *command) look() bool {
	c.home = c.gate.Host.Caller.Get("CARGO_HOME")
	if c.home == "" {
		c.home = c.gate.Host.Caller.Get("HOME") + "/.cargo"
	}
	dir := c.gate.Path(".")
	if c.line.dir != "" {
		dir = c.gate.Path(c.line.dir)
	}
	if !filepath.IsAbs(c.home) {
		c.home = join(dir, c.home)
	}
	found, err := findProject(dir, c.line.manifest, c.home)
	if errors.Is(err, errNone) {
		return false
	}
	if err != nil {
		// cargo cannot read it either, or it is newer than the lane.
		c.odd = err
		at, dirErr := physical(dir)
		if dirErr != nil {
			return false
		}
		c.project = &project{dir: at, root: at, at: at}
		return true
	}
	c.project = found
	if c.line.path != "" {
		// add --path names a package that nothing leads to yet. cargo says it
		// when there is none.
		if at, err := physical(join(found.dir, c.line.path)); err == nil && lane.Exists(at+"/"+manifestName) {
			if err := found.gather(at); err != nil {
				c.odd = err
			}
		}
	}
	return true
}

func (*command) Tool() string      { return "cargo" }
func (*command) Ecosystem() string { return ecosystem }
func (*command) Manifest() string  { return manifestName }
func (*command) Lockfile() string  { return lockName }

// TreeDir is empty: cargo keeps crates in a cache that every project shares.
func (*command) TreeDir() string    { return "" }
func (*command) TreeRecord() string { return "" }

func (*command) Covered() string {
	return "change the command to a form the lane covers (cargo add, update, remove, build, check, test, run or clippy on crates of crates.io), then retry"
}

func (*command) CoveredProject() string {
	return "crates of crates.io, no [patch] or paths in the project's cargo configuration"
}

func (*command) Exact(version string) bool {
	eco, _ := projectlane.EcosystemOf(ecosystem)
	return eco.ValidVersion(version)
}

func (*command) Releases() releases.Registry { return index(nil) }

// Fetch is for the archives of packages that bundle others. Cargo has none.
func (*command) Fetch(*lane.Run, string, string, string) {}

func (*command) Admit(*lane.Run) *lane.Stop { return nil }

// StartupInput: the cargo of the lane runs outside the project.
func (*command) StartupInput(*lane.Run) bool { return false }

// Scripts is empty: a build script runs in the user's own build, never when a
// crate is fetched.
func (*command) Scripts(*lane.Run, string, projectlane.ScriptsRequest) (projectlane.ScriptsReport, error) {
	return projectlane.ScriptsReport{SchemaVersion: 3, Source: projectlane.ScriptsLock, Previous: "none",
		Packages: []projectlane.ScriptPackage{}, Unread: []projectlane.ScriptPackage{}}, nil
}
func (*command) RunScripts([]string, bool) string      { return "" }
func (*command) RunOwnScripts(string, []string) string { return "" }

// patience is how long a build waits for another one that is judging the same
// project. The answer serves both.
const patience = 5 * time.Minute

func (c *command) Route(r *lane.Run) *lane.Stop {
	r.Project = c.root
	if strings.Contains(c.root, "\n") {
		return lane.Refuse(host.Policy, "the project's path contains a newline", "run the command from a directory whose path has no newline")
	}
	// A build changes Cargo.lock only when a manifest asks for it: Resolve
	// finds that out.
	r.Plan.Unchanged = !c.line.changes()
	r.Plan.Fallback = r.Plan.Unchanged
	if r.Plan.Unchanged {
		r.Plan.Patience = patience
	}
	roots := r.Gate.Host.Roots
	switch (projectlane.OneShotStore{Home: roots.Home, Config: roots.Config}).CheckDir(r.Project) {
	case projectlane.OneShotPinned:
		return r.OneShot("the operator put this project on the one-shot route (safe run one-shot-project list)")
	case projectlane.OneShotReplaced:
		r.Say("a one-shot decision names this path, but another directory stands on it now, so it is not honoured (safe run one-shot-project list)")
	}
	if r.Gate.AuditOnly && c.line.changes() {
		return r.OneShot(boundByNothing)
	}
	if stop := r.Prepare(); stop != nil {
		return stop
	}
	if c.line.lockfile != "" || r.Gate.Host.Caller.Get("CARGO_RESOLVER_LOCKFILE_PATH") != "" {
		return r.Unsupported("another place for Cargo.lock (--lockfile-path or CARGO_RESOLVER_LOCKFILE_PATH)").As(lane.CommandForm)
	}
	if r.Storage.Prepare("state") != nil {
		return lane.Broken("safe's lane storage cannot be established as private", "fix the safe data directory and retry — safe doctor")
	}
	return r.OpenScratch()
}

const boundByNothing = "mise runs the original command after an audit that binds nothing"

// Read copies the project's manifests and its Cargo.lock, reads the project's
// configuration of cargo and chooses the baseline.
func (c *command) Read(r *lane.Run) *lane.Stop {
	if c.odd == nil && r.Plan.Unchanged && c.judged() {
		// Another command judged it while this one waited.
		c.ready = true
		return &lane.Stop{Route: lane.HandOver}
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
	if c.odd != nil {
		// cargo reads the manifests before anything else, and names the line.
		r.Say("the project's manifests cannot be read (%s)", laneredact.Text(c.odd.Error()))
		return &lane.Stop{Route: lane.HandOver}
	}
	c.base = r.Scratch + "/project"
	if err := c.copyTo(c.base); err != nil {
		return lane.Broken("the project's manifests cannot be copied ("+laneredact.Text(err.Error())+")", "fix temporary storage and retry")
	}
	if stop := c.configure(r); stop != nil {
		return stop
	}
	lock := c.root + "/" + lockName
	if lane.Exists(lock) {
		r.Plan.Before = r.Scratch + "/snapshot/" + lockName
		if !lane.Regular(lock) {
			return r.Unsupported("a Cargo.lock that is a link or a special file")
		}
		if lane.Copy(lock, r.Plan.Before) != nil || lane.Copy(r.Plan.Before, c.base+lock) != nil {
			return lane.Broken("cannot snapshot Cargo.lock", "verify the project files and retry")
		}
		raw, err := lane.ReadFile(r.Plan.Before)
		if err == nil {
			_, err = readLock(raw)
		}
		if err != nil {
			r.Collect("a Cargo.lock the lane cannot read ("+laneredact.Text(err.Error())+")", lockName)
		}
	}
	baseline, stop := r.ChooseBaseline(r.Plan.Before, func(raw []byte) bool { _, err := readLock(raw); return err == nil })
	if stop != nil {
		return stop
	}
	c.known = &lockfile{}
	if baseline.File != "" {
		if raw, err := lane.ReadFile(baseline.File); err == nil {
			if known, err := readLock(raw); err == nil {
				c.known = known
			}
		}
	}
	return r.Decide(r.Scratch + "/snapshot")
}

// configure gives the copy of the project the project's own configuration of
// where crates come from. What else could change the crates is a shape the
// lane does not cover.
func (c *command) configure(r *lane.Run) *lane.Stop {
	for _, file := range c.configs {
		raw, err := os.ReadFile(file)
		if err != nil {
			return lane.Broken("the cargo configuration "+file+" cannot be read", "verify the file and retry")
		}
		text, odd, err := settings(file, raw)
		if err != nil {
			odd = []string{err.Error()}
		}
		if lane.WriteFile(c.base+filepath.Dir(file)+"/config.toml", []byte(text)) != nil {
			return lane.Broken("cannot prepare the copy of the project", "fix temporary storage and retry")
		}
		if len(odd) == 0 {
			continue
		}
		what := "a cargo configuration that can change the crates of the project (" + laneredact.Text(strings.Join(odd, ", ")) + ")"
		rel, err := filepath.Rel(c.root, file)
		if err != nil || !filepath.IsLocal(rel) {
			return r.Unsupported(what + " in " + laneredact.Text(file)).As(lane.ManagerSetting)
		}
		if lane.WriteFile(r.Scratch+"/snapshot/"+rel, raw) != nil {
			return lane.Broken("cannot snapshot "+rel, "fix temporary storage and retry")
		}
		r.Collect(what, rel)
	}
	return nil
}

// Graph implements lane.Manager.
func (c *command) Graph(r *lane.Run, file string, hosts projectlane.Hosts) (projectlane.Graph, error) {
	raw, err := lane.ReadFile(file)
	if err != nil {
		return projectlane.Graph{}, err
	}
	lock, err := readLock(raw)
	if err != nil {
		return projectlane.Graph{}, err
	}
	artifacts := make([]projectlane.Artifact, 0, len(lock.crates))
	for _, found := range lock.crates {
		a := projectlane.Artifact{Name: found.name, Version: found.version, Hash: found.hash, Path: found.key(), Source: found.source}
		if found.public {
			a.Registry, a.Source = registryHost, "https://static.crates.io/crates/"+found.name+"/"+found.name+"-"+found.version+".crate"
		} else {
			a.Kind = projectlane.KindUnlisted
		}
		if found.direct || slices.Contains(r.Plan.Roots, projectlane.NamedRoot{Name: found.name, Version: found.version}) {
			a.NamedBy = []string{""}
		}
		artifacts = append(artifacts, a)
	}
	return projectlane.NewGraph(ecosystem, artifacts, hosts)
}

// Install fetches nothing: cargo does when it builds, and holds each crate to
// the Cargo.lock that was judged. The digests of the new crates were held to
// the registry's index before the judgement.
func (c *command) Install(r *lane.Run) (projectlane.TreeReport, *lane.Stop) {
	report := projectlane.TreeReport{Limits: assumptions}
	for _, found := range c.plan.crates {
		if r.Introduced(found.name, found.version) {
			report.Checked++
			report.Present = append(report.Present, projectlane.TreePresent{Name: found.name, Version: found.version, Path: found.key()})
		}
	}
	return report, nil
}

// Publication is the judged Cargo.lock with the manifests the command changed.
func (c *command) Publication(r *lane.Run) (projectlane.BindRequest, *lane.Stop) {
	request := projectlane.BindRequest{Live: map[string]string{}, Layout: &projectlane.TreeLayout{Root: "target", Assumptions: assumptions}}
	raw, err := lane.ReadFile(r.Plan.Lockfile)
	if err != nil {
		return request, lane.Broken("the judged Cargo.lock cannot be read back", "fix temporary storage and retry")
	}
	request.Publish = append(request.Publish, projectlane.File{Rel: lockName, Content: raw})
	request.Live[lockName] = "absent"
	if r.Plan.Before != "" {
		before, err := lane.ReadFile(r.Plan.Before)
		if err != nil {
			return request, lane.Broken("the copy of Cargo.lock cannot be read back", "fix temporary storage and retry")
		}
		request.Live[lockName] = lane.Digest(before)
	}
	for dir, was := range c.manifests {
		rel, err := filepath.Rel(c.root, dir+"/"+manifestName)
		if err != nil || !filepath.IsLocal(rel) {
			if c.changed[dir] != nil {
				return request, r.Unsupported("a manifest outside the workspace that the command would change").As(lane.CommandForm)
			}
			continue
		}
		request.Live[rel] = lane.Digest(was)
		if now := c.changed[dir]; now != nil {
			request.Publish = append(request.Publish, projectlane.File{Rel: rel, Content: now})
		}
	}
	return request, nil
}

// operatorRegistries are the indexes of the registries the operator's own
// configuration of cargo names.
func (c *command) operatorRegistries() (list []string) {
	for _, name := range []string{"config", "config.toml"} {
		raw, err := os.ReadFile(c.home + "/" + name)
		if err != nil {
			continue
		}
		doc, err := tomlread.Parse(raw)
		if err != nil {
			continue
		}
		for _, value := range doc.Table("registries") {
			if registry, ok := value.(tomlread.Table); ok && registry.Text("index") != "" {
				list = append(list, registry.Text("index"))
			}
		}
	}
	return list
}

// start runs cargo in the copy of the project.
func (c *command) run(r *lane.Run, env []string, args ...string) (said []byte, code int) {
	delegate, refusal := c.gate.FindDelegate("cargo")
	if refusal != nil {
		return []byte(refusal.Line("cargo")), refusal.Code
	}
	var words []string
	if len(c.line.before) > 0 && strings.HasPrefix(c.line.before[0], "+") {
		words = append(words, c.line.before[0])
	}
	for i := 0; i < len(c.line.shared); i += 2 {
		name, value := c.line.shared[i], c.line.shared[i+1]
		if name == "--config" && !strings.Contains(value, "=") {
			value = join(c.dir, value)
		}
		words = append(words, name, value)
	}
	words = append(append(words, args...), "--manifest-path", c.base+c.at+"/"+manifestName)
	cmd, finish := c.gate.DelegateCommand(context.Background(), delegate, words...)
	defer finish()
	cmd.Dir = c.base + c.dir
	cmd.Env = append(append(cmd.Env, "CARGO_TERM_COLOR=never", "CARGO_TERM_PROGRESS_WHEN=never"), env...)
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	code = r.Child(cmd, cargoLimit)
	return []byte(out.String()), code
}

// cargoLimit ends a cargo that will not end.
const cargoLimit = time.Hour
