//go:build linux

package bun

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
)

// Resolve makes the plan: the lockfile on disk when the command keeps it, or
// one Bun writes.
func (c *command) Resolve(r *lane.Run) *lane.Stop {
	installs := c.line.verb == "install" || c.line.verb == "ci"
	r.Plan.Frozen, r.Plan.AgeFilter = c.line.frozen && r.Plan.Before != "", true
	r.Plan.OwnScripts = installs && !c.line.lockOnly && !c.line.dryRun && !c.settings.scriptsOff
	r.Plan.Lockfile, r.Plan.Manifest = c.projection+"/bun.lock", c.projection+"/package.json"
	if stop := c.resolution(r); stop != nil {
		return stop
	}
	if !lane.Exists(r.Plan.Lockfile) && !c.asks() {
		return r.OneShot("a project without dependencies, for which Bun keeps no lockfile")
	}
	raw, err := lane.ReadFile(r.Plan.Lockfile)
	if err != nil {
		return lane.Refuse(host.Policy, "Bun wrote no lockfile that can be read", "run bun install first, so that the project has a bun.lock, then retry").As(lane.ProjectShape)
	}
	plan, err := readLockfile(raw)
	if err != nil {
		return lane.Refuse(host.Policy, "the lockfile Bun wrote cannot be read ("+laneredact.Text(err.Error())+")", "report it with safe doctor if it repeats").As(lane.ProjectShape)
	}
	if doubts := plan.doubts(); len(doubts) > 0 {
		return r.Unsupported("a plan with " + laneredact.Text(doubts[0])).As(lane.ProjectShape)
	}
	if missing := plan.gap(); missing != "" {
		return lane.Refuse(host.Policy, "the lockfile does not hold a dependency it names ("+laneredact.Text(missing)+")", "run bun install --force to complete it, then retry").As(lane.ProjectShape)
	}
	c.plan = plan
	r.Plan.Members = plan.dirs()
	for _, dir := range r.Plan.Members {
		if !slices.Contains(c.files, dir+"/package.json") {
			return lane.Refuse(host.Policy, "Bun and safe do not see the same workspaces in this project ("+laneredact.Text(dir)+")", "check workspaces in package.json, then retry").As(lane.ProjectShape)
		}
		r.Plan.MemberManifests = append(r.Plan.MemberManifests, projectlane.MemberScriptInput{Rel: dir, ManifestFile: c.projection + "/" + dir + "/package.json"})
	}
	if c.within != "" && !slices.Contains(r.Plan.Members, c.within) {
		return r.Unsupported("a directory that Bun does not take for a workspace of the project (" + laneredact.Text(c.within) + ")").As(lane.ProjectShape)
	}
	if stop := c.rewritten(r); stop != nil {
		return stop
	}
	c.roots(r)
	if bundlers := plan.bundlers(); len(bundlers) > 0 {
		r.Say("%d package(s) bundle others in their archive: those are listed, and held to no hash of their own (%s)", len(bundlers), strings.Join(bundlers[:min(3, len(bundlers))], ", "))
	}
	// The registries of every name found are decided before a public service
	// hears one of them.
	if stop := c.admit(r, plan.names()); stop != nil {
		return stop
	}
	return c.decide(r)
}

// asks reports whether a manifest of the project names a dependency.
func (c *command) asks() bool {
	for _, name := range c.files {
		var m manifest
		if raw, err := lane.ReadFile(c.projection + "/" + name); path.Base(name) == "package.json" && err == nil && json.Unmarshal(raw, &m) == nil &&
			len(m.Dependencies)+len(m.DevDependencies)+len(m.OptionalDependencies)+len(m.PeerDependencies) > 0 {
			return true
		}
	}
	return false
}

func (c *command) resolution(r *lane.Run) *lane.Stop {
	if c.line.verb != "install" && c.line.verb != "ci" {
		return c.write(r)
	}
	if r.Plan.Before == "" {
		if c.line.frozen {
			r.Say("the project has no bun.lock, so nothing is frozen: this command resolves the packages, and writes the lockfile that was judged")
		}
		return c.write(r)
	}
	if c.line.frozen {
		if said, code := c.check(r); code != 0 {
			return failed(r, "Bun's own frozen check failed", said, code, "run bun install --no-frozen-lockfile first, so that the lockfile fits the manifests, then retry")
		}
		if !c.untouched(r) {
			return lane.Broken("Bun rewrote a lockfile it was told to keep", breakageAbove)
		}
		return nil
	}
	if !slices.Contains(c.line.projected, "--force") {
		if _, code := c.check(r); code == 0 && c.untouched(r) {
			return nil
		}
		if stop := c.project(r); stop != nil {
			return stop
		}
	}
	return c.write(r)
}

func (c *command) manifests(r *lane.Run) string { return r.Storage.Dir("bun-manifests") }

// check is Bun's own word on whether the lockfile fits the manifests. It
// writes and installs nothing.
func (c *command) check(r *lane.Run) (said []byte, code int) {
	if c.rt.write(c.settings, 0, nil) != nil {
		return []byte("the settings of the lane cannot be written"), 1
	}
	return c.rt.run(c.projection, c.manifests(r), "install", append([]string{"--frozen-lockfile", "--lockfile-only", "--ignore-scripts"}, c.line.both...)...)
}

func (c *command) untouched(r *lane.Run) bool {
	before, err := lane.ReadFile(r.Plan.Before)
	after, err2 := lane.ReadFile(r.Plan.Lockfile)
	return err == nil && err2 == nil && bytes.Equal(before, after)
}

// heldBackLimit is how many times one command resolves again because every
// version that fits is inside the operator's window.
const heldBackLimit = 40

// young is what Bun says of a package whose every fitting version is too new.
// Bun 1.4 has the name and the range the other way round. The second form is
// for a tag.
var young = regexp.MustCompile(`(?:No version matching "([^"\n]*)" found for specifier "([^"\n]*)" \(|Package "([^"\n]*)" with tag "[^"\n]*" not found \(all versions )blocked by minimum-release-age`)

// write has Bun resolve, with its release-age filter set to the longer of the
// project's window and the operator's. When every version that a dependency
// accepts is inside the operator's, Bun ends with an error; the filter then lets
// that name through, and safe's own reading judges the version and says until
// when to wait. The project's own window stands when it is the longer one.
func (c *command) write(r *lane.Run) *lane.Stop {
	const day = 24 * 60 * 60
	window, exempt := c.settings.window, c.settings.exempt
	if c.line.window >= 0 {
		window = c.line.window
	}
	exempt = slices.Concat(exempt, c.line.exempt)
	theirs := window > r.Policy.CooldownDays*day
	verb := c.line.verb
	args := slices.Concat([]string{"--lockfile-only", "--ignore-scripts"}, c.line.projected, c.line.both)
	if len(c.line.specs) > 0 {
		args = append(append(args, "--"), c.line.specs...)
	}
	for try := 1; ; try++ {
		var err error
		if theirs {
			err = c.rt.write(c.settings, window, exempt)
		} else {
			err = c.rt.write(c.settings, r.Policy.CooldownDays*day, slices.Concat(exempt, c.excludes))
		}
		if err != nil {
			return lane.Broken("cannot prepare the settings of Bun", "fix temporary storage and retry")
		}
		said, code := c.rt.run(c.projection+"/"+c.within, c.manifests(r), verb, args...)
		if code == 0 {
			return nil
		}
		var held []string
		for _, found := range young.FindAllSubmatch(said, -1) {
			for _, name := range []string{string(found[1]), string(found[2]), string(found[3])} {
				if projectlane.ValidPackageName(name) && !slices.Contains(c.excludes, name) && !slices.Contains(held, name) {
					held = append(held, name)
				}
			}
		}
		if theirs || len(held) == 0 || try > heldBackLimit {
			return failed(r, "the resolution failed", said, code, "fix the cause Bun printed and retry")
		}
		c.exclude(held...)
		if stop := c.project(r); stop != nil {
			return stop
		}
	}
}

// rewritten finds the manifests Bun changed beside the lockfile.
func (c *command) rewritten(r *lane.Run) *lane.Stop {
	for _, dir := range append([]string{""}, r.Plan.Members...) {
		name := path.Join(dir, "package.json")
		after, err := lane.ReadFile(c.projection + "/" + name)
		if err != nil || !json.Valid(after) {
			return lane.Broken("the "+name+" Bun wrote cannot be read", breakageAbove)
		}
		if !bytes.Equal(after, c.read(name)) {
			c.changed = append(c.changed, name)
		}
	}
	return nil
}

// roots are the packages the command names, at the versions they resolved to,
// and the workspaces that have them.
func (c *command) roots(r *lane.Run) {
	if c.line.verb != "add" && c.line.verb != "update" {
		return
	}
	named := map[string]bool{}
	for _, arg := range c.line.specs {
		s, _ := argument(arg)
		named[s.name] = true
	}
	for _, dir := range append([]string{""}, r.Plan.Members...) {
		edges, _ := c.plan.edges(dir, everything)
		for _, e := range edges {
			pkg := c.plan.packages[e.key]
			if !named[e.name] || pkg.kind != projectlane.KindRegistry {
				continue
			}
			if root := (projectlane.NamedRoot{Name: pkg.name, Version: pkg.version}); !slices.Contains(r.Plan.Roots, root) {
				r.Plan.Roots = append(r.Plan.Roots, root)
			}
			if !slices.Contains(r.Plan.Targets, dir) {
				r.Plan.Targets = append(r.Plan.Targets, dir)
			}
		}
	}
}

// Graph is a lockfile as the lane judges it, with the sources the registries
// in effect give.
func (c *command) Graph(_ *lane.Run, file string, hosts projectlane.Hosts) (projectlane.Graph, error) {
	raw, err := lane.ReadFile(file)
	if err != nil {
		return projectlane.Graph{}, err
	}
	l, err := readLockfile(raw)
	if err != nil {
		return projectlane.Graph{}, err
	}
	return projectlane.NewGraph("npm", l.artifacts(c.from), hosts)
}

// Fetch is never asked: every entry is an artifact of its own.
func (*command) Fetch(*lane.Run, string, string, string) {}

// Admit: the sources of the plan were held to the rules when it was read.
func (*command) Admit(*lane.Run) *lane.Stop { return nil }

// quiet are Bun's lines about its steps.
var quiet = regexp.MustCompile(`\A(?:bun [a-z]+ v|Resolving|Resolved|Saved)`)

// failed shows what Bun said of a failure and stops with its own status.
func failed(r *lane.Run, what string, said []byte, code int, todo string) *lane.Stop {
	var lines []string
	for line := range strings.Lines(string(said)) {
		if text := laneredact.Text(strings.TrimRight(line, "\r\n")); strings.TrimSpace(text) != "" && !quiet.MatchString(text) {
			lines = append(lines, text)
		}
	}
	for _, line := range lines[max(0, len(lines)-14):] {
		r.Gate.Host.Errorf("bun: %s", line)
	}
	shown := "Bun's diagnostic is above"
	if len(lines) == 0 {
		shown = "Bun printed nothing"
	}
	return lane.Refuse(code, fmt.Sprintf("%s with bun exit %d; %s", what, code, shown), todo)
}
