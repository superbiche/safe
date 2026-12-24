//go:build linux

package pnpm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
)

// Resolve makes the plan: the lockfile on disk when the command keeps it, or
// one pnpm writes.
func (c *command) Resolve(r *lane.Run) *lane.Stop {
	installs := slices.Contains([]string{"install", "ci"}, c.line.verb)
	r.Plan.Frozen, r.Plan.AgeFilter = c.line.verb == "ci" || c.line.frozen, true
	r.Plan.OwnScripts = installs && !c.line.lockOnly && !c.line.dryRun
	r.Plan.Lockfile, r.Plan.Manifest = c.projection+"/pnpm-lock.yaml", c.projection+"/package.json"
	r.Plan.Members = c.members
	for _, dir := range c.members {
		r.Plan.MemberManifests = append(r.Plan.MemberManifests, projectlane.MemberScriptInput{Rel: dir, ManifestFile: c.projection + "/" + dir + "/package.json"})
	}
	if stop := c.resolution(r); stop != nil {
		return stop
	}
	raw, err := lane.ReadFile(r.Plan.Lockfile)
	if err != nil {
		return lane.Refuse(host.Policy, "pnpm wrote no lockfile that can be read", "retry; pnpm's own lockfile setting must be on").As(lane.ProjectShape)
	}
	plan, err := readLockfile(raw)
	if err != nil {
		return lane.Refuse(host.Policy, "the lockfile pnpm wrote cannot be read ("+laneredact.Text(err.Error())+")", "run pnpm install first, or report it with safe doctor if it repeats").As(lane.ProjectShape)
	}
	if doubts := plan.doubts(); len(doubts) > 0 {
		return r.Unsupported("a plan with " + laneredact.Text(doubts[0])).As(lane.ProjectShape)
	}
	if projects := plan.projects(); !slices.Equal(projects, sorted(append([]string{""}, c.members...))) {
		return lane.Refuse(host.Policy, "pnpm and safe do not see the same workspaces in this project (pnpm: "+laneredact.Text(strings.Join(projects, ", "))+")", "check packages: in pnpm-workspace.yaml, then retry").As(lane.ProjectShape)
	}
	c.plan = plan
	if stop := c.rewritten(r); stop != nil {
		return stop
	}
	c.roots(r)
	if bundlers := plan.bundlers(); len(bundlers) > 0 {
		shown := strings.Join(bundlers[:min(3, len(bundlers))], ", ")
		r.Say("%d package(s) bundle others in their archive, which a pnpm lockfile does not name: those are not judged one by one (%s)", len(bundlers), shown)
	}
	// The registries of every name found are decided before a public service
	// hears one of them.
	return c.admit(r, plan.names(), true)
}

func sorted(list []string) []string {
	slices.Sort(list)
	return list
}

func (c *command) resolution(r *lane.Run) *lane.Stop {
	hasLock := r.Plan.Before != ""
	switch c.line.verb {
	case "ci", "prune":
		if !hasLock {
			return lane.Refuse(host.Policy, "pnpm "+r.Verb+" needs a pnpm-lock.yaml, and the project has none", "run pnpm install first, so that the project has a lockfile, then retry").As(lane.ProjectShape)
		}
		return c.keep(r)
	case "install":
		// pnpm keeps a lockfile that fits the manifests. It never writes one
		// in CI, where the operator's own CI variable says so.
		ci := r.Gate.Host.Caller.Get("CI")
		frozen := c.line.frozen || !c.line.notFrozen && !c.line.resolve && hasLock && ci != "" && ci != "false" && ci != "0"
		if frozen {
			r.Plan.Frozen = true
			if !hasLock {
				return lane.Refuse(1, "a frozen install needs a pnpm-lock.yaml, and the project has none", "run pnpm install --no-frozen-lockfile first, then retry")
			}
			return c.keep(r)
		}
		if hasLock && !c.line.resolve {
			if _, code := c.rt.run(c.projection, c.ages(false), c.check()...); code == 0 && c.untouched(r) {
				return nil
			}
			if stop := c.project(r); stop != nil {
				return stop
			}
		}
	}
	return c.write(r)
}

// check is pnpm's own word on whether the lockfile fits the manifests. It
// writes and installs nothing.
func (c *command) check() []string {
	return append([]string{"install", "--frozen-lockfile", "--lockfile-only"}, c.line.both...)
}

// keep makes the lockfile on disk the plan, byte for byte, once pnpm's own
// frozen check accepts it.
func (c *command) keep(r *lane.Run) *lane.Stop {
	if said, code := c.rt.run(c.projection, c.ages(false), c.check()...); code != 0 {
		return failed(r, "pnpm's own frozen check failed", said, code, "run pnpm install first, so that the lockfile fits the manifests, then retry")
	}
	if !c.untouched(r) {
		return lane.Broken("pnpm rewrote a lockfile it was told to keep", breakageAbove)
	}
	return nil
}

func (c *command) untouched(r *lane.Run) bool {
	before, err := lane.ReadFile(r.Plan.Before)
	after, err2 := lane.ReadFile(r.Plan.Lockfile)
	return err == nil && err2 == nil && bytes.Equal(before, after)
}

// ages are the settings of pnpm's release-age filter. The project's own window
// holds in every run. The operator's holds where a version is chosen, and not
// for the lockfile a command starts from: safe's own reading judges the age of
// what a command introduces.
func (c *command) ages(choosing bool, days ...int) []string {
	window := c.window
	if choosing {
		window = max(window, days[0]*24*60)
	}
	list, _ := json.Marshal(slices.Concat([]string{}, c.exempt, c.excludes))
	return []string{settingPrefix + "minimum_release_age=" + strconv.Itoa(window), settingPrefix + "minimum_release_age_exclude=" + string(list)}
}

// heldBackLimit is how many times one command resolves again because every
// version that fits is inside the operator's window.
const heldBackLimit = 20

// young is a version that pnpm's filter names, with its date.
var young = regexp.MustCompile(`(?m)(@?[A-Za-z0-9~][^\s@]*)@([0-9]+\.[0-9]+\.[0-9]+\S*) was published at ([0-9TZ:.+-]+)`)

// write has pnpm resolve. A version inside the operator's window alone goes
// through pnpm's filter by its exact name, and safe's own reading judges it
// and says until when to wait. One inside the project's own window does not:
// that rule is the project's, and pnpm's word on it stands.
func (c *command) write(r *lane.Run) *lane.Stop {
	verb := c.line.verb
	args := slices.Concat([]string{verb, "--lockfile-only"}, c.line.projected, c.line.both)
	if verb == "install" {
		args = append(args, "--no-frozen-lockfile")
		if c.line.resolve && !slices.Contains(c.line.projected, "--fix-lockfile") {
			args = append(args, "--no-prefer-frozen-lockfile")
		}
	}
	args = append(args, c.line.specs...)
	for try := 1; ; try++ {
		said, code := c.rt.run(c.projection+"/"+c.within, c.ages(true, r.Policy.CooldownDays), args...)
		if code == 0 {
			return nil
		}
		var names []string
		for _, found := range young.FindAllSubmatch(said, -1) {
			at, err := time.Parse(time.RFC3339, string(found[3]))
			if name := string(found[1]) + "@" + string(found[2]); err == nil && time.Since(at) >= time.Duration(c.window)*time.Minute && !slices.Contains(c.excludes, name) && projectlane.ExactArg(name) {
				names = append(names, name)
			}
		}
		if len(names) == 0 || try > heldBackLimit {
			return failed(r, "the resolution failed", said, code, "fix the cause pnpm printed and retry")
		}
		c.exclude(names...)
		if stop := c.project(r); stop != nil {
			return stop
		}
	}
}

// rewritten finds the files pnpm changed beside the lockfile. It may change
// the dependencies of a manifest and the catalogs, and nothing else.
func (c *command) rewritten(r *lane.Run) *lane.Stop {
	c.changed = nil
	names := []string{"package.json", "pnpm-workspace.yaml"}
	for _, dir := range c.members {
		names = append(names, dir+"/package.json")
	}
	for _, name := range names {
		if !lane.Exists(c.projection + "/" + name) {
			continue
		}
		after, err := lane.ReadFile(c.projection + "/" + name)
		if err != nil {
			return lane.Broken("the "+name+" pnpm wrote cannot be read", breakageAbove)
		}
		if bytes.Equal(after, c.read(name)) {
			continue
		}
		var specs []spec
		if name == "pnpm-workspace.yaml" {
			w, err := readWorkspace(after)
			if err != nil || len(w.doubts) > 0 || !slices.Equal(w.patterns, c.workspace.patterns) {
				return r.Unsupported("a pnpm-workspace.yaml that pnpm rewrote beyond its catalogs").As(lane.ProjectShape)
			}
			specs = w.specs
		} else {
			m, err := readManifest(after)
			if err != nil || len(m.doubts) > 0 {
				return lane.Broken("the "+name+" pnpm wrote cannot be read", breakageAbove)
			}
			specs = m.specs
		}
		for _, s := range specs {
			if _, ok := s.registry(); !ok {
				return r.Unsupported(laneredact.Text(fmt.Sprintf("a source that is no registry package (%s: %s)", s.name, s.value))).As(lane.CommandForm)
			}
		}
		c.changed = append(c.changed, name)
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
		name, _, versioned := cutKey(arg)
		if !versioned {
			name = arg
		}
		named[name] = true
	}
	for _, dir := range c.plan.projects() {
		i := c.plan.importers[dir]
		for _, e := range slices.Concat(i.prod, i.dev, i.optional) {
			if e.to == "" || !named[e.name] {
				continue
			}
			pkg := c.plan.packages[c.plan.snapshots[e.to].pkg]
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

// Fetch is never asked: the entries of a pnpm lockfile are artifacts of their
// own, and none is said to be in the archive of another.
func (*command) Fetch(*lane.Run, string, string, string) {}

// Admit: the sources of the plan were held to the rules when it was read.
func (*command) Admit(*lane.Run) *lane.Stop { return nil }

// Publication is the judged lockfile with the files pnpm rewrote, and the
// frozen install that puts it down.
func (c *command) Publication(r *lane.Run) (request projectlane.BindRequest, stop *lane.Stop) {
	add := func(to *[]projectlane.File, from, name string) {
		raw, err := lane.ReadFile(from + "/" + name)
		if err != nil {
			stop = lane.Broken("the judged "+name+" cannot be read back", "fix temporary storage and retry")
		}
		*to = append(*to, projectlane.File{Rel: name, Content: raw})
	}
	request.Live = c.live
	add(&request.Publish, c.projection, "pnpm-lock.yaml")
	for _, name := range c.changed {
		add(&request.Publish, c.projection, name)
	}
	request.Layout = &projectlane.TreeLayout{Root: "node_modules", Absent: hooks}
	if r.Plan.LockOnly {
		return request, stop
	}
	for _, name := range c.files {
		if name != "pnpm-lock.yaml" && !slices.Contains(c.changed, name) {
			add(&request.Copy, c.snapshot, name)
		}
	}
	request.Layout.Members = c.members
	request.Layout.Check = c.verify(r)
	request.Layout.Assumptions = assumptions
	request.Env = slices.Concat(c.rt.env, c.ages(false))
	request.Argv = slices.Concat([]string{c.rt.path, "install", "--frozen-lockfile"}, c.line.groupFlags(), c.line.both)
	return request, stop
}

// failed shows what pnpm said of a failure and stops with its own status.
func failed(r *lane.Run, what string, said []byte, code int, todo string) *lane.Stop {
	var lines []string
	for line := range strings.Lines(string(said)) {
		if text := laneredact.Text(strings.TrimRight(line, "\r\n")); strings.TrimSpace(text) != "" && !strings.HasPrefix(text, "Progress:") {
			lines = append(lines, text)
		}
	}
	for _, line := range lines[max(0, len(lines)-14):] {
		r.Gate.Host.Errorf("pnpm: %s", line)
	}
	shown := "pnpm's diagnostic is above"
	if len(lines) == 0 {
		shown = "pnpm printed nothing"
	}
	return lane.Refuse(code, fmt.Sprintf("%s with pnpm exit %d; %s", what, code, shown), todo)
}
