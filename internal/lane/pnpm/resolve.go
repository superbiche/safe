//go:build linux

package pnpm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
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
	if len(c.placed) > 0 && !r.Plan.LockOnly && !r.Plan.DryRun {
		// The plan is judged and published, and pnpm itself puts it down.
		c.hands, r.Plan.LockOnly = true, true
		r.Plan.InstalledBy = "pnpm itself installs that lockfile now, with scripts off (pnpm rebuild runs those the project allows), and safe does not check the tree: " + laneredact.Text(strings.Join(c.placed, "; "))
	}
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
	members := slices.Clone(c.members)
	if lane.Exists(r.Plan.Manifest) {
		members = append(members, "")
	} else {
		r.Plan.Manifest = r.Scratch + "/neutral/package.json"
	}
	// With --ignore-workspace the lockfile can keep the other projects.
	if projects := slices.DeleteFunc(plan.projects(), func(dir string) bool { return dir == "" && !slices.Contains(members, "") }); !slices.Equal(projects, sorted(members)) && !c.line.alone {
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
	settings := []string{settingPrefix + "minimum_release_age_exclude=" + string(list)}
	if choosing && window == 0 && !c.windowed {
		// Nobody set a window: pnpm's own of a day chooses, as without safe.
		return settings
	}
	return append(settings, settingPrefix+"minimum_release_age="+strconv.Itoa(window))
}

// heldBackLimit is how many times one command resolves again because every
// version that fits is inside the operator's window.
const heldBackLimit = 20

// young is a version that pnpm's filter names, with its date.
var young = regexp.MustCompile(`(?m)(@?[A-Za-z0-9~][^\s@]*)@([0-9]+\.[0-9]+\.[0-9]+\S*) was published at ([0-9TZ:.+-]+)`)

// Up to 11.1 pnpm says how long ago a version came out, or that no version
// fits, which it also says of one that does not exist.
var (
	recent  = regexp.MustCompile(`Version ([0-9]+\.[0-9]+\.[0-9]+\S*) \(released [^)]*\) of (\S+) does not meet the minimumReleaseAge constraint`)
	noneFit = regexp.MustCompile(`\[ERR_PNPM_NO_MATCHING_VERSION\] No matching version found for ((?:@[A-Za-z0-9~][\w.~-]*/)?[A-Za-z0-9~][\w.~-]*)@`)
)

// heldBack are the versions, or for want of one the packages, that pnpm's
// filter keeps back in what it said and that the project's own window does not.
func (c *command) heldBack(said []byte) []string {
	var names []string
	for _, found := range young.FindAllSubmatch(said, -1) {
		at, err := time.Parse(time.RFC3339, string(found[3]))
		if name := string(found[1]) + "@" + string(found[2]); err == nil && time.Since(at) >= time.Duration(c.window)*time.Minute && projectlane.ExactArg(name) {
			names = append(names, name)
		}
	}
	if len(names) == 0 && c.window == 0 {
		// Neither form gives a date to hold against a window of the project.
		for _, found := range recent.FindAllSubmatch(said, -1) {
			if name := string(found[2]) + "@" + string(found[1]); projectlane.ExactArg(name) {
				names = append(names, name)
			}
		}
		for _, found := range noneFit.FindAllSubmatch(said, -1) {
			names = append(names, string(found[1]))
		}
	}
	return slices.DeleteFunc(names, func(name string) bool { return slices.Contains(c.excludes, name) })
}

// write has pnpm resolve. A version inside the operator's window alone goes
// through pnpm's filter by its exact name, and safe's own reading judges it
// and says until when to wait. One inside the project's own window does not:
// that rule is the project's, and pnpm's word on it stands.
func (c *command) write(r *lane.Run) *lane.Stop {
	verb := c.line.verb
	filters, stop := c.selection(r)
	if stop != nil {
		return stop
	}
	args := slices.Concat([]string{verb, "--lockfile-only"}, c.line.projected, filters, c.line.both)
	if verb == "install" {
		args = append(args, "--no-frozen-lockfile")
		if c.line.resolve && !slices.Contains(c.line.projected, "--fix-lockfile") {
			args = append(args, "--no-prefer-frozen-lockfile")
		}
	}
	if c.line.interactive {
		args = append(args, "--interactive")
	}
	args = append(args, c.line.specs...)
	// Without a terminal pnpm chooses nothing and says so.
	if c.line.interactive && host.IsTerminal(r.Gate.Host.Stdin) {
		return c.choose(r, args)
	}
	for try := 1; ; try++ {
		said, code := c.rt.run(c.projection+"/"+c.within, c.ages(true, r.Policy.CooldownDays), args...)
		if code == 0 {
			return c.settle(r)
		}
		names := c.heldBack(said)
		if len(names) == 0 || try > heldBackLimit {
			todo := "fix the cause pnpm printed and retry"
			if c.window > 0 && noneFit.Match(said) {
				todo += "; a version younger than the project's minimumReleaseAge does not fit for pnpm"
			}
			return failed(r, "the resolution failed", said, code, todo)
		}
		c.exclude(names...)
		if stop := c.project(r); stop != nil {
			return stop
		}
	}
}

// choose lets pnpm ask at the terminal which updates to take.
func (c *command) choose(r *lane.Run, args []string) *lane.Stop {
	h := r.Gate.Host
	cmd := c.rt.command(c.projection+"/"+c.within, c.ages(true, r.Policy.CooldownDays), args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = h.Stdin, h.Stdout, h.Stderr
	// pnpm does not ask in CI.
	cmd.Env = slices.DeleteFunc(cmd.Env, func(entry string) bool { return entry == "CI=true" })
	cmd.Env = append(cmd.Env, "TERM="+h.Caller.Get("TERM"))
	if code := r.Converse(cmd); code != 0 {
		return lane.Refuse(code, fmt.Sprintf("the resolution failed with pnpm exit %d; pnpm's diagnostic is above", code), "fix the cause pnpm printed and retry")
	}
	return c.settle(r)
}

// settle has pnpm finish a lockfile that does not fit the catalogs it wrote
// with it: pnpm 11 updates a catalog for one workspace and leaves the others at
// the old version, which its own frozen install then refuses.
func (c *command) settle(r *lane.Run) *lane.Stop {
	after, err := lane.ReadFile(c.projection + "/pnpm-workspace.yaml")
	if err != nil || bytes.Equal(after, c.read("pnpm-workspace.yaml")) || c.line.alone {
		return nil
	}
	if _, code := c.rt.run(c.projection, c.ages(false), c.check()...); code == 0 {
		return nil
	}
	r.Say("the lockfile pnpm wrote does not fit the catalogs it changed: pnpm resolves the rest of the workspace too")
	args := slices.Concat([]string{"install", "--lockfile-only", "--no-frozen-lockfile"}, c.line.both)
	if said, code := c.rt.run(c.projection, c.ages(true, r.Policy.CooldownDays), args...); code != 0 {
		return failed(r, "the resolution failed", said, code, "fix the cause pnpm printed and retry")
	}
	return nil
}

// selection is the filters of the command. The copy pnpm resolves in has no
// history, so what changed in git is asked in the project, and the workspaces
// pnpm names are selected by their directory.
func (c *command) selection(r *lane.Run) (filters []string, stop *lane.Stop) {
	if !c.line.inGit {
		return c.line.filters, nil
	}
	here := r.Project + "/" + c.within
	answer, code := c.rt.output(here, answerLimit, slices.Concat([]string{"list", "--recursive", "--depth=-1", "--json"}, c.line.filters)...)
	var found []struct {
		Path string `json:"path"`
	}
	if code != 0 || json.Unmarshal(answer, &found) != nil {
		return nil, r.Unsupported("a --filter that pnpm cannot answer in this project (pnpm list --recursive with it says why)").As(lane.CommandForm)
	}
	for _, project := range found {
		dir, err := filepath.Rel(filepath.Clean(here), project.Path)
		if err != nil || !filepath.IsAbs(project.Path) {
			return nil, lane.Broken("the workspaces that pnpm selects cannot be read", breakageAbove)
		}
		if dir != "." && !strings.HasPrefix(dir, "../") {
			dir = "./" + dir
		}
		filters = append(filters, "--filter="+dir)
	}
	if len(filters) == 0 {
		return nil, r.OneShot("no workspace matches the --filter, so nothing changes")
	}
	return filters, nil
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
			granted := func(name string) bool {
				return !slices.Contains(c.workspace.allowed, name) && !slices.Contains(c.line.builds, name)
			}
			if err != nil || len(w.doubts) > 0 || !slices.Equal(w.patterns, c.workspace.patterns) || slices.ContainsFunc(w.allowed, granted) {
				return r.Unsupported("a pnpm-workspace.yaml that pnpm rewrote beyond its catalogs and the scripts the command allows").As(lane.ProjectShape)
			}
			specs, c.workspace.allowed = w.specs, w.allowed
		} else {
			m, err := readManifest(after)
			if err != nil {
				return lane.Broken("the "+name+" pnpm wrote cannot be read", breakageAbove)
			}
			if len(m.doubts) > 0 {
				return r.Unsupported(m.doubts[0]).As(lane.CommandForm)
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
	direct := map[string]bool{}
	for _, arg := range c.line.specs {
		name, _ := named(arg)
		direct[name] = true
	}
	for _, dir := range c.plan.projects() {
		i := c.plan.importers[dir]
		for _, e := range slices.Concat(i.prod, i.dev, i.optional) {
			if e.to == "" || !direct[e.name] {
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
	request.Layout.Key = c.treeKey(request)
	request.Layout.Mark = ".modules.yaml"
	request.Layout.Fresh = slices.Contains(c.line.quiet, "--force")
	request.Layout.NoSeed = true
	request.Layout.Artifacts = map[string]string{}
	for pkg, e := range c.plan.packages {
		request.Layout.Artifacts[pkg] = e.integrity
	}
	request.Env = slices.Concat(c.rt.env, c.ages(false))
	request.Argv = slices.Concat([]string{c.rt.path}, c.line.settings, []string{"install", "--frozen-lockfile"}, c.line.groupFlags(), c.line.both)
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
