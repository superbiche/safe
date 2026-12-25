//go:build linux

package uv

import (
	"bytes"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/projectlane"
)

// Resolve makes the plan: the uv.lock there is, byte for byte, or the one uv
// writes in the projection. No uv of the lane builds anything before the plan
// is judged: a package whose metadata only a build can tell stops the
// resolution.
func (c *command) Resolve(r *lane.Run) *lane.Stop {
	stop := c.keep(r)
	if stop == nil && !r.Plan.Frozen {
		stop = c.project(r)
	}
	if stop != nil {
		return stop
	}
	raw, err := lane.ReadFile(r.Plan.Lockfile)
	if err != nil {
		return lane.Refuse(host.Policy, "uv wrote no uv.lock", "run uv lock once with the lane's own words, then retry").As(lane.ProjectShape)
	}
	if c.plan, err = readLock(raw); err != nil {
		return c.beyond(r, "a uv.lock that safe cannot read ("+err.Error()+")")
	}
	if stop := c.planShape(r); stop != nil {
		return stop
	}
	c.roots(r)
	if r.Plan.LockOnly {
		return nil
	}
	if stop := c.choose(r); stop != nil {
		return stop
	}
	if stop := c.readBuilds(r); stop != nil {
		return stop
	}
	return c.decide(r, c.snapshot)
}

// work is the directory of the projection that stands for the one uv was
// started in.
func (c *command) work() string { return c.at(c.start) }

// keep takes the uv.lock on disk when the command does: because it says so, or
// because uv finds that it still fits the project.
func (c *command) keep(r *lane.Run) *lane.Stop {
	if c.line.verb == "add" || c.line.verb == "remove" {
		return nil
	}
	if c.line.frozen {
		if !c.hasLock {
			return lane.Refuse(2, "there is no uv.lock for --frozen to install", "run uv lock first, then retry")
		}
		r.Plan.Frozen = true
		return nil
	}
	if c.hasLock && len(c.line.upgrades) == 0 {
		said, _, code := c.rt.plan(c.work(), slices.Concat([]string{"lock", "--check", "--no-build"}, c.line.resolution)...)
		if code == 0 {
			r.Plan.Frozen = true
			return nil
		}
		if c.line.locked {
			if _, missing := buildMissing(said); missing {
				return c.unresolved(r, said, code)
			}
			if c.unregistered(r) {
				say(r, said)
				return c.decide(r, c.snapshot)
			}
			return failed(r, "uv.lock does not fit the project any more, and --locked keeps it as it is", said, code, "run uv lock, look at the change, and retry")
		}
	} else if c.line.locked {
		return lane.Refuse(2, "--locked keeps uv.lock as it is, and there is none or the command upgrades it", "run uv lock first, or leave --locked out, then retry")
	}
	return nil
}

func (c *command) project(r *lane.Run) *lane.Stop {
	words := []string{"lock", "--no-build"}
	if verb := c.line.verb; verb == "add" || verb == "remove" {
		words = slices.Concat([]string{verb, "--no-sync", "--no-build"}, c.line.adding)
		if c.line.locked {
			words = append(words, "--locked")
		}
	}
	words = slices.Concat(words, c.line.resolution, c.line.upgrades)
	var operands []string
	if len(c.line.operands) > 0 {
		operands = append([]string{"--"}, c.line.operands...)
	}
	filter := c.filter(r)
	said, _, code := c.rt.plan(c.work(), slices.Concat(words, filter, operands)...)
	if code != 0 && filter != nil {
		// The young versions may be the very ones that are asked for, or the only
		// ones that fit. The lane then judges what uv takes without the filter.
		filter = nil
		if stop := c.restore(); stop != nil {
			return stop
		}
		if said, _, code = c.rt.plan(c.work(), slices.Concat(words, operands)...); code == 0 {
			r.Say("uv makes no plan with versions older than the cooldown alone; it was made without that filter, and is judged below")
		}
	}
	if code != 0 {
		return c.unresolved(r, said, code)
	}
	r.Plan.AgeFilter = filter != nil
	if filter != nil {
		// uv writes the filter in uv.lock, where it would hold for everybody.
		// Without it, uv takes it out again and keeps the versions it chose.
		if said, _, code = c.rt.plan(c.work(), slices.Concat([]string{"lock", "--no-build"}, c.line.resolution)...); code != 0 {
			return c.unresolved(r, said, code)
		}
	}
	return nil
}

// filter has uv leave out the versions the operator's window holds back, so
// that it takes an older one instead of a plan that must wait. It is an aid:
// safe's own reading decides. A version that is in uv.lock already stays: the
// filter would take the project back to an older one.
func (c *command) filter(r *lane.Run) (words []string) {
	if c.ownAge || r.Policy.CooldownDays == 0 {
		return nil
	}
	cutoff := time.Now().Add(-time.Duration(r.Policy.CooldownDays) * 24 * time.Hour).UTC()
	words = []string{"--exclude-newer", cutoff.Format(time.RFC3339)}
	if c.before == nil || c.line.upgradeAll {
		return words
	}
	var kept []string
	for _, p := range c.before.packages {
		if p.uploaded().After(cutoff) && !slices.Contains(c.line.upgraded, p.name) && !slices.Contains(kept, p.name) {
			kept = append(kept, p.name)
			words = append(words, "--exclude-newer-package", p.name+"=false")
		}
	}
	return words
}

// restore gives the projection the project's files again: a run that failed
// can have changed them.
func (c *command) restore() *lane.Stop {
	for name, digest := range c.taken {
		copied := c.at(name)
		if digest == "absent" {
			if err := os.Remove(copied); err != nil && !os.IsNotExist(err) {
				return lane.Broken("cannot prepare the projection", "fix temporary storage and retry")
			}
			continue
		}
		if inside, own := rel(c.projectDir, name); own && lane.Copy(c.snapshot+"/"+inside, copied) != nil {
			return lane.Broken("cannot prepare the projection", "fix temporary storage and retry")
		}
	}
	return nil
}

var (
	spaces      = regexp.MustCompile(`\s+`)
	needsBuild  = regexp.MustCompile("(?:Wheels are required for|Building source distributions for) `([^`]+)`")
	failedBuild = regexp.MustCompile("Failed to (?:[a-z ]*build|generate package metadata for) `([A-Za-z0-9._-]+)[^`]*`")
	hasNoWheel  = regexp.MustCompile("Distribution `([A-Za-z0-9._-]+)[^`]*` can't be installed because it is marked as `--no-build`")
	installLine = regexp.MustCompile(`(?m)^ \+ ([A-Za-z0-9][A-Za-z0-9._-]*)(?:==(\S+))?(?: \(from (.+)\)| @ (.+))?$`)
)

// buildMissing reports whether all that a uv lacked was a build, and of which
// package when it says so.
func buildMissing(said []byte) (name string, missing bool) {
	text := spaces.ReplaceAll(said, []byte(" "))
	for _, words := range []*regexp.Regexp{needsBuild, hasNoWheel} {
		if m := words.FindSubmatch(text); m != nil {
			return requirementName(string(m[1])), true
		}
	}
	before, _, stopped := bytes.Cut(text, []byte(stillSaid))
	if !stopped {
		return "", false
	}
	// The last one is the build that was stopped.
	if all := failedBuild.FindAllSubmatch(before, -1); len(all) > 0 {
		name = requirementName(string(all[len(all)-1][1]))
	}
	return name, true
}

// unresolved ends a resolution that failed. When all that is missing is a
// build, the project's shape or the command's words are what the lane does not
// cover.
func (c *command) unresolved(r *lane.Run, said []byte, code int) *lane.Stop {
	name, missing := buildMissing(said)
	if !missing {
		if c.unregistered(r) {
			say(r, said)
			return c.decide(r, c.snapshot)
		}
		return failed(r, "the resolution failed", said, code, "fix the cause uv printed and retry")
	}
	files := []string{"pyproject.toml", "uv.lock"}
	before := c.hadLocked(r, pkg{name: name})
	if dir := c.ownDirectory(r, name); dir != "" {
		// A static package of the project was in the committed uv.lock as well:
		// what tells is whether it was built the same way.
		before = before && c.builtAsBefore(r, dir)
		if inside, own := rel(r.Project, dir+"/pyproject.toml"); !own {
			before, files = c.held(r, dir, before), nil
		} else if inside != files[0] {
			files = append(files, inside)
		}
	}
	c.collect(r, "a package whose metadata only a build can tell"+named(name), before, files...)
	return c.decide(r, c.snapshot)
}

func named(name string) string {
	if name == "" {
		return ""
	}
	return " (" + name + ")"
}

// planShape holds the plan to what the lane covers.
func (c *command) planShape(r *lane.Run) *lane.Stop {
	view, stop := r.Private()
	if stop != nil {
		return stop
	}
	known := func(p pkg) bool { return view.Match(ecosystem, p.name).Lane != "none" }
	for _, one := range c.plan.outside(known, func(index string) bool { return registered(view, index) }) {
		before := !slices.ContainsFunc(one.packages, func(p pkg) bool { return !c.hadLocked(r, p) })
		c.collect(r, one.text(), before, "pyproject.toml", "uv.lock")
	}
	return c.decide(r, c.snapshot)
}

// roots are the packages the command names with one exact version, as the plan
// spells it, and the member they go to.
func (c *command) roots(r *lane.Run) {
	for _, root := range c.line.named() {
		for _, p := range c.plan.find(root.Name) {
			if root.Version != "" && sameVersion(root.Version, p.version) {
				r.Plan.Roots = append(r.Plan.Roots, projectlane.NamedRoot{Name: p.name, Version: p.version})
			}
		}
	}
	r.Plan.Targets = []string{c.member()}
}

// member is the directory of the workspace member the command works on, ""
// for the root.
func (c *command) member() string {
	if name := c.line.pkg; name != "" {
		for _, dir := range c.members {
			if m, err := readManifest(c.at(path.Join(c.projectDir, dir, "pyproject.toml"))); err == nil && normal(m.Table.Table("project").Text("name")) == normal(name) {
				return dir
			}
		}
	}
	best := ""
	for _, dir := range c.members {
		if dir != "" && lane.Inside(c.start, path.Join(c.projectDir, dir)) && len(dir) > len(best) {
			best = dir
		}
	}
	return best
}

// --- what is installed --------------------------------------------------------

// installed is a package uv would put in an empty environment.
type installed struct {
	name, version string
	// from is the directory of a package that is the operator's own.
	from string
}

// choose asks uv which packages of the plan the command installs here: that
// depends on markers, groups, extras and on which wheels fit this machine. The
// answer builds and installs nothing.
func (c *command) choose(r *lane.Run) *lane.Stop {
	base, stop := c.wouldInstall(r, c.line.selection)
	if stop != nil {
		return stop
	}
	if c.inexact() {
		// uv leaves what is there and not asked for. The environment is made anew
		// here, so the groups and extras that are there are asked for again.
		if more := c.installedSections(r, base); len(more) > 0 {
			if again, stop := c.wouldInstall(r, slices.Concat(c.line.selection, more)); stop == nil {
				base, c.line.selection = again, slices.Concat(c.line.selection, more)
			}
		}
		c.sayLost(r, base)
	}
	for _, item := range base {
		if item.from == "" {
			c.wanted = append(c.wanted, item)
		} else {
			c.own = append(c.own, item)
		}
	}
	// Only a wheel is installed before the build of anything.
	said, _, code := c.rt.plan(c.at(r.Project), c.sync("--dry-run", "--no-build", "--no-install-local")...)
	if m := hasNoWheel.FindSubmatch(said); code != 0 && m != nil {
		name := normal(string(m[1]))
		c.collect(r, "a package without a wheel for this machine, which only a build can install ("+name+")", c.hadLocked(r, pkg{name: name}), "pyproject.toml", "uv.lock")
		return nil
	}
	if code != 0 {
		return failed(r, "uv cannot install the plan", said, code, "fix the cause uv printed and retry")
	}
	return nil
}

// sync is an installation of the plan as it is for the targeted workspace member.
func (c *command) sync(more ...string) []string { return c.projectSync(c.line.selection, more...) }

// projectSync prefixes syncWords with --project for the targeted workspace
// member so that dry run, no-build check, publication and local build select
// the same package.
func (c *command) projectSync(selection []string, more ...string) []string {
	words := syncWords(selection, more...)
	if inside := strings.Trim(c.member(), "/"); inside != "" {
		words = append([]string{"--project", inside}, words...)
	}
	return words
}

// syncWords leaves out what the selection says already: uv takes a switch once.
func syncWords(selection []string, more ...string) []string {
	more = slices.DeleteFunc(slices.Clone(more), func(word string) bool { return word == "--no-install-local" && slices.Contains(selection, word) })
	return slices.Concat([]string{"sync", "--frozen"}, selection, more)
}

var wouldInstall = regexp.MustCompile(`(?m)^Would install ([0-9]+) package`)

func (c *command) wouldInstall(r *lane.Run, selection []string) (found []installed, stop *lane.Stop) {
	said, _, code := c.rt.plan(c.at(r.Project), c.projectSync(selection, "--dry-run")...)
	if code != 0 {
		return nil, failed(r, "uv cannot install the plan", said, code, "fix the cause uv printed and retry")
	}
	count := 0
	if m := wouldInstall.FindSubmatch(said); m != nil {
		count, _ = strconv.Atoi(string(m[1]))
	}
	for _, m := range installLine.FindAllSubmatch(said, -1) {
		item := installed{name: normal(string(m[1])), version: string(m[2])}
		if address := string(m[3]) + string(m[4]); address != "" {
			dir, ok := directoryOf(address)
			if !ok || !strings.HasPrefix(dir, c.projection+"/") {
				return nil, c.beyond(r, "the package "+item.name+", which uv takes from an address of its own")
			}
			item.from = strings.TrimPrefix(dir, c.projection)
		}
		found = append(found, item)
	}
	if len(found) != count {
		return nil, c.here(r, fmt.Sprintf("the answer of this uv about what it installs (%d packages, and it names %d)", count, len(found)))
	}
	return found, nil
}

// inexact: uv keeps the packages that the command does not ask for.
func (c *command) inexact() bool {
	switch c.line.verb {
	case "sync":
		return c.line.inexact
	case "run":
		return !c.line.exact
	}
	return c.line.verb == "add"
}

// installedSections are the options for the groups and extras of the project
// whose packages are all in the environment that is there, when the command
// does not bring them.
func (c *command) installedSections(r *lane.Run, base []installed) (words []string) {
	there := treeNames(r.Project + "/" + treeName)
	if len(there) == 0 {
		return nil
	}
	asked := map[string]bool{}
	for _, item := range base {
		asked[item.name] = true
	}
	for _, p := range c.plan.packages {
		if where := path.Clean(p.from); !p.local() || where != "." && where != c.member() || where == "." && c.member() != "" {
			continue
		}
		for _, section := range []struct {
			option string
			names  map[string][]need
		}{{"--extra", p.needs.extras}, {"--group", p.needs.groups}} {
			for _, name := range sortedKeys(section.names) {
				list := section.names[name]
				all := !slices.ContainsFunc(list, func(n need) bool { return !there[n.name] })
				if all && slices.ContainsFunc(list, func(n need) bool { return !asked[n.name] }) {
					words = append(words, section.option, name)
				}
			}
		}
	}
	return words
}

// sayLost names what the environment has and the new one will not have.
func (c *command) sayLost(r *lane.Run, base []installed) {
	there := treeNames(r.Project + "/" + treeName)
	for _, item := range base {
		delete(there, item.name)
	}
	if len(there) > 0 {
		r.Say("the environment is made anew from uv.lock, without the packages that were added to it by hand: %s", some(sortedKeys(there)))
	}
}

// treeNames are the packages an environment has.
func treeNames(tree string) map[string]bool {
	found := map[string]bool{}
	infos, _ := filepath.Glob(tree + "/lib/python*/site-packages/*.dist-info")
	for _, info := range infos {
		name, _, _ := strings.Cut(filepath.Base(info), "-")
		found[normal(name)] = true
	}
	return found
}
