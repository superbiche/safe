//go:build linux

package composer

import (
	"context"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/releases"
)

// Resolve makes the plan: the composer.lock there is, byte for byte, or the
// one Composer writes in a copy of the project, with nothing installed.
func (c *command) Resolve(r *lane.Run) *lane.Stop {
	r.Plan.Frozen = c.line.frozen(c.hasLock)
	r.Plan.AgeFilter = !r.Plan.Frozen && c.rt.atLeast(11) && r.Policy.CooldownDays > 0
	resolve := c.project
	if r.Plan.Frozen {
		resolve = c.keep
	}
	if stop := resolve(r); stop != nil {
		return stop
	}
	raw, err := lane.ReadFile(r.Plan.Lockfile)
	if err != nil {
		return lane.Refuse(host.Policy, "Composer wrote no composer.lock", "run composer update once with the lane's own words, then retry").As(lane.ProjectShape)
	}
	if c.plan, err = readLock(raw); err != nil {
		return lane.Refuse(host.Policy, "the composer.lock of the plan cannot be read ("+err.Error()+")", "repair composer.lock and retry")
	}
	if stop := c.planShape(r); stop != nil {
		return stop
	}
	c.roots(r)
	c.after(r)
	return c.vouch(r)
}

// keep holds the composer.lock on disk to Composer's own check: it must fit
// composer.json and this PHP.
func (c *command) keep(r *lane.Run) *lane.Stop {
	said, code := c.rt.start(c.frozen, nil, c.line.install("--dry-run")...)
	if code != 0 {
		return c.rt.failed(r, "Composer's own check of composer.lock failed", said, code, "fix the cause Composer printed and retry")
	}
	return nil
}

// policy is one of Composer's own that a later try switches off.
type policy struct {
	said, setting string
	// age: it leaves out young versions. Composer also stops at a record
	// without a publish time then, with another status.
	age bool
}

// relaxed are the policies of Composer that leave out versions with an advisory
// and versions of the last days. They give a better plan where one exists.
// Where none does, they would keep a project from the very update that repairs
// a part of it: the lane then judges what Composer takes without them.
func (rt *runtime) relaxed(window projectlane.ReleasePolicy) (all []policy) {
	const advisories = "its block of versions with an advisory"
	switch {
	case rt.atLeast(10):
		all = append(all, policy{said: advisories, setting: "COMPOSER_POLICY_ADVISORIES_BLOCK=0"})
	case rt.atLeast(9):
		all = append(all, policy{said: advisories, setting: "COMPOSER_NO_SECURITY_BLOCKING=1"})
	}
	if rt.atLeast(11) && window.CooldownDays > 0 {
		all = append(all, policy{said: "its cooldown", setting: "COMPOSER_POLICY_COOLDOWN_BLOCK=0", age: true})
	}
	return all
}

// unsolvable is Composer's status for a set of requirements without a
// solution.
const unsolvable = 2

// next takes the policy to switch off after a run that ended with code.
func next(left []policy, code int) (policy, []policy, bool) {
	at := slices.IndexFunc(left, func(p policy) bool { return code == unsolvable || p.age })
	if code == 0 || at < 0 {
		return policy{}, left, false
	}
	return left[at], slices.Delete(slices.Clone(left), at, at+1), true
}

func (c *command) project(r *lane.Run) *lane.Stop {
	settings := c.rt.cooldown(r.Policy)
	args := c.line.resolve()
	said, code := c.rt.start(c.projection, settings, args...)
	first, status := said, code
	var off []string
	for left := c.rt.relaxed(r.Policy); ; {
		dropped, rest, ok := next(left, code)
		if !ok {
			break
		}
		left, settings, off = rest, append(settings, dropped.setting), append(off, dropped.said)
		r.Plan.AgeFilter = r.Plan.AgeFilter && !dropped.age
		if stop := c.restore(); stop != nil {
			return stop
		}
		said, code = c.rt.start(c.projection, settings, args...)
	}
	if code != 0 {
		// The first answer is about the project as it is.
		return c.rt.failed(r, "the resolution failed", first, status, "fix the cause Composer printed and retry")
	}
	if len(off) > 0 {
		r.Say("Composer makes no plan with %s; it was made without, and is judged below", strings.Join(off, " and "))
	}
	return nil
}

// restore gives the projection the project's files again: a run that failed
// can have changed them.
func (c *command) restore() *lane.Stop {
	for _, name := range []string{"composer.json", "composer.lock"} {
		if !lane.Exists(c.snapshot + "/" + name) {
			continue
		}
		if lane.Copy(c.snapshot+"/"+name, c.projection+"/"+name) != nil {
			return lane.Broken("cannot prepare the projection", "fix temporary storage and retry")
		}
	}
	return nil
}

// planShape holds the plan to what the lane covers. What the committed files
// bring decides the route. What only a word of this command brings is a
// refusal: a word cannot choose the weaker route.
func (c *command) planShape(r *lane.Run) *lane.Stop {
	odd := c.shape(r, c.plan)
	maps.Copy(odd, c.watch(r, c.plan))
	for _, root := range c.line.named() {
		why, ok := odd[root.Name]
		if c.line.verb != "require" || !ok {
			continue
		}
		return r.Unsupported(why + ", which").As(lane.CommandForm)
	}
	if slices.Contains(c.settings.plugins, discovery) && !r.Plan.Frozen {
		m, err := readManifest(r.Plan.Manifest)
		if err != nil {
			return lane.Broken("the resolved composer.json cannot be read back", "fix temporary storage and retry")
		}
		if discoveryAdds(c.plan, m) {
			r.Collect("the active Composer plugin "+discovery+", which would add an HTTP client to the requirements after this update", "composer.json", "composer.lock")
		}
	}
	return r.Decide(c.snapshot)
}

// roots are the packages the command names with one exact version, as the
// plan spells it.
func (c *command) roots(r *lane.Run) {
	for _, root := range c.line.named() {
		p, ok := c.plan.find(root.Name)
		if ok && p.unattested() == "" && c.Exact(root.Version) && strings.TrimPrefix(root.Version, "v") == strings.TrimPrefix(p.version, "v") {
			r.Plan.Roots = append(r.Plan.Roots, projectlane.NamedRoot{Name: p.name, Version: p.version})
		}
	}
}

// eventsOf are the script events of a command, in Composer's order. The ones
// around a single package happen only while it is installed: nothing can run
// them later.
func eventsOf(frozen bool) []string {
	if frozen {
		return []string{"pre-install-cmd", "pre-autoload-dump", "post-autoload-dump", "post-install-cmd"}
	}
	return []string{"pre-update-cmd", "pre-autoload-dump", "post-autoload-dump", "post-update-cmd"}
}

// after notes what the operator has to run once the tree is there.
func (c *command) after(r *lane.Run) {
	var wanted []string
	if own, err := readManifest(r.Plan.Manifest); err == nil && !c.line.noScripts {
		wanted = own.scripts(!c.line.noDev && slices.Contains(c.settings.plugins, scriptsdev))
	}
	for _, name := range c.settings.plugins {
		wanted = append(wanted, quiet[name].events...)
	}
	for name, all := range c.patches {
		// The class map is written before the patches are in.
		if _, ok := c.plan.find(name); ok && slices.ContainsFunc(all, patch.moves) && !c.line.noAutoloader {
			wanted = append(wanted, "post-autoload-dump")
		}
	}
	for _, event := range eventsOf(r.Plan.Frozen) {
		if slices.Contains(wanted, event) {
			c.events = append(c.events, event)
		}
	}
	r.Plan.OwnScripts = len(c.events) > 0
}

// recordsLimit bounds the reading of all the records of one command.
const recordsLimit = 5 * time.Minute

// vouch holds every entry that the baseline does not have to Packagist's own
// record of that release: the commit, the address and the digest. A
// composer.lock is a file of the project, and could name another archive under
// a trusted name.
func (c *command) vouch(r *lane.Run) *lane.Stop {
	known := c.states(r).before
	view, stop := r.Private()
	if stop != nil {
		return stop
	}
	var asked []pkg
	var queries []releases.Query
	for _, p := range c.plan.packages {
		if !p.packagist || p.local() || registered(view, p.name) {
			continue // no record of Packagist speaks for it
		}
		if before, ok := known.find(p.name); !ok || !p.same(before) {
			asked = append(asked, p)
			queries = append(queries, releases.Query{Name: p.name, Version: p.version, Host: registryHost})
		}
	}
	if len(asked) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), recordsLimit)
	defer cancel()
	book := &ledger{found: map[string]record{}}
	reader := r.RegistryReader()
	reader.Registry, reader.Cache = packagist(book.keep), writeOnly{reader.Cache}
	for i, result := range reader.Read(ctx, queries) {
		p := asked[i]
		found, ok := book.found[p.spec()]
		switch {
		case !ok && result.Failure == notListed:
			return lane.Refuse(host.Policy, "Packagist has no release "+p.spec(), "run composer update "+p.name+", so that composer.lock names a release that exists, then retry")
		case !ok:
			return lane.Missing("Packagist's record of "+p.spec()+" could not be read: "+result.Failure, "check connectivity and retry")
		}
		if why := p.differs(found); why != "" {
			return lane.Refuse(host.Policy, laneredact.Text("composer.lock is not what Packagist records: "+p.spec()+" "+why),
				"find out where that entry comes from; composer update "+p.name+" writes the one of Packagist").As(lane.ProjectShape)
		}
	}
	return nil
}

const notListed = "the registry's answer does not list this version"
