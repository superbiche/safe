//go:build linux

package npm

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/seam"
)

// latestLimit bounds the packument lookups that translate @latest arguments.
const latestLimit = 45 * time.Second

func (c *command) hasLatest() bool {
	if r := c.specs; len(r) == 0 {
		return false
	}
	for _, spec := range c.specs {
		if _, ok := projectlane.LatestArg(spec); ok {
			return true
		}
	}
	return false
}

// checkLatestPrivate stops registered private packages (and case-folded
// matches) named with @latest before any public registry is contacted.
func (c *command) checkLatestPrivate(r *lane.Run) *lane.Stop {
	if !c.hasLatest() {
		return nil
	}
	view, stop := r.Private()
	if stop != nil {
		return stop
	}
	for _, spec := range c.specs {
		name, ok := projectlane.LatestArg(spec)
		if !ok {
			continue
		}
		if view.Match("npm", name).Lane == "none" && view.Match("npm", strings.ToLower(name)).Lane != "none" {
			return lane.Refuse(host.Policy, "configuration.private_name_case: matches a registered private namespace only by case folding ("+laneredact.Text(name)+")",
				"use the exact lowercase package name matching the registered private namespace, then retry")
		}
		if view.Match("npm", name).Lane != "none" {
			return lane.Refuse(host.Policy, laneredact.Text(spec)+" names a package of a registered private registry; @latest translation reads only the public npm registry",
				"specify an exact version (npm install "+laneredact.Text(name)+"@<version>), then retry")
		}
	}
	return nil
}

// sourcesForPreConfig omits @latest arguments until npm's effective registry
// configuration has been read and those arguments have been translated into
// exact name@version specs.
func (c *command) sourcesForPreConfig(r *lane.Run) projectlane.AdmitInput {
	in := c.sources(r)
	if !c.hasLatest() {
		return in
	}
	filtered := make([]string, 0, len(in.Args))
	for _, arg := range in.Args {
		if _, ok := projectlane.LatestArg(arg); ok {
			continue
		}
		filtered = append(filtered, arg)
	}
	in.Args = filtered
	return in
}

// translateLatest resolves each `<name>@latest` argument against the public npm
// registry's full packument, selecting the newest version <= dist-tags.latest
// outside install.cooldown_days, and rewrites the command's specs and projected
// argv to the exact `name@version` before admission, agreement and projection.
func (c *command) translateLatest(r *lane.Run) *lane.Stop {
	raw, err := os.ReadFile(c.registries(r))
	if err != nil {
		return lane.Broken("npm's registry mapping cannot be read", "fix temporary storage and retry")
	}
	rc, err := projectlane.ReadRegistriesConfig(raw)
	if err != nil {
		return lane.Broken("npm's registry mapping cannot be decoded", "fix temporary storage and retry")
	}
	if _, oldSeam := seam.Value("releases_old"); oldSeam {
		if _, hasBase := seam.Value("releases_base"); !hasBase {
			return lane.Missing("cannot translate @latest: no publish-time registry is configured", "name an exact version (npm install <name>@<version>), then retry")
		}
	}

	eco, _ := projectlane.EcosystemOf("npm")
	baselineHas, stop := c.baselineVersions(r, eco)
	if stop != nil {
		return stop
	}

	type resolved struct {
		index   int
		orig    string
		name    string
		result  projectlane.LatestResult
		hasTime bool
	}

	ctx, cancel := context.WithTimeout(context.Background(), latestLimit)
	defer cancel()
	reader := r.RegistryReader()
	now := time.Now().UTC()
	var items []resolved

	for i, spec := range c.specs {
		name, ok := projectlane.LatestArg(spec)
		if !ok {
			continue
		}
		if isPublic, picked := projectlane.IsCanonicalPublicRegistry(rc, name); !isPublic {
			return lane.Refuse(host.Policy, laneredact.Text(spec)+" resolves through a registry other than the canonical public one ("+laneredact.Text(picked)+"); @latest translation reads only the canonical public npm registry",
				"specify an exact version (npm install "+laneredact.Text(name)+"@<version>), then retry")
		}
		doc, failure := reader.Every(ctx, name, projectlane.DefaultRegistryHost)
		if failure != "" {
			return lane.Missing("cannot translate "+laneredact.Text(spec)+": "+laneredact.Text(failure),
				"retry when the registry is reachable, or name an exact version (npm install "+laneredact.Text(name)+"@<version>)")
		}
		res := projectlane.TranslateLatest(doc, eco, now, r.Policy.CooldownDays, baselineHas[name])
		if res.Missing != "" {
			return lane.Missing("cannot translate "+laneredact.Text(spec)+": "+laneredact.Text(res.Missing),
				"retry when the registry answers completely, or name an exact version (npm install "+laneredact.Text(name)+"@<version>)")
		}
		if res.Downgrade {
			return lane.Refuse(host.Policy,
				fmt.Sprintf("%s points to %s@%s (inside the %d-day cooldown, installable on %s); the newest version outside the cooldown is %s@%s, which is older than the project's current %s@%s",
					laneredact.Text(spec), laneredact.Text(name), laneredact.Text(res.TagVersion), r.Policy.CooldownDays, res.TagInstallable,
					laneredact.Text(name), laneredact.Text(res.Version), laneredact.Text(name), laneredact.Text(res.Has)),
				fmt.Sprintf("keep %s@%s, retry on or after %s, or run `npm install %s@%s` at an operator terminal",
					laneredact.Text(name), laneredact.Text(res.Has), res.TagInstallable, laneredact.Text(name), laneredact.Text(res.TagVersion)))
		}
		if res.Version == "" {
			next := fmt.Sprintf("%s@%s is the first that will, on %s", laneredact.Text(name), laneredact.Text(res.NextVersion), res.NextInstallable)
			return lane.Refuse(host.Policy,
				fmt.Sprintf("no version of %s passes the %d-day cooldown (%s@latest is %s@%s, published %s; %s)",
					laneredact.Text(name), r.Policy.CooldownDays, laneredact.Text(name), laneredact.Text(name), laneredact.Text(res.TagVersion),
					res.TagPublished.UTC().Format(time.RFC3339Nano), next),
				fmt.Sprintf("retry on or after %s, or run `npm install %s@%s` at an operator terminal",
					res.NextInstallable, laneredact.Text(name), laneredact.Text(res.TagVersion)))
		}
		items = append(items, resolved{index: i, orig: spec, name: name, result: res, hasTime: !res.Published.IsZero()})
	}

	source := reader.Source(projectlane.DefaultRegistryHost)
	for _, item := range items {
		pinned := item.name + "@" + item.result.Version
		c.origSpecs = append(c.origSpecs, item.orig)
		c.specs[item.index] = pinned
		if item.index < len(c.specPos) {
			c.projected[c.specPos[item.index]] = pinned
		}
		r.Plan.Roots = append(r.Plan.Roots, projectlane.NamedRoot{Name: item.name, Version: item.result.Version})
		if reader.Cache != nil && item.hasTime && !item.result.Bounded {
			reader.Cache.Put(source, item.name, item.result.Version, item.result.Published)
		}
		c.sayLatest(r, item.name, item.result)
	}
	return nil
}

func (c *command) sayLatest(r *lane.Run, name string, res projectlane.LatestResult) {
	safeName, ver, tag := laneredact.Text(name), laneredact.Text(res.Version), laneredact.Text(res.TagVersion)
	switch {
	case res.Translated:
		r.Say("translated %s@latest -> %s@%s (latest %s published %s is inside the %d-day cooldown, installable on %s; chosen %s published %s, %d days old)",
			safeName, safeName, ver, tag, res.TagPublished.UTC().Format("2006-01-02"), r.Policy.CooldownDays, res.TagInstallable,
			ver, res.Published.UTC().Format("2006-01-02"), res.AgeDays)
	case r.Policy.CooldownDays == 0:
		r.Say("resolved %s@latest -> %s@%s (cooldown: off)", safeName, safeName, ver)
	default:
		r.Say("resolved %s@latest -> %s@%s (published %s, %d days old)", safeName, safeName, ver, res.Published.UTC().Format("2006-01-02"), res.AgeDays)
	}
}

// baselineVersions maps each public package name already present in the
// baseline lockfile to its highest version there.
func (c *command) baselineVersions(r *lane.Run, eco projectlane.Ecosystem) (map[string]string, *lane.Stop) {
	has := map[string]string{}
	base := r.Baseline()
	if base.File == "" {
		return has, nil
	}
	hosts, stop := r.Hosts()
	if stop != nil {
		return nil, stop
	}
	graph, err := projectlane.LoadGraphAnyVersion(base.File, hosts)
	if err != nil {
		return nil, base.Refuse("the "+base.Kind+" baseline lockfile cannot be read, so what the command introduces cannot be told", "repair the lockfile and retry")
	}
	for _, o := range graph.Occurrences {
		if o.Kind != projectlane.KindRegistry || !o.Public || !eco.ValidVersion(o.Version) {
			continue
		}
		if cur, ok := has[o.Name]; !ok || eco.Compare(o.Version, cur) > 0 {
			has[o.Name] = o.Version
		}
	}
	return has, nil
}
