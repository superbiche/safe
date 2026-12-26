//go:build linux

package npm

import (
	"context"
	"os"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
)

var npmLatestFormat = lane.LatestFormat{Command: "npm install", Sep: "@"}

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
	if stop := lane.LatestSeamMissing(npmLatestFormat); stop != nil {
		return stop
	}

	eco, _ := projectlane.EcosystemOf("npm")
	baselineGraph, stop := c.baselineGraph(r)
	if stop != nil {
		return stop
	}

	type resolved struct {
		index  int
		orig   string
		name   string
		result projectlane.LatestResult
	}

	ctx, cancel := context.WithTimeout(r.Context(), lane.LatestLimit)
	defer cancel()
	reader := r.RegistryReader()
	now := time.Now().UTC()
	fetched := map[string]projectlane.LatestResult{}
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
		res, seen := fetched[name]
		if !seen {
			doc, failure := reader.Every(ctx, name, projectlane.DefaultRegistryHost)
			r.Checkpoint()
			if failure != "" {
				return lane.LatestMissingStop(npmLatestFormat, spec, name, failure)
			}
			has := baselineGraph.BaselineVersion(eco, c.targets, name)
			res = projectlane.TranslateLatest(doc, eco, now, r.Policy.CooldownDays, has)
			fetched[name] = res
		}
		if res.Missing != "" {
			return lane.LatestMissingStop(npmLatestFormat, spec, name, res.Missing)
		}
		if res.Downgrade {
			return lane.LatestDowngradeStop(npmLatestFormat, spec, name, res, r.Policy.CooldownDays, 0)
		}
		if res.Version == "" {
			return lane.LatestNonePassStop(npmLatestFormat, spec, name, res, r.Policy.CooldownDays, 0)
		}
		items = append(items, resolved{index: i, orig: spec, name: name, result: res})
	}

	for _, item := range items {
		pinned := npmLatestFormat.Pin(item.name, item.result.Version)
		c.origSpecs = append(c.origSpecs, item.orig)
		c.specs[item.index] = pinned
		if item.index < len(c.specPos) {
			c.projected[c.specPos[item.index]] = pinned
		}
		r.Plan.Roots = append(r.Plan.Roots, projectlane.NamedRoot{Name: item.name, Version: item.result.Version})
		lane.CacheLatest(reader, projectlane.DefaultRegistryHost, item.name, item.result)
		lane.SayLatest(r, npmLatestFormat, item.orig, item.name, item.result, 0)
	}
	return nil
}

// baselineGraph loads the baseline lockfile graph when one exists.
func (c *command) baselineGraph(r *lane.Run) (projectlane.Graph, *lane.Stop) {
	base := r.Baseline()
	if base.File == "" {
		return projectlane.Graph{}, nil
	}
	hosts, stop := r.Hosts()
	if stop != nil {
		return projectlane.Graph{}, stop
	}
	graph, err := projectlane.LoadGraphAnyVersion(base.File, hosts)
	if err != nil {
		return projectlane.Graph{}, base.Refuse("the "+base.Kind+" baseline lockfile cannot be read, so what the command introduces cannot be told", "repair the lockfile and retry")
	}
	return graph, nil
}
