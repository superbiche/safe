//go:build linux

package pnpm

import (
	"context"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/projectlane"
)

func (c *command) latestFormat() lane.LatestFormat {
	verb := c.line.verb
	if verb == "" {
		verb = "add"
	}
	return lane.LatestFormat{Command: "pnpm " + verb, Sep: "@"}
}

func (c *command) hasLatest() bool {
	if c.line.verb != "add" && c.line.verb != "update" {
		return false
	}
	for _, arg := range c.line.specs {
		if _, ok := latestSpec(arg); ok {
			return true
		}
	}
	return false
}

// latestSpec matches an explicit `<name>@latest` (or `npm:<name>@latest`)
// package target. Bare package names are left to pnpm so package.json keeps
// pnpm's default caret range.
func latestSpec(arg string) (string, bool) {
	if name, ok := projectlane.LatestArg(arg); ok {
		return name, true
	}
	if rest, ok := strings.CutPrefix(arg, "npm:"); ok {
		return projectlane.LatestArg(rest)
	}
	return "", false
}

// translateLatest rewrites explicit public `<name>@latest` arguments to the
// newest exact version <= dist-tags.latest outside the effective release-age
// window before pnpm resolves the projection.
func (c *command) translateLatest(r *lane.Run) *lane.Stop {
	if !c.hasLatest() {
		return nil
	}
	view, stop := r.Private()
	if stop != nil {
		return stop
	}
	raw, err := os.ReadFile(r.Scratch + "/registries.json")
	if err != nil {
		return lane.Broken("pnpm's registry mapping cannot be read", "fix temporary storage and retry")
	}
	rc, err := projectlane.ReadRegistriesConfig(raw)
	if err != nil {
		return lane.Broken("pnpm's registry mapping cannot be decoded", "fix temporary storage and retry")
	}

	var candidates []int
	for i, arg := range c.line.specs {
		name, ok := latestSpec(arg)
		if !ok {
			continue
		}
		if view.Match("npm", name).Lane != "none" || view.Match("npm", strings.ToLower(name)).Lane != "none" {
			continue
		}
		if isPublic, _ := projectlane.IsCanonicalPublicRegistry(rc, name); !isPublic {
			continue
		}
		candidates = append(candidates, i)
	}
	if len(candidates) == 0 {
		return nil
	}

	format := c.latestFormat()
	if stop := lane.LatestSeamMissing(format); stop != nil {
		return stop
	}

	eco, _ := projectlane.EcosystemOf("npm")
	var baselineGraph projectlane.Graph
	if base := r.Baseline(); base.File != "" {
		hosts, stop := r.Hosts()
		if stop != nil {
			return stop
		}
		graph, err := c.Graph(r, base.File, hosts)
		if err != nil {
			return base.Refuse("the "+base.Kind+" baseline lockfile cannot be read"+cannotTell, "repair the lockfile and retry")
		}
		baselineGraph = graph
	}

	targets := []string{c.within}
	if slices.Contains(c.line.projected, "--workspace-root") {
		targets = []string{""}
	}
	minAge := time.Duration(c.window) * time.Minute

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

	for _, i := range candidates {
		arg := c.line.specs[i]
		name, _ := latestSpec(arg)
		res, seen := fetched[name]
		if !seen {
			doc, failure := reader.Every(ctx, name, projectlane.DefaultRegistryHost)
			r.Checkpoint()
			if failure != "" {
				return lane.LatestMissingStop(format, arg, name, failure)
			}
			has := baselineGraph.BaselineVersion(eco, targets, name)
			res = projectlane.TranslateLatestOptions(doc, eco, now, r.Policy.CooldownDays, has, projectlane.LatestOptions{MinAge: minAge})
			fetched[name] = res
		}
		if res.Missing != "" {
			return lane.LatestMissingStop(format, arg, name, res.Missing)
		}
		if res.Downgrade {
			return lane.LatestDowngradeStop(format, arg, name, res, r.Policy.CooldownDays, minAge)
		}
		if res.Version == "" {
			return lane.LatestNonePassStop(format, arg, name, res, r.Policy.CooldownDays, minAge)
		}
		items = append(items, resolved{index: i, orig: arg, name: name, result: res})
	}

	for _, item := range items {
		pinned := format.Pin(item.name, item.result.Version)
		c.origSpecs = append(c.origSpecs, item.orig)
		c.line.specs[item.index] = pinned
		lane.CacheLatest(reader, projectlane.DefaultRegistryHost, item.name, item.result)
		lane.SayLatest(r, format, item.orig, item.name, item.result, minAge)
	}
	return nil
}
