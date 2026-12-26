//go:build linux

package bun

import (
	"context"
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
	return lane.LatestFormat{Command: "bun " + verb, Sep: "@"}
}

func (c *command) hasLatest() bool {
	if c.line.verb != "add" && c.line.verb != "update" {
		return false
	}
	for _, arg := range c.line.specs {
		if _, ok := projectlane.LatestArg(arg); ok {
			return true
		}
	}
	return false
}

func (c *command) isPublicRegistry(name string) bool {
	rc := projectlane.RegistriesConfig{
		SchemaVersion: projectlane.RegistriesSchema,
		Registry:      c.from.Default,
		Scoped:        map[string]string{},
	}
	for scope, reg := range c.from.Scoped {
		rc.Scoped[scope+":registry"] = reg
	}
	isPublic, _ := projectlane.IsCanonicalPublicRegistry(rc, name)
	return isPublic
}

// translateLatest rewrites explicit public `<name>@latest` arguments to the
// newest exact version <= dist-tags.latest outside the effective release-age
// window before Bun resolves the projection. Bare package names are left to
// Bun so package.json keeps Bun's default caret range.
func (c *command) translateLatest(r *lane.Run) *lane.Stop {
	if !c.hasLatest() {
		return nil
	}
	view, stop := r.Private()
	if stop != nil {
		return stop
	}

	var candidates []int
	for i, arg := range c.line.specs {
		name, ok := projectlane.LatestArg(arg)
		if !ok {
			continue
		}
		if view.Match("npm", name).Lane != "none" || view.Match("npm", strings.ToLower(name)).Lane != "none" {
			continue
		}
		if !c.isPublicRegistry(name) {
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

	windowSec := c.settings.window
	if c.line.window >= 0 {
		windowSec = c.line.window
	}
	minAge := time.Duration(windowSec) * time.Second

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
		name, _ := projectlane.LatestArg(arg)
		res, seen := fetched[name]
		if !seen {
			doc, failure := reader.Every(ctx, name, projectlane.DefaultRegistryHost)
			r.Checkpoint()
			if failure != "" {
				return lane.LatestMissingStop(format, arg, name, failure)
			}
			has := baselineGraph.BaselineVersion(eco, []string{c.within}, name)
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
