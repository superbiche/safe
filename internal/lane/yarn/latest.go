//go:build linux

package yarn

import (
	"context"
	"encoding/json"
	"path"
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
	return lane.LatestFormat{Command: "yarn " + verb, Sep: "@"}
}

func (c *command) hasLatest() bool {
	if c.line.verb != "add" && c.line.verb != "up" {
		return false
	}
	for _, word := range c.line.operands {
		if _, ok := projectlane.LatestArg(word); ok {
			return true
		}
	}
	return false
}

// isPublicRegistry reports whether name resolves through the canonical public
// npm/Yarn registry (never a registered private registry or custom mirror).
func (c *command) isPublicRegistry(name string) bool {
	reg := c.from.Default
	if strings.HasPrefix(name, "@") {
		if scope, _, ok := strings.Cut(name, "/"); ok {
			if scoped, found := c.from.Scoped[scope]; found && scoped != "" {
				reg = scoped
			}
		}
	}
	return server(reg) == publicServer
}

// baselineVersion finds the highest version of name already locked in the
// baseline yarn.lock when the target workspace's package.json directly lists
// name. This scopes downgrade detection to the targeted manifest(s).
func (c *command) baselineVersion(r *lane.Run, eco projectlane.Ecosystem, name string) string {
	base := r.Baseline()
	if base.File == "" {
		return ""
	}
	targets := []string{c.within}
	if c.line.member != "" {
		for _, m := range c.members {
			if m.name == c.line.member {
				targets = []string{m.dir}
				break
			}
		}
	} else if c.line.verb == "up" {
		targets = append([]string{""}, c.dirs()...)
	}
	direct := false
	for _, dir := range targets {
		var m manifest
		if json.Unmarshal(c.read(path.Join(dir, "package.json")), &m) != nil {
			continue
		}
		if m.Dependencies[name] != "" || m.DevDependencies[name] != "" || m.OptionalDependencies[name] != "" {
			direct = true
			break
		}
	}
	if !direct {
		return ""
	}
	raw, err := lane.ReadFile(base.File)
	if err != nil {
		return ""
	}
	lock, err := readLockfile(raw)
	if err != nil {
		return ""
	}
	best := ""
	for _, e := range lock.entries {
		if e.name != name {
			continue
		}
		if _, _, ok := e.registry(); !ok || !eco.ValidVersion(e.version) {
			continue
		}
		if best == "" || eco.Compare(e.version, best) > 0 {
			best = e.version
		}
	}
	return best
}

// translateLatest rewrites explicit public `<name>@latest` operands to the
// newest exact version <= dist-tags.latest outside the effective release-age
// window before Yarn resolves the projection.
func (c *command) translateLatest(r *lane.Run) *lane.Stop {
	if !c.hasLatest() {
		return nil
	}
	view, stop := r.Private()
	if stop != nil {
		return stop
	}

	var candidates []int
	for i, word := range c.line.operands {
		name, ok := projectlane.LatestArg(word)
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
	minAge := time.Duration(minutes(c.known["npmMinimalAgeGate"].text())) * time.Minute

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
		word := c.line.operands[i]
		name, _ := projectlane.LatestArg(word)
		res, seen := fetched[name]
		if !seen {
			doc, failure := reader.Every(ctx, name, projectlane.DefaultRegistryHost)
			r.Checkpoint()
			if failure != "" {
				return lane.LatestMissingStop(format, word, name, failure)
			}
			has := c.baselineVersion(r, eco, name)
			res = projectlane.TranslateLatestOptions(doc, eco, now, r.Policy.CooldownDays, has, projectlane.LatestOptions{MinAge: minAge})
			fetched[name] = res
		}
		if res.Missing != "" {
			return lane.LatestMissingStop(format, word, name, res.Missing)
		}
		if res.Downgrade {
			return lane.LatestDowngradeStop(format, word, name, res, r.Policy.CooldownDays, minAge)
		}
		if res.Version == "" {
			return lane.LatestNonePassStop(format, word, name, res, r.Policy.CooldownDays, minAge)
		}
		items = append(items, resolved{index: i, orig: word, name: name, result: res})
	}

	for _, item := range items {
		pinned := format.Pin(item.name, item.result.Version)
		c.origOperands = append(c.origOperands, item.orig)
		c.line.operands[item.index] = pinned
		if !c.own {
			c.let(item.name)
		}
		lane.CacheLatest(reader, projectlane.DefaultRegistryHost, item.name, item.result)
		lane.SayLatest(r, format, item.orig, item.name, item.result, minAge)
	}
	if !c.own && len(items) > 0 {
		if stop := c.window(r); stop != nil {
			return stop
		}
	}
	return nil
}
