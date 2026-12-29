//go:build linux

package composer

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/projectlane"
)

var composerLatestFormat = lane.LatestFormat{Command: "composer require", Sep: ":", Manifest: "composer.json"}

func packagistDisabled(doc object) bool {
	check := func(value any) bool {
		raw, _ := value.(map[string]any)
		if raw == nil {
			return false
		}
		return raw["packagist.org"] == false || raw["packagist"] == false
	}
	switch list := doc["repositories"].(type) {
	case []any:
		return slices.ContainsFunc(list, check)
	case map[string]any:
		for key, value := range list {
			if (key == "packagist.org" || key == "packagist") && value == false {
				return true
			}
			if check(value) {
				return true
			}
		}
	}
	return false
}

// translateLatest rewrites explicit `vendor/pkg:latest` / `vendor/pkg@latest`
// (always, since Packagist has no `latest` version) and bare `vendor/pkg`
// arguments on `composer require` (when the newest release is inside
// install.cooldown_days) to exact `vendor/pkg:<version>` pins outside the
// cooldown. Bare arguments whose newest release is already outside the
// cooldown stay untouched so composer.json keeps Composer's idiomatic caret.
func (c *command) translateLatest(r *lane.Run) *lane.Stop {
	if c.line.verb != "require" || c.hasOtherRepos || c.packagistDisabled {
		return nil
	}
	view, stop := r.Private()
	if stop != nil {
		return stop
	}

	type target struct {
		index    int
		twoWord  bool // true when operands[index]="vendor/pkg", operands[index+1]="latest"
		orig     string
		name     string
		explicit bool
	}

	existing := c.own.requires()
	var candidates []target
	for i := 0; i < len(c.line.operands); i++ {
		word := c.line.operands[i]
		if m := pair.FindStringSubmatch(word); m != nil {
			name, constraint := strings.ToLower(m[1]), strings.TrimSpace(m[2])
			if strings.Contains(name, "/") && strings.EqualFold(constraint, "latest") && !registered(view, name) {
				candidates = append(candidates, target{index: i, orig: word, name: name, explicit: true})
			}
			continue
		}
		if base, cut := strings.CutSuffix(word, "@latest"); cut {
			name := strings.ToLower(base)
			if strings.Contains(name, "/") && !registered(view, name) {
				candidates = append(candidates, target{index: i, orig: word, name: name, explicit: true})
			}
			continue
		}
		name := strings.ToLower(word)
		if i+1 < len(c.line.operands) && !strings.Contains(c.line.operands[i+1], "/") {
			next := c.line.operands[i+1]
			if strings.Contains(name, "/") && strings.EqualFold(next, "latest") && !registered(view, name) {
				candidates = append(candidates, target{index: i, twoWord: true, orig: word + ":" + next, name: name, explicit: true})
			}
			i++
			continue
		}
		if !strings.Contains(name, "/") || r.Policy.CooldownDays == 0 || registered(view, name) || slices.Contains(existing, name) {
			continue
		}
		candidates = append(candidates, target{index: i, orig: word, name: name, explicit: false})
	}
	if len(candidates) == 0 {
		return nil
	}
	if stop := lane.LatestSeamMissing(composerLatestFormat); stop != nil {
		return stop
	}

	eco, _ := projectlane.EcosystemOf(ecosystem)
	beforeLock := c.states(r).before

	ctx, cancel := context.WithTimeout(r.Context(), lane.LatestLimit)
	defer cancel()
	reader := r.RegistryReader()
	reader.Registry = packagist(nil)
	now := time.Now().UTC()
	fetched := map[string]projectlane.LatestResult{}

	type resolved struct {
		target
		result projectlane.LatestResult
	}
	var items []resolved

	for _, cand := range candidates {
		res, seen := fetched[cand.name]
		if !seen {
			doc, failure := reader.Every(ctx, cand.name, registryHost)
			r.Checkpoint()
			if failure != "" {
				return lane.LatestMissingStop(composerLatestFormat, cand.orig, cand.name, failure)
			}
			has := ""
			if prev, ok := beforeLock.find(cand.name); ok && prev.packagist && !prev.local() {
				has = prev.version
			}
			res = projectlane.TranslateLatestOptions(doc, eco, now, r.Policy.CooldownDays, has, projectlane.LatestOptions{Untagged: true})
			fetched[cand.name] = res
		}
		if res.Missing != "" {
			return lane.LatestMissingStop(composerLatestFormat, cand.orig, cand.name, res.Missing)
		}
		if res.Downgrade {
			return lane.LatestDowngradeStop(composerLatestFormat, cand.orig, cand.name, res, r.Policy.CooldownDays, 0)
		}
		if res.Version == "" {
			return lane.LatestNonePassStop(composerLatestFormat, cand.orig, cand.name, res, r.Policy.CooldownDays, 0)
		}
		items = append(items, resolved{target: cand, result: res})
	}

	mutated := false
	for _, item := range items {
		lane.CacheLatest(reader, registryHost, item.name, item.result)
		if !item.explicit && !item.result.Translated {
			continue
		}
		if !mutated {
			c.origOperands = slices.Clone(c.line.operands)
			mutated = true
		}
		if item.twoWord {
			c.line.operands[item.index+1] = item.result.Version
		} else {
			c.line.operands[item.index] = composerLatestFormat.Pin(item.name, item.result.Version)
		}
		lane.SayLatest(r, composerLatestFormat, item.orig, item.name, item.result, 0)
	}
	return nil
}
