//go:build linux

package golang

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/releases"
)

var goLatestFormat = lane.LatestFormat{Command: "go get", Sep: "@"}

// proxyLatest reads a module proxy's `/@latest` endpoint (a single JSON
// object with Version and Time).
var proxyLatest = releases.Registry{
	Nameless: true,
	Path:     func(name, _ string) string { return "/" + escape(name) + "/@latest" },
	ListPath: func(name string) string { return "/" + escape(name) + "/@latest" },
	List: func(r io.Reader) (releases.Document, error) {
		doc := releases.Document{Times: map[string]string{}, Listed: map[string]bool{}, DistTags: map[string]string{}}
		raw, err := io.ReadAll(r)
		if err != nil {
			return doc, err
		}
		var info struct{ Version, Time string }
		if json.Unmarshal(raw, &info) != nil || info.Version == "" {
			return doc, errors.New("not a valid @latest record")
		}
		doc.DistTags["latest"] = info.Version
		doc.Listed[info.Version] = true
		if info.Time != "" {
			doc.Times[info.Version] = info.Time
		}
		return doc, nil
	},
}

// positionalAfterIndices returns the indices in c.line.after of positional
// arguments (skipping flags and their values), matching line.flags().
func positionalAfterIndices(args []string) []int {
	var idx []int
	for i := 0; i < len(args); i++ {
		word := args[i]
		if word == "--" {
			for j := i + 1; j < len(args); j++ {
				idx = append(idx, j)
			}
			return idx
		}
		if len(word) < 2 || word[0] != '-' {
			for j := i; j < len(args); j++ {
				idx = append(idx, j)
			}
			return idx
		}
		name, _, attached, ok := flagParts(word)
		if !ok {
			continue
		}
		if name == "-args" {
			return idx
		}
		if !attached && slices.Contains(valueFlags, name) && i+1 < len(args) {
			i++
		}
	}
	return idx
}

func goLatestTarget(word string) (string, bool) {
	if isLocal(word) || !strings.HasSuffix(word, "@latest") {
		return "", false
	}
	target := strings.TrimSuffix(word, "@latest")
	if target == "" || target == "all" || target == "std" || target == "cmd" || strings.HasSuffix(target, "/...") {
		return "", false
	}
	first, _, _ := strings.Cut(target, "/")
	if !strings.Contains(first, ".") {
		return "", false
	}
	return target, true
}

func (c *command) isPublicLatestModule(modPath string) bool {
	if c.env.GOPROXY == "off" || c.env.GOPROXY == "direct" {
		return false
	}
	if c.view != nil && c.view.Match(ecosystem, modPath).Lane != "none" {
		return false
	}
	if origin, unlisted := c.origin(modPath); origin != publicOrigin || unlisted {
		return false
	}
	for _, patterns := range []string{
		c.operator.GOPRIVATE, c.operator.GONOPROXY, c.operator.GONOSUMDB,
		c.env.GOPRIVATE, c.env.GONOPROXY, c.env.GONOSUMDB,
	} {
		if privtrust.MatchPrefixPatterns(patterns, modPath) {
			return false
		}
	}
	return true
}

func (c *command) baselineVersions(r *lane.Run) map[string]string {
	versions := map[string]string{}
	base := r.Baseline()
	if base.File == "" {
		return versions
	}
	raw, err := lane.ReadFile(base.File)
	if err != nil {
		return versions
	}
	d, err := readDocument(raw)
	if err != nil {
		return versions
	}
	known, err := d.read()
	if err != nil {
		return versions
	}
	eco, _ := projectlane.EcosystemOf(ecosystem)
	for _, f := range known.modules {
		if cur := versions[f.path]; cur == "" || (eco.ValidVersion(f.version) && eco.Compare(f.version, cur) > 0) {
			versions[f.path] = f.version
		}
	}
	return versions
}

// translateLatest rewrites explicit public `<module>@latest` arguments on
// `go get` to the newest exact version outside install.cooldown_days before
// `go get` resolves the projection.
func (c *command) translateLatest(r *lane.Run) *lane.Stop {
	if c.line.verb != "get" {
		return nil
	}
	positions := positionalAfterIndices(c.line.after)
	var candidates []int
	for _, pos := range positions {
		target, ok := goLatestTarget(c.line.after[pos])
		if !ok {
			continue
		}
		if !c.isPublicLatestModule(target) {
			continue
		}
		candidates = append(candidates, pos)
	}
	if len(candidates) == 0 {
		return nil
	}
	if stop := lane.LatestSeamMissing(goLatestFormat); stop != nil {
		return stop
	}

	eco, _ := projectlane.EcosystemOf(ecosystem)
	baseline := c.baselineVersions(r)

	ctx, cancel := context.WithTimeout(r.Context(), lane.LatestLimit)
	defer cancel()
	reader := r.RegistryReader()
	latestCopy := *reader
	latestCopy.Registry = proxyLatest
	latestReader := &latestCopy
	now := time.Now().UTC()

	type resolved struct {
		pos     int
		orig    string
		target  string
		modRoot string
		result  projectlane.LatestResult
	}
	type cacheEntry struct {
		modRoot string
		result  projectlane.LatestResult
	}
	fetched := map[string]cacheEntry{}
	var items []resolved

	for _, pos := range candidates {
		orig := c.line.after[pos]
		target, _ := goLatestTarget(orig)
		entry, seen := fetched[target]
		if !seen {
			modRoot, res, failure := c.resolveGoLatest(ctx, r, reader, latestReader, eco, now, baseline, target)
			if failure != "" {
				return lane.LatestMissingStop(goLatestFormat, orig, target, failure)
			}
			entry = cacheEntry{modRoot: modRoot, result: res}
			fetched[target] = entry
		}
		res := entry.result
		if res.Missing != "" {
			return lane.LatestMissingStop(goLatestFormat, orig, entry.modRoot, res.Missing)
		}
		if res.Downgrade {
			return lane.LatestDowngradeStop(goLatestFormat, orig, entry.modRoot, res, r.Policy.CooldownDays, 0)
		}
		if res.Version == "" {
			return lane.LatestNonePassStop(goLatestFormat, orig, entry.modRoot, res, r.Policy.CooldownDays, 0)
		}
		items = append(items, resolved{pos: pos, orig: orig, target: target, modRoot: entry.modRoot, result: res})
	}

	for _, item := range items {
		pinned := goLatestFormat.Pin(item.target, item.result.Version)
		c.origNamed = append(c.origNamed, item.orig)
		c.line.after[item.pos] = pinned
		for i, w := range c.line.named {
			if w == item.orig {
				c.line.named[i] = pinned
				break
			}
		}
		lane.CacheLatest(reader, registryHost, item.modRoot, item.result)
		lane.SayLatest(r, goLatestFormat, item.orig, item.target, item.result, 0)
	}
	return nil
}

// resolveGoLatest finds the module root for target on the Go module proxy (walking
// parent prefixes on HTTP 404 to support subpackages like host/org/repo/pkg@latest),
// uses /@latest when available to anchor retracted/pseudo-version modules, and lazily
// reads `.info` publish times in descending version order.
func (c *command) resolveGoLatest(ctx context.Context, r *lane.Run, reader, latestReader *releases.Reader, eco projectlane.Ecosystem, now time.Time, baseline map[string]string, target string) (string, projectlane.LatestResult, string) {
	prefix := target
	var lastFailure string
	for {
		if !c.isPublicLatestModule(prefix) {
			break
		}
		// Try /@latest first: when the latest release already satisfies the
		// cooldown, one small JSON request suffices without reading /@v/list.
		latestDoc, latestFail := latestReader.Every(ctx, prefix, registryHost)
		r.Checkpoint()
		hasLatest := latestFail == "" && latestDoc.DistTags["latest"] != ""
		if !hasLatest && latestFail != "the registry answered HTTP 404" && latestFail != "" {
			return prefix, projectlane.LatestResult{}, latestFail
		}
		if hasLatest {
			quick := projectlane.TranslateLatestOptions(latestDoc, eco, now, r.Policy.CooldownDays, baseline[prefix], projectlane.LatestOptions{})
			if quick.Missing == "" && quick.Version != "" && !quick.Translated {
				return prefix, quick, ""
			}
		}

		listDoc, listFail := reader.Every(ctx, prefix, registryHost)
		r.Checkpoint()
		if listFail != "" {
			if listFail == "the registry answered HTTP 404" {
				lastFailure = listFail
				if hasLatest {
					// Pseudo-version-only module: /@latest answered, /@v/list 404ed.
					res := projectlane.TranslateLatestOptions(latestDoc, eco, now, r.Policy.CooldownDays, baseline[prefix], projectlane.LatestOptions{})
					return prefix, res, ""
				}
				parent := path.Dir(prefix)
				if parent == "." || parent == "/" || !strings.Contains(parent, "/") {
					break
				}
				prefix = parent
				continue
			}
			return prefix, projectlane.LatestResult{}, listFail
		}

		if listDoc.Times == nil {
			listDoc.Times = map[string]string{}
		}
		if listDoc.Listed == nil {
			listDoc.Listed = map[string]bool{}
		}
		if listDoc.DistTags == nil {
			listDoc.DistTags = map[string]string{}
		}
		opts := projectlane.LatestOptions{
			Untagged: !hasLatest,
			FetchTime: func(v string) (time.Time, bool, string) {
				results := reader.Read(ctx, []releases.Query{{Name: prefix, Version: v, Host: registryHost}})
				r.Checkpoint()
				if len(results) == 0 {
					return time.Time{}, false, "no publish time read"
				}
				res := results[0]
				if !res.OK {
					return time.Time{}, false, res.Failure
				}
				return res.Published, res.Bounded, ""
			},
		}
		if hasLatest {
			tagVer := latestDoc.DistTags["latest"]
			listDoc.DistTags["latest"] = tagVer
			listDoc.Listed[tagVer] = true
			if t := latestDoc.Times[tagVer]; t != "" {
				listDoc.Times[tagVer] = t
			}
		}
		listDoc.Name = prefix
		res := projectlane.TranslateLatestOptions(listDoc, eco, now, r.Policy.CooldownDays, baseline[prefix], opts)
		return prefix, res, ""
	}
	if lastFailure == "" {
		lastFailure = "the registry answered HTTP 404"
	}
	return target, projectlane.LatestResult{}, lastFailure
}
