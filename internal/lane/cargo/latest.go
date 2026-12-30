//go:build linux

package cargo

import (
	"context"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/tomlread"
)

var (
	cargoLatestFormat = lane.LatestFormat{Command: "cargo add", Sep: "@=", Manifest: "Cargo.toml"}
	crateNamePattern  = regexp.MustCompile(`\A[A-Za-z][A-Za-z0-9_-]*\z`)
)

// addSpecIndices returns the positional crate indices in c.line.after for
// `cargo add`, skipping flags and their values (so `-p <member>` is never
// mistaken for a crate argument).
func addSpecIndices(args []string) []int {
	var idx []int
	for i := 0; i < len(args); {
		word := args[i]
		if word == "--" {
			for j := i + 1; j < len(args); j++ {
				idx = append(idx, j)
			}
			return idx
		}
		if strings.HasPrefix(word, "-") && word != "-" {
			i = (&line{}).option(args, i)
			continue
		}
		idx = append(idx, i)
		i++
	}
	return idx
}

func cargoLatestSpec(word string) (name string, explicitLatest, ok bool) {
	if strings.ContainsAny(word, ":/") {
		return "", false, false
	}
	if base, cut := strings.CutSuffix(word, "@latest"); cut {
		if crateNamePattern.MatchString(base) {
			return base, true, true
		}
		return "", false, false
	}
	if !strings.Contains(word, "@") && crateNamePattern.MatchString(word) {
		return word, false, true
	}
	return "", false, false
}

// usesCustomDefaultRegistry reports whether cargo configuration replaces
// crates.io or changes registry.default away from crates-io.
func (c *command) usesCustomDefaultRegistry() bool {
	if def := c.gate.Host.Caller.Get("CARGO_REGISTRY_DEFAULT"); def != "" && def != "crates-io" {
		return true
	}
	if c.replacedSource || c.customDefault {
		return true
	}
	raw, err := os.ReadFile(configIn(ownConfig(c.gate)))
	if err != nil {
		return false
	}
	doc, err := tomlread.Parse(raw)
	if err != nil {
		return false
	}
	if def := doc.Table("registry").Text("default"); def != "" && def != "crates-io" {
		return true
	}
	if doc.Table("source").Table("crates-io").Text("replace-with") != "" {
		return true
	}
	return false
}

func normCrateName(name string) string {
	return strings.ReplaceAll(strings.ToLower(name), "_", "-")
}

// manifestHasCrate reports whether doc already declares a dependency on name
// in any dependency table (including workspace.dependencies, target.*.dependencies,
// and renamed `alias = { package = "..." }` entries).
func manifestHasCrate(doc tomlread.Table, name string) bool {
	want := normCrateName(name)
	var checkTable func(t tomlread.Table) bool
	checkTable = func(t tomlread.Table) bool {
		for key, val := range t {
			if normCrateName(key) == want {
				return true
			}
			if entry, ok := val.(tomlread.Table); ok {
				if pkg := entry.Text("package"); pkg != "" && normCrateName(pkg) == want {
					return true
				}
			}
		}
		return false
	}
	for _, section := range []string{"dependencies", "dev-dependencies", "build-dependencies"} {
		if checkTable(doc.Table(section)) {
			return true
		}
	}
	if ws := doc.Table("workspace"); ws != nil && checkTable(ws.Table("dependencies")) {
		return true
	}
	for _, val := range doc.Table("target") {
		if cfg, ok := val.(tomlread.Table); ok {
			for _, section := range []string{"dependencies", "dev-dependencies", "build-dependencies"} {
				if checkTable(cfg.Table(section)) {
					return true
				}
			}
		}
	}
	return false
}

// hasManifestConstraint reports whether any Cargo.toml in the project already
// declares a requirement for name, so a bare `cargo add` fallback will not
// silently overwrite an existing manifest constraint with an exact pin.
func (c *command) hasManifestConstraint(name string) bool {
	if c.project == nil {
		return false
	}
	for _, raw := range c.project.manifests {
		doc, err := tomlread.Parse(raw)
		if err != nil {
			continue
		}
		if manifestHasCrate(doc, name) {
			return true
		}
	}
	return false
}

func (c *command) baselineVersion(eco projectlane.Ecosystem, name string) string {
	if c.known == nil {
		return ""
	}
	best := ""
	for _, found := range c.known.crates {
		if found.public && found.name == name && eco.ValidVersion(found.version) {
			if best == "" || eco.Compare(found.version, best) > 0 {
				best = found.version
			}
		}
	}
	return best
}

// translateLatest rewrites explicit `<crate>@latest` arguments (always, since
// Cargo does not accept `@latest`) and bare `<crate>` arguments on `cargo add`
// (when the newest release is inside install.cooldown_days) to exact
// `<crate>@=<version>` pins outside the cooldown. Bare arguments whose newest
// release is already outside the cooldown stay untouched so Cargo.toml keeps
// Cargo's idiomatic caret requirement.
func (c *command) translateLatest(r *lane.Run) *lane.Stop {
	if c.line.verb != "add" || c.line.path != "" || c.line.git != "" || c.line.registry != "" || c.line.offline {
		return nil
	}
	if c.usesCustomDefaultRegistry() {
		return nil
	}
	view, stop := r.Private()
	if stop != nil {
		return stop
	}

	type target struct {
		pos      int
		orig     string
		name     string
		explicit bool
	}
	var candidates []target
	for _, pos := range addSpecIndices(c.line.after) {
		word := c.line.after[pos]
		name, explicit, ok := cargoLatestSpec(word)
		if !ok {
			continue
		}
		if !explicit && (r.Policy.CooldownDays == 0 || c.hasManifestConstraint(name)) {
			continue
		}
		if view.Match(ecosystem, name).Lane != "none" || view.Match(ecosystem, strings.ToLower(name)).Lane != "none" {
			continue
		}
		candidates = append(candidates, target{pos: pos, orig: word, name: name, explicit: explicit})
	}
	if len(candidates) == 0 {
		return nil
	}
	if stop := lane.LatestSeamMissing(cargoLatestFormat); stop != nil {
		return stop
	}

	eco, _ := projectlane.EcosystemOf(ecosystem)
	ctx, cancel := context.WithTimeout(r.Context(), lane.LatestLimit)
	defer cancel()
	reader := r.RegistryReader()
	reader.Registry = index(nil)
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
				return lane.LatestMissingStop(cargoLatestFormat, cand.orig, cand.name, failure)
			}
			has := c.baselineVersion(eco, cand.name)
			res = projectlane.TranslateLatestOptions(doc, eco, now, r.Policy.CooldownDays, has, projectlane.LatestOptions{Untagged: true})
			fetched[cand.name] = res
		}
		if res.Missing != "" {
			return lane.LatestMissingStop(cargoLatestFormat, cand.orig, cand.name, res.Missing)
		}
		if res.Downgrade {
			return lane.LatestDowngradeStop(cargoLatestFormat, cand.orig, cand.name, res, r.Policy.CooldownDays, 0)
		}
		if res.Version == "" {
			return lane.LatestNonePassStop(cargoLatestFormat, cand.orig, cand.name, res, r.Policy.CooldownDays, 0)
		}
		items = append(items, resolved{target: cand, result: res})
	}

	for _, item := range items {
		lane.CacheLatest(reader, registryHost, item.name, item.result)
		if !item.explicit && !item.result.Translated {
			continue
		}
		pinned := cargoLatestFormat.Pin(item.name, item.result.Version)
		c.origNamed = append(c.origNamed, item.orig)
		c.line.after[item.pos] = pinned
		for i, w := range c.line.named {
			if w == item.orig {
				c.line.named[i] = pinned
				break
			}
		}
		lane.SayLatest(r, cargoLatestFormat, item.orig, item.name, item.result, 0)
	}
	return nil
}
