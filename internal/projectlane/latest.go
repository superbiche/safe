package projectlane

import (
	"cmp"
	"fmt"
	"slices"
	"time"

	"github.com/superbiche/safe/internal/releases"
)

// LatestOptions configures TranslateLatestOptions for registries with or
// without dist-tags, longer project-level age gates, or per-version lazy time
// fetches (such as Go's module proxy).
type LatestOptions struct {
	// Tag is the dist-tag to anchor at (default "latest"). Ignored when
	// Untagged is true and DistTags has no matching entry.
	Tag string
	// Untagged allows registries without dist-tags (such as Packagist or
	// crates.io sparse listings) to anchor at the highest valid non-prerelease,
	// non-withdrawn listed version (falling back to the highest non-withdrawn
	// prerelease only when no stable release exists).
	Untagged bool
	// MinAge overrides the cooldown window duration when larger than
	// cooldownDays * 24h (for example, a project's own minimumReleaseAge /
	// npmMinimalAgeGate). Zero uses cooldownDays * 24h.
	MinAge time.Duration
	// FetchTime reads a single version's publish time on demand when doc.Times
	// does not already hold it (for example, Go proxy `.info` records).
	// Returns (publishedUTC, bounded, failureGap).
	FetchTime func(version string) (time.Time, bool, string)
}

// LatestResult is the outcome of translating `<name>@latest` against one
// complete registry metadata document (internal/releases.Document).
type LatestResult struct {
	// TagVersion is the anchor version (dist-tags["latest"], or the highest
	// eligible release on untagged registries).
	TagVersion     string
	TagPublished   time.Time
	TagBounded     bool
	TagInstallable string

	// Version is the chosen exact version (equal to TagVersion when TagVersion
	// already satisfies the cooldown or cooldown is 0). Empty when no version passes.
	Version    string
	Published  time.Time
	Bounded    bool
	AgeDays    int
	Translated bool

	// NextVersion and NextInstallable name the earliest candidate (<= TagVersion)
	// that will leave the cooldown when no version passes now.
	NextVersion     string
	NextInstallable string

	// Downgrade is true when the project already holds a version Has newer than
	// the newest cooled-down candidate Version.
	Downgrade bool
	Has       string

	// Missing is non-empty when the registry metadata cannot establish the answer
	// (no dist-tags.latest, invalid/unlisted tag version, or unreadable publish time).
	Missing string
}

// TranslateLatest translates `<name>@latest` against an npm-style packument
// whose dist-tags["latest"] must be present.
func TranslateLatest(doc releases.Document, eco Ecosystem, now time.Time, cooldownDays int, has string) LatestResult {
	return TranslateLatestOptions(doc, eco, now, cooldownDays, has, LatestOptions{})
}

// TranslateLatestOptions translates `<name>@latest` (or an untagged registry's
// newest release) to the newest exact version `<= anchor` (by ecosystem version
// order, never publish date) that satisfies the cooldown window. Prereleases
// are excluded unless the anchor itself is a prerelease; deprecated/withdrawn
// versions are excluded when stepping back from a young anchor; a project
// version newer than the translated candidate is reported as Downgrade rather
// than silently downgrading.
func TranslateLatestOptions(doc releases.Document, eco Ecosystem, now time.Time, cooldownDays int, has string, opts LatestOptions) LatestResult {
	tag := cmp.Or(opts.Tag, "latest")
	tagVer := doc.DistTags[tag]
	if tagVer == "" && opts.Untagged {
		tagVer = highestListedAnchor(doc, eco)
		if tagVer == "" {
			return LatestResult{Missing: "the registry's answer lists no valid release"}
		}
	}
	if tagVer == "" {
		return LatestResult{Missing: "the registry's answer has no dist-tags." + tag}
	}
	if !eco.ValidVersion(tagVer) {
		return LatestResult{TagVersion: tagVer, Missing: "dist-tags." + tag + " (" + tagVer + ") is not a valid exact version"}
	}
	if !doc.Listed[tagVer] {
		return LatestResult{TagVersion: tagVer, Missing: "the registry's answer does not list dist-tags." + tag + " (" + tagVer + ")"}
	}

	window := time.Duration(max(0, cooldownDays)) * day
	if opts.MinAge > window {
		window = opts.MinAge
	}
	// Whole-day cooldowns use day-floor age (matching judgeCooldown); sub-day
	// project-level windows (minutes/seconds) compare directly against MinAge.
	oldEnough := func(pub time.Time) bool {
		if window <= 0 {
			return true
		}
		if opts.MinAge > time.Duration(max(0, cooldownDays))*day {
			return !now.Before(pub.Add(window))
		}
		return int(now.Sub(pub)/day) >= cooldownDays
	}
	readyAt := func(pub time.Time) time.Time {
		return pub.Add(window)
	}
	readyText := func(pub time.Time) string {
		at := readyAt(pub).UTC()
		if rounded := at.Truncate(time.Second); rounded.Before(at) {
			at = rounded.Add(time.Second)
		}
		return at.Format("2006-01-02T15:04:05Z")
	}

	reading := func(v string) (time.Time, bool, string) {
		if raw, own := doc.Times[v]; own {
			t, err := time.Parse(time.RFC3339, raw)
			if err != nil {
				return time.Time{}, false, "the registry's publish time for this version is not a date"
			}
			return t.UTC(), false, ""
		}
		if opts.FetchTime != nil {
			return opts.FetchTime(v)
		}
		if doc.Modified == "" {
			return time.Time{}, false, "the registry's answer lists this version without a time and carries no last-modified time"
		}
		t, err := time.Parse(time.RFC3339, doc.Modified)
		if err != nil {
			return time.Time{}, false, "the registry's last-modified time is not a date"
		}
		return t.UTC(), true, ""
	}

	if window <= 0 {
		res := LatestResult{TagVersion: tagVer, Version: tagVer}
		if pub, bounded, gap := reading(tagVer); gap == "" {
			res.TagPublished, res.TagBounded = pub, bounded
			res.Published, res.Bounded = pub, bounded
			res.AgeDays = max(0, int(now.Sub(pub)/day))
		}
		return res
	}

	tagPub, tagBounded, gap := reading(tagVer)
	if gap != "" {
		return LatestResult{TagVersion: tagVer, Missing: fmt.Sprintf("%s@%s: %s", doc.Name, tagVer, gap)}
	}
	tagAge := max(0, int(now.Sub(tagPub)/day))
	if oldEnough(tagPub) {
		return LatestResult{
			TagVersion:   tagVer,
			TagPublished: tagPub,
			TagBounded:   tagBounded,
			Version:      tagVer,
			Published:    tagPub,
			Bounded:      tagBounded,
			AgeDays:      tagAge,
		}
	}

	res := LatestResult{
		TagVersion:     tagVer,
		TagPublished:   tagPub,
		TagBounded:     tagBounded,
		TagInstallable: readyText(tagPub),
	}

	allowPre := eco.parts(tagVer).stage < 0
	var candidates []string
	for v := range doc.Listed {
		if v == tagVer || doc.Withdrawn[v] || !eco.ValidVersion(v) {
			continue
		}
		if eco.Compare(v, tagVer) >= 0 {
			continue
		}
		if !allowPre && eco.parts(v).stage < 0 {
			continue
		}
		candidates = append(candidates, v)
	}
	slices.SortFunc(candidates, func(a, b string) int { return eco.Compare(b, a) })

	var nextAt time.Time
	considerNext := func(v string, pub time.Time) {
		at := readyAt(pub)
		if res.NextVersion == "" || at.Before(nextAt) || (at.Equal(nextAt) && eco.Compare(v, res.NextVersion) > 0) {
			nextAt = at
			res.NextVersion = v
			res.NextInstallable = readyText(pub)
		}
	}
	if !doc.Withdrawn[tagVer] {
		considerNext(tagVer, tagPub)
	}

	for _, v := range candidates {
		pub, bounded, gap := reading(v)
		if gap != "" {
			return LatestResult{TagVersion: tagVer, Missing: fmt.Sprintf("%s@%s: %s", doc.Name, v, gap)}
		}
		age := max(0, int(now.Sub(pub)/day))
		if oldEnough(pub) {
			res.Version = v
			res.Published = pub
			res.Bounded = bounded
			res.AgeDays = age
			res.Translated = true
			if has != "" && eco.ValidVersion(has) && eco.Compare(has, v) > 0 {
				res.Downgrade = true
				res.Has = has
			}
			return res
		}
		considerNext(v, pub)
	}

	if res.NextVersion == "" {
		considerNext(tagVer, tagPub)
	}
	return res
}

func highestListedAnchor(doc releases.Document, eco Ecosystem) string {
	var stable, pre []string
	for v := range doc.Listed {
		if doc.Withdrawn[v] || !eco.ValidVersion(v) {
			continue
		}
		if eco.parts(v).stage >= 0 {
			stable = append(stable, v)
		} else {
			pre = append(pre, v)
		}
	}
	pool := stable
	if len(pool) == 0 {
		pool = pre
	}
	if len(pool) == 0 {
		return ""
	}
	slices.SortFunc(pool, func(a, b string) int { return eco.Compare(b, a) })
	return pool[0]
}

// BaselineVersion returns the highest public registry version of name currently
// held by the baseline graph at any of targets ("" for project root), or "" if
// the package is not present at those targets.
func (g Graph) BaselineVersion(eco Ecosystem, targets []string, name string) string {
	if len(targets) == 0 {
		targets = []string{""}
	}
	byPath := map[string]Occurrence{}
	for _, o := range g.Occurrences {
		if o.Name == name && o.Kind == KindRegistry && o.Public && eco.ValidVersion(o.Version) {
			byPath[o.Path] = o
		}
	}
	best := ""
	for _, dir := range targets {
		for _, place := range g.Places(dir, name) {
			if o, ok := byPath[place]; ok {
				if best == "" || eco.Compare(o.Version, best) > 0 {
					best = o.Version
				}
				if g.Nearest() {
					break
				}
			}
		}
	}
	return best
}
