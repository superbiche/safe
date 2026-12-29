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
	// non-withdrawn listed version. Prereleases are never selected automatically.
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
	// eligible release on untagged registries, or the newest ineligible release
	// for diagnostics when NoStable/AllWithdrawn is set).
	TagVersion     string
	TagPublished   time.Time
	TagBounded     bool
	TagInstallable string
	TagWithdrawn   bool
	TagPrerelease  bool

	// Version is the chosen exact version (equal to TagVersion when TagVersion
	// is eligible and satisfies the cooldown or cooldown is 0). Empty when no
	// eligible version passes.
	Version    string
	Published  time.Time
	Bounded    bool
	AgeDays    int
	Translated bool

	// NextVersion and NextInstallable name the earliest eligible candidate
	// (<= TagVersion) that will leave the cooldown when no version passes now.
	NextVersion     string
	NextInstallable string

	// NextNonDowngradeVersion and NextNonDowngradeInstallable name the earliest
	// eligible waiting candidate (<= TagVersion) that is >= Has, when Downgrade
	// is true. Empty when no waiting candidate can reach the baseline Has.
	NextNonDowngradeVersion     string
	NextNonDowngradeInstallable string

	// NoStable is true when no non-prerelease version exists (<= anchor) to
	// select automatically.
	NoStable bool
	// AllWithdrawn is true when every stable version (<= anchor) is deprecated
	// or yanked.
	AllWithdrawn bool

	// Downgrade is true when the project already holds a version Has newer than
	// the selected candidate Version (including a rolled-back mature tag).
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
// newest release) to the newest non-prerelease, non-deprecated, non-yanked
// exact version `<= anchor` (by ecosystem version order, never publish date)
// that satisfies the cooldown window. Prereleases and deprecated/yanked
// versions are never selected automatically — including when the anchor tag
// itself is deprecated/yanked or a prerelease, or when the cooldown is 0. A
// project baseline version newer than the selected version is always reported
// as Downgrade rather than silently downgrading.
func TranslateLatestOptions(doc releases.Document, eco Ecosystem, now time.Time, cooldownDays int, has string, opts LatestOptions) LatestResult {
	tag := cmp.Or(opts.Tag, "latest")
	tagVer := doc.DistTags[tag]
	if tagVer == "" && opts.Untagged {
		var outcome LatestResult
		tagVer, outcome = highestListedAnchor(doc, eco)
		if tagVer == "" {
			return outcome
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

	applyDowngrade := func(res LatestResult) LatestResult {
		if has != "" && res.Version != "" && eco.ValidVersion(has) && eco.Compare(has, res.Version) > 0 {
			res.Downgrade = true
			res.Has = has
		}
		return res
	}

	tagWithdrawn := doc.Withdrawn[tagVer]
	tagPre := eco.parts(tagVer).stage < 0
	tagEligible := !tagWithdrawn && !tagPre

	if window <= 0 {
		if tagEligible {
			res := LatestResult{TagVersion: tagVer, Version: tagVer}
			if pub, bounded, gap := reading(tagVer); gap == "" {
				res.TagPublished, res.TagBounded = pub, bounded
				res.Published, res.Bounded = pub, bounded
				res.AgeDays = max(0, int(now.Sub(pub)/day))
			}
			return applyDowngrade(res)
		}
		candidates := eligibleBelow(doc, eco, tagVer)
		if len(candidates) > 0 {
			v := candidates[0]
			res := LatestResult{
				TagVersion:    tagVer,
				TagWithdrawn:  tagWithdrawn,
				TagPrerelease: tagPre,
				Version:       v,
				Translated:    true,
			}
			if pub, bounded, gap := reading(tagVer); gap == "" {
				res.TagPublished, res.TagBounded = pub, bounded
			}
			if pub, bounded, gap := reading(v); gap == "" {
				res.Published, res.Bounded = pub, bounded
				res.AgeDays = max(0, int(now.Sub(pub)/day))
			}
			return applyDowngrade(res)
		}
		res := LatestResult{TagVersion: tagVer, TagWithdrawn: tagWithdrawn, TagPrerelease: tagPre}
		if tagPre {
			res.NoStable = true
		} else {
			res.AllWithdrawn = true
		}
		return res
	}

	res := LatestResult{
		TagVersion:    tagVer,
		TagWithdrawn:  tagWithdrawn,
		TagPrerelease: tagPre,
	}

	var tagPub time.Time
	var tagBounded bool
	if tagEligible {
		var gap string
		tagPub, tagBounded, gap = reading(tagVer)
		if gap != "" {
			return LatestResult{TagVersion: tagVer, Missing: fmt.Sprintf("%s@%s: %s", doc.Name, tagVer, gap)}
		}
		res.TagPublished, res.TagBounded = tagPub, tagBounded
		tagAge := max(0, int(now.Sub(tagPub)/day))
		if oldEnough(tagPub) {
			res.Version = tagVer
			res.Published = tagPub
			res.Bounded = tagBounded
			res.AgeDays = tagAge
			return applyDowngrade(res)
		}
		res.TagInstallable = readyText(tagPub)
	} else if pub, bounded, gap := reading(tagVer); gap == "" {
		res.TagPublished, res.TagBounded = pub, bounded
	}

	candidates := eligibleBelow(doc, eco, tagVer)

	var nextAt, nonDowngradeAt time.Time
	hasValid := has != "" && eco.ValidVersion(has)
	considerNext := func(v string, pub time.Time) {
		at := readyAt(pub)
		if res.NextVersion == "" || at.Before(nextAt) || (at.Equal(nextAt) && eco.Compare(v, res.NextVersion) > 0) {
			nextAt = at
			res.NextVersion = v
			res.NextInstallable = readyText(pub)
		}
		if hasValid && eco.Compare(v, has) >= 0 {
			if res.NextNonDowngradeVersion == "" || at.Before(nonDowngradeAt) || (at.Equal(nonDowngradeAt) && eco.Compare(v, res.NextNonDowngradeVersion) > 0) {
				nonDowngradeAt = at
				res.NextNonDowngradeVersion = v
				res.NextNonDowngradeInstallable = readyText(pub)
			}
		}
	}
	if tagEligible {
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
			return applyDowngrade(res)
		}
		considerNext(v, pub)
	}

	if res.NextVersion == "" {
		if tagPre {
			res.NoStable = true
		} else if tagWithdrawn {
			res.AllWithdrawn = true
		}
	}
	return res
}

// eligibleBelow returns all listed, non-withdrawn, valid, non-prerelease
// versions strictly lower than anchor, sorted highest first.
func eligibleBelow(doc releases.Document, eco Ecosystem, anchor string) []string {
	var candidates []string
	for v := range doc.Listed {
		if v == anchor || doc.Withdrawn[v] || !eco.ValidVersion(v) {
			continue
		}
		if eco.parts(v).stage < 0 {
			continue
		}
		if eco.Compare(v, anchor) >= 0 {
			continue
		}
		candidates = append(candidates, v)
	}
	slices.SortFunc(candidates, func(a, b string) int { return eco.Compare(b, a) })
	return candidates
}

// highestListedAnchor selects the highest valid, non-withdrawn stable version
// from an untagged registry document. When none exists, it returns "" and a
// structured LatestResult distinguishing prerelease-only (NoStable),
// all-withdrawn (AllWithdrawn), and empty/unparseable listings (Missing).
func highestListedAnchor(doc releases.Document, eco Ecosystem) (string, LatestResult) {
	var stable, pre, withdrawn []string
	for v := range doc.Listed {
		if !eco.ValidVersion(v) {
			continue
		}
		if doc.Withdrawn[v] {
			withdrawn = append(withdrawn, v)
			continue
		}
		if eco.parts(v).stage >= 0 {
			stable = append(stable, v)
		} else {
			pre = append(pre, v)
		}
	}
	if len(stable) > 0 {
		slices.SortFunc(stable, func(a, b string) int { return eco.Compare(b, a) })
		return stable[0], LatestResult{}
	}
	if len(pre) > 0 {
		slices.SortFunc(pre, func(a, b string) int { return eco.Compare(b, a) })
		return "", LatestResult{TagVersion: pre[0], TagPrerelease: true, NoStable: true}
	}
	if len(withdrawn) > 0 {
		slices.SortFunc(withdrawn, func(a, b string) int { return eco.Compare(b, a) })
		return "", LatestResult{TagVersion: withdrawn[0], TagWithdrawn: true, AllWithdrawn: true}
	}
	return "", LatestResult{Missing: "the registry's answer lists no valid release"}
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
