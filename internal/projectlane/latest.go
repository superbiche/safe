package projectlane

import (
	"fmt"
	"slices"
	"time"

	"github.com/superbiche/safe/internal/releases"
)

// LatestResult is the outcome of translating `<name>@latest` against one
// complete registry metadata document (internal/releases.Document).
type LatestResult struct {
	// TagVersion is what dist-tags["latest"] names.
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

// TranslateLatest translates `<name>@latest` to the newest exact version
// `<= dist-tags["latest"]` (by ecosystem version order, never publish date)
// that satisfies the cooldown window. Prereleases are excluded unless
// `dist-tags["latest"]` itself is a prerelease; deprecated/withdrawn versions
// are excluded when stepping back from a young tag; a project version newer
// than the translated candidate is reported as Downgrade rather than silently
// downgrading.
func TranslateLatest(doc releases.Document, eco Ecosystem, now time.Time, cooldownDays int, has string) LatestResult {
	tagVer := doc.DistTags["latest"]
	if tagVer == "" {
		return LatestResult{Missing: "the registry's answer has no dist-tags.latest"}
	}
	if !eco.ValidVersion(tagVer) {
		return LatestResult{TagVersion: tagVer, Missing: "dist-tags.latest (" + tagVer + ") is not a valid exact version"}
	}
	if !doc.Listed[tagVer] {
		return LatestResult{TagVersion: tagVer, Missing: "the registry's answer does not list dist-tags.latest (" + tagVer + ")"}
	}

	reading := func(v string) (time.Time, bool, string) {
		if raw, own := doc.Times[v]; own {
			t, err := time.Parse(time.RFC3339, raw)
			if err != nil {
				return time.Time{}, false, "the registry's publish time for this version is not a date"
			}
			return t.UTC(), false, ""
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

	if cooldownDays <= 0 {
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
	if tagAge >= cooldownDays {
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
		TagInstallable: installableText(tagPub, cooldownDays),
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
		at := installable(pub, cooldownDays)
		if res.NextVersion == "" || at.Before(nextAt) || (at.Equal(nextAt) && eco.Compare(v, res.NextVersion) > 0) {
			nextAt = at
			res.NextVersion = v
			res.NextInstallable = installableText(pub, cooldownDays)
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
		if age >= cooldownDays {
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
