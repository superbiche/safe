//go:build linux

package lane

import (
	"fmt"
	"time"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/releases"
	"github.com/superbiche/safe/internal/seam"
)

// LatestLimit bounds the registry lookups that translate @latest (or bare
// newest-release) arguments in one command.
const LatestLimit = 45 * time.Second

// LatestFormat describes how one manager renders package specs and hints in
// translation messages and refusals.
type LatestFormat struct {
	Command  string // e.g. "npm install", "pnpm add", "go get", "cargo add"
	Sep      string // separator between name and exact version: "@", "@=", ":"
	Manifest string // when non-empty (e.g. "Cargo.toml", "composer.json"), note the exact pin selected for it
}

// Pin joins name and exact version using the manager's pinning separator.
func (f LatestFormat) Pin(name, version string) string {
	return name + f.Sep + version
}

// LatestSeamMissing refuses closed when the hermetic releases_old seam is
// active without a local releases_base server to answer registry metadata.
func LatestSeamMissing(f LatestFormat) *Stop {
	if _, oldSeam := seam.Value("releases_old"); oldSeam {
		if _, hasBase := seam.Value("releases_base"); !hasBase {
			return Missing("cannot translate @latest: no publish-time registry is configured",
				"name an exact version ("+f.Command+" <name>"+f.Sep+"<version>), then retry")
		}
	}
	return nil
}

// LatestMissingStop returns a policy refusal (100) when the public registry
// explicitly answered HTTP 404 (matching the ordinary gate), and an
// audit-infrastructure missing-evidence refusal (102) for all other metadata
// or transport failures.
func LatestMissingStop(f LatestFormat, origSpec, name, why string) *Stop {
	if why == "the registry answered HTTP 404" {
		return Refuse(host.Policy,
			"cannot translate "+laneredact.Text(origSpec)+": the registry answered HTTP 404 (package not found on the public registry)",
			"check the package name or name an exact version ("+f.Command+" "+laneredact.Text(name)+f.Sep+"<version>)")
	}
	return Missing("cannot translate "+laneredact.Text(origSpec)+": "+laneredact.Text(why),
		"retry when the registry is reachable and answers completely, or name an exact version ("+f.Command+" "+laneredact.Text(name)+f.Sep+"<version>)")
}

// LatestWindowText describes the effective age window governing translation.
func LatestWindowText(cooldownDays int, minAge time.Duration) string {
	if minAge > time.Duration(max(0, cooldownDays))*24*time.Hour {
		return "the project's release-age window"
	}
	return fmt.Sprintf("the %d-day cooldown", cooldownDays)
}

// LatestDowngradeStop refuses silently downgrading a package whose baseline
// version is already newer than the resolved version — whether due to cooldown
// fallback, a deprecated/prerelease tag, or a rolled-back mature tag.
func LatestDowngradeStop(f LatestFormat, origSpec, name string, res projectlane.LatestResult, cooldownDays int, minAge time.Duration) *Stop {
	safeOrig, safeName := laneredact.Text(origSpec), laneredact.Text(name)
	safeTag, safeVer, safeHas := laneredact.Text(res.TagVersion), laneredact.Text(res.Version), laneredact.Text(res.Has)
	window := LatestWindowText(cooldownDays, minAge)
	switch {
	case !res.Translated:
		return Refuse(host.Policy,
			fmt.Sprintf("%s points to %s@%s, which is older than the project's current %s@%s; safe will not silently downgrade it",
				safeOrig, safeName, safeVer, safeName, safeHas),
			fmt.Sprintf("keep %s@%s, or run `%s %s` explicitly if you intend to downgrade",
				safeName, safeHas, f.Command, laneredact.Text(f.Pin(name, res.Version))))
	case res.TagWithdrawn:
		if res.NextNonDowngradeVersion != "" && res.NextNonDowngradeInstallable != "" {
			safeWait := laneredact.Text(res.NextNonDowngradeVersion)
			todo := fmt.Sprintf("keep %s@%s, retry on or after %s, or run `%s %s` explicitly if you intend to downgrade",
				safeName, safeHas, res.NextNonDowngradeInstallable, f.Command, laneredact.Text(f.Pin(name, res.Version)))
			if res.NextNonDowngradeVersion != res.Has && minAge <= time.Duration(max(0, cooldownDays))*24*time.Hour {
				todo = fmt.Sprintf("keep %s@%s, retry on or after %s, or run `%s %s` at an operator terminal",
					safeName, safeHas, res.NextNonDowngradeInstallable, f.Command, laneredact.Text(f.Pin(name, res.NextNonDowngradeVersion)))
			}
			return Refuse(host.Policy,
				fmt.Sprintf("%s points to %s@%s (deprecated/yanked); the newest version outside %s is %s@%s, which is older than the project's current %s@%s (%s@%s is inside %s and becomes eligible on %s)",
					safeOrig, safeName, safeTag, window, safeName, safeVer, safeName, safeHas, safeName, safeWait, window, res.NextNonDowngradeInstallable),
				todo)
		}
		return Refuse(host.Policy,
			fmt.Sprintf("%s points to %s@%s (deprecated/yanked); the newest eligible version is %s@%s, which is older than the project's current %s@%s",
				safeOrig, safeName, safeTag, safeName, safeVer, safeName, safeHas),
			fmt.Sprintf("keep %s@%s, or run `%s %s` explicitly if you intend to downgrade",
				safeName, safeHas, f.Command, laneredact.Text(f.Pin(name, res.Version))))
	case res.TagPrerelease:
		if res.NextNonDowngradeVersion != "" && res.NextNonDowngradeInstallable != "" {
			safeWait := laneredact.Text(res.NextNonDowngradeVersion)
			todo := fmt.Sprintf("keep %s@%s, retry on or after %s, or run `%s %s` explicitly if you intend to downgrade",
				safeName, safeHas, res.NextNonDowngradeInstallable, f.Command, laneredact.Text(f.Pin(name, res.Version)))
			if res.NextNonDowngradeVersion != res.Has && minAge <= time.Duration(max(0, cooldownDays))*24*time.Hour {
				todo = fmt.Sprintf("keep %s@%s, retry on or after %s, or run `%s %s` at an operator terminal",
					safeName, safeHas, res.NextNonDowngradeInstallable, f.Command, laneredact.Text(f.Pin(name, res.NextNonDowngradeVersion)))
			}
			return Refuse(host.Policy,
				fmt.Sprintf("%s points to %s@%s (prerelease); the newest stable version outside %s is %s@%s, which is older than the project's current %s@%s (%s@%s is inside %s and becomes eligible on %s)",
					safeOrig, safeName, safeTag, window, safeName, safeVer, safeName, safeHas, safeName, safeWait, window, res.NextNonDowngradeInstallable),
				todo)
		}
		return Refuse(host.Policy,
			fmt.Sprintf("%s points to %s@%s (prerelease); the newest stable version is %s@%s, which is older than the project's current %s@%s",
				safeOrig, safeName, safeTag, safeName, safeVer, safeName, safeHas),
			fmt.Sprintf("keep %s@%s, or pin %s %s explicitly",
				safeName, safeHas, f.Command, laneredact.Text(f.Pin(name, res.TagVersion))))
	default:
		todo := fmt.Sprintf("keep %s@%s, retry on or after %s, or run `%s %s` at an operator terminal",
			safeName, safeHas, res.TagInstallable, f.Command, laneredact.Text(f.Pin(name, res.TagVersion)))
		if minAge > time.Duration(max(0, cooldownDays))*24*time.Hour {
			todo = fmt.Sprintf("keep %s@%s, or retry on or after %s", safeName, safeHas, res.TagInstallable)
		}
		return Refuse(host.Policy,
			fmt.Sprintf("%s points to %s@%s (inside %s, installable on %s); the newest version outside %s is %s@%s, which is older than the project's current %s@%s",
				safeOrig, safeName, safeTag, window, res.TagInstallable, window, safeName, safeVer, safeName, safeHas),
			todo)
	}
}

// LatestNonePassStop refuses when no eligible version of name can be selected
// automatically: prerelease-only (NoStable), all deprecated/yanked (AllWithdrawn),
// or all eligible versions inside the effective release-age window.
func LatestNonePassStop(f LatestFormat, origSpec, name string, res projectlane.LatestResult, cooldownDays int, minAge time.Duration) *Stop {
	safeOrig, safeName := laneredact.Text(origSpec), laneredact.Text(name)
	safeTag := laneredact.Text(res.TagVersion)
	if res.NoStable {
		return Refuse(host.Policy,
			fmt.Sprintf("no stable version of %s is available for %s (newest release is prerelease %s@%s); safe will not select a prerelease automatically",
				safeName, safeOrig, safeName, safeTag),
			fmt.Sprintf("pin the exact prerelease explicitly if you want it (`%s %s`)",
				f.Command, laneredact.Text(f.Pin(name, res.TagVersion))))
	}
	if res.AllWithdrawn {
		return Refuse(host.Policy,
			fmt.Sprintf("no non-deprecated/non-yanked stable version of %s is available for %s (%s is %s@%s, deprecated/yanked)",
				safeName, safeOrig, safeOrig, safeName, safeTag),
			fmt.Sprintf("choose another package, or pin an exact version explicitly (`%s %s`)",
				f.Command, laneredact.Text(f.Pin(name, res.TagVersion))))
	}
	window := LatestWindowText(cooldownDays, minAge)
	next := fmt.Sprintf("%s@%s is the first that will, on %s", safeName, laneredact.Text(res.NextVersion), res.NextInstallable)
	todo := fmt.Sprintf("retry on or after %s, or run `%s %s` at an operator terminal",
		res.NextInstallable, f.Command, laneredact.Text(f.Pin(name, res.TagVersion)))
	if res.TagWithdrawn || res.TagPrerelease {
		todo = fmt.Sprintf("retry on or after %s, or run `%s %s` at an operator terminal",
			res.NextInstallable, f.Command, laneredact.Text(f.Pin(name, res.NextVersion)))
	}
	if minAge > time.Duration(max(0, cooldownDays))*24*time.Hour {
		todo = fmt.Sprintf("retry on or after %s", res.NextInstallable)
	}
	tagDetail := fmt.Sprintf("%s is %s@%s", safeOrig, safeName, safeTag)
	if !res.TagPublished.IsZero() {
		tagDetail += ", published " + res.TagPublished.UTC().Format(time.RFC3339Nano)
	}
	return Refuse(host.Policy,
		fmt.Sprintf("no version of %s passes %s (%s; %s)",
			safeName, window, tagDetail, next),
		todo)
}

// SayLatest logs the exact version selected for origSpec on stderr so agents
// and operators can see and reuse the pinned version. It announces the
// selection before resolution/judgement rather than claiming the manifest has
// already been written.
func SayLatest(r *Run, f LatestFormat, origSpec, name string, res projectlane.LatestResult, minAge time.Duration) {
	safeOrig := laneredact.Text(origSpec)
	safePinned := laneredact.Text(f.Pin(name, res.Version))
	ver, tag := laneredact.Text(res.Version), laneredact.Text(res.TagVersion)
	pinNote := ""
	if f.Manifest != "" {
		pinNote = "; exact pin selected for " + f.Manifest
	}
	switch {
	case res.Translated && res.TagWithdrawn:
		if res.Published.IsZero() {
			r.Say("translated %s -> %s (latest %s is deprecated/yanked; chosen %s%s)",
				safeOrig, safePinned, tag, ver, pinNote)
		} else {
			r.Say("translated %s -> %s (latest %s is deprecated/yanked; chosen %s published %s, %d days old%s)",
				safeOrig, safePinned, tag, ver, res.Published.UTC().Format("2006-01-02"), res.AgeDays, pinNote)
		}
	case res.Translated && res.TagPrerelease:
		if res.Published.IsZero() {
			r.Say("translated %s -> %s (latest %s is a prerelease; chosen stable %s%s)",
				safeOrig, safePinned, tag, ver, pinNote)
		} else {
			r.Say("translated %s -> %s (latest %s is a prerelease; chosen stable %s published %s, %d days old%s)",
				safeOrig, safePinned, tag, ver, res.Published.UTC().Format("2006-01-02"), res.AgeDays, pinNote)
		}
	case res.Translated:
		r.Say("translated %s -> %s (latest %s published %s is inside %s, installable on %s; chosen %s published %s, %d days old%s)",
			safeOrig, safePinned, tag, res.TagPublished.UTC().Format("2006-01-02"),
			LatestWindowText(r.Policy.CooldownDays, minAge), res.TagInstallable,
			ver, res.Published.UTC().Format("2006-01-02"), res.AgeDays, pinNote)
	case r.Policy.CooldownDays == 0 && minAge <= 0:
		r.Say("resolved %s -> %s (cooldown: off%s)", safeOrig, safePinned, pinNote)
	default:
		r.Say("resolved %s -> %s (published %s, %d days old%s)", safeOrig, safePinned, res.Published.UTC().Format("2006-01-02"), res.AgeDays, pinNote)
	}
}

// CacheLatest warms the publish-time cache with a non-bounded publish time
// read during translation so judgeCooldown needs no second registry request.
func CacheLatest(reader *releases.Reader, registryHost, name string, res projectlane.LatestResult) {
	if reader != nil && reader.Cache != nil && !res.Published.IsZero() && !res.Bounded && res.Version != "" {
		reader.Cache.Put(reader.Source(registryHost), name, res.Version, res.Published)
	}
}
