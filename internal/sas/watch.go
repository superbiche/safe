package sas

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/projectlane"
)

var ErrMissingObservation = errors.New("missing_artifact_observation")

// WatchForLocks prepares a local draft, never a network request. Include
// every public release from both locks or fail the entire draft. Drop paths,
// dependency edges, sources and even the distinction between base and head.
func WatchForLocks(eco, platform string, public Public, locks ...[]byte) (Watch, error) {
	w := Watch{SchemaVersion: Schema, Ecosystem: eco, Platform: platform}
	known := map[projectlane.Identity]cidelta.Archive{}
	for _, raw := range locks {
		entries, err := cidelta.Archives(raw, eco)
		if err != nil {
			return Watch{}, errors.New("cannot prepare a public watch from an unsupported lock or source")
		}
		for _, entry := range entries {
			a := Artifact{Ecosystem: eco, Name: entry.Name, Version: entry.Version, Source: entry.Source, Integrity: entry.Integrity}
			// A missing Composer shasum will require a local staged archive at
			// comparison time. No missing digest can become verified here.
			if !a.publicArchive() && !(eco == cidelta.EcosystemComposer && entry.Integrity == "" && githubArchive.MatchString(entry.Source)) {
				return Watch{}, errors.New("a lock entry lacks a supported public archive or integrity")
			}
			id := projectlane.Identity{Name: entry.Name, Version: entry.Version}
			if previous, ok := known[id]; ok {
				if entry.Source != previous.Source || entry.Integrity != "" && previous.Integrity != "" && entry.Integrity != previous.Integrity {
					return Watch{}, errors.New("conflicting sources or digests for a release")
				}
				if entry.Integrity != "" {
					known[id] = entry
				}
				continue
			}
			known[id] = entry
			w.Public = append(w.Public, Target{Name: entry.Name, Version: entry.Version})
		}
	}
	if len(w.Public) > maxTargets {
		return Watch{}, fmt.Errorf("a single snapshot needs %d distinct releases, exceeding its limit of %d", len(w.Public), maxTargets)
	}
	slices.SortFunc(w.Public, func(a, b Target) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version)) })
	// A draft includes no scheduled or actual disclosure time.
	if err := w.Check(time.Time{}, public); err != nil {
		return Watch{}, errors.New("cannot prepare this watch, check for protected names, non-release versions or an empty lock")
	}
	return w, nil
}

// Missing lists exactly the absent public requests, only after the whole
// draft passes the same local privacy and identity checks.
func (v Verified) Missing(public Public, locks ...[]byte) []Target {
	s := v.snapshot
	w, err := WatchForLocks(s.Ecosystem, s.Platform, public, locks...)
	if err != nil {
		return nil
	}
	observed := map[Target]bool{}
	for _, r := range s.Results {
		if a := r.Artifact; a != nil {
			observed[Target{Name: a.Name, Version: a.Version}] = true
		}
	}
	return slices.DeleteFunc(w.Public, func(t Target) bool { return observed[t] })
}
