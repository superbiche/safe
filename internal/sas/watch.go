package sas

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/projectlane"
)

var ErrMissingObservation = errors.New("missing_artifact_observation")

// Draft deliberately cannot be consumed by ParseWatch. Only an independently
// managed list of public names can authorize an origin to contact a registry.
type Draft struct {
	SchemaVersion int      `json:"schema_version"`
	Ecosystem     string   `json:"ecosystem"`
	Platform      string   `json:"platform"`
	Requests      []Target `json:"requests"`
}

// WatchForLocks prepares a local draft, never a network request. Include
// every public release from both locks or fail the entire draft. Drop paths,
// dependency edges, sources and even the distinction between base and head.
func WatchForLocks(eco, platform string, public Public, knownPublic map[string]bool, locks ...[]byte) (Draft, error) {
	w := Watch{SchemaVersion: Schema, Ecosystem: eco, Platform: platform}
	known := map[projectlane.Identity]cidelta.Archive{}
	for _, raw := range locks {
		entries, err := cidelta.DraftArchives(raw, eco)
		if err != nil {
			return Draft{}, errors.New("cannot prepare a draft from an unsupported lock, source or missing Packagist marker")
		}
		for _, entry := range entries {
			if eco == cidelta.EcosystemNPM && strings.HasPrefix(entry.Name, "@") && !knownPublic[entry.Name] {
				return Draft{}, errors.New("a scoped npm name lacks public evidence, check the operator's --known-public list")
			}
			a := Artifact{Ecosystem: eco, Name: entry.Name, Version: entry.Version, Source: entry.Source, Integrity: entry.Integrity}
			// A missing Composer shasum will require a local staged archive at
			// comparison time. No missing digest can become verified here.
			if !a.publicArchive() && !(eco == cidelta.EcosystemComposer && entry.Integrity == "" && githubArchive.MatchString(entry.Source)) {
				return Draft{}, errors.New("a lock entry lacks a supported public archive or integrity")
			}
			id := projectlane.Identity{Name: entry.Name, Version: entry.Version}
			if previous, ok := known[id]; ok {
				if entry.Source != previous.Source || entry.Integrity != "" && previous.Integrity != "" && entry.Integrity != previous.Integrity {
					return Draft{}, errors.New("conflicting sources or digests for a release")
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
		return Draft{}, fmt.Errorf("a single snapshot needs %d distinct releases, exceeding its limit of %d", len(w.Public), maxTargets)
	}
	slices.SortFunc(w.Public, func(a, b Target) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version)) })
	// A draft includes no scheduled or actual disclosure time.
	if err := w.Check(time.Time{}, public); err != nil {
		return Draft{}, errors.New("cannot prepare this watch, check for protected names, non-release versions or an empty lock")
	}
	return Draft{SchemaVersion: w.SchemaVersion, Ecosystem: eco, Platform: platform, Requests: w.Public}, nil
}

// Missing lists exactly the absent public requests, only after the whole
// draft passes the same local privacy and identity checks.
func (v Verified) Missing(public Public, locks ...[]byte) []Target {
	s := v.snapshot
	approved := map[string]bool{}
	observed := map[Target]bool{}
	for _, r := range s.Results {
		if a := r.Artifact; a != nil {
			approved[a.Name] = true
			observed[Target{Name: a.Name, Version: a.Version}] = true
		}
	}
	draft, err := WatchForLocks(s.Ecosystem, s.Platform, public, approved, locks...)
	if err != nil {
		return nil
	}
	return slices.DeleteFunc(draft.Requests, func(t Target) bool { return observed[t] })
}
