package sas

import (
	"cmp"
	"context"
	"errors"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/sas/catalog"
)

// Reserve the last six minutes of even a saturated batch for the common
// advisory query and Grype. Caller cancellation still discards the run.
const (
	lookupBudget     = 9 * time.Minute
	collectionBudget = 15 * time.Minute
)

// Origin uses a registry reader and a single, comparable advisory query for
// all resolved identities. Neither has a key or a local project as input.
type Origin struct {
	Public          Public
	AliasBlocked    LocalBlock
	Archives        *os.Root
	Lookup          func(context.Context, string, Target, time.Time) (Artifact, error)
	LookupOptionals func(context.Context, Target, []catalog.NPMOptional, time.Time) (Artifact, []string, error)
	Signals         func(context.Context, string, []cidelta.IdentityReading) ([]cidelta.SignalReadings, error)
	Packagist       func(context.Context, []string) ([]byte, error)
	Clock           func() time.Time
}

func (o Origin) lookup(ctx context.Context, eco string, target Target, platform string, now time.Time) (Artifact, error) {
	if o.Lookup != nil {
		return o.Lookup(ctx, eco, target, now)
	}
	req := catalog.Request{Ecosystem: eco, Name: target.Name, Version: target.Version, NPMPlatform: platform}
	release, err := catalog.LookupStaged(ctx, req, now, o.Archives)
	return Artifact(release), err
}

func priority(t Target) int {
	switch {
	case t.DisclosedAt != "":
		return 0
	case t.Priority:
		return 1
	case t.AnnouncedFor != "":
		return 2
	default:
		return 3
	}
}

func (w Watch) priorityOrder() []int {
	order := make([]int, len(w.Public))
	rank := make([]int, len(w.Public))
	for i := range order {
		order[i] = i
		rank[i] = priority(w.Public[i])
	}
	for root, children := range w.optionals() {
		for _, i := range children {
			rank[root] = min(rank[root], rank[i])
		}
		for _, i := range children {
			rank[i] = rank[root]
		}
	}
	slices.SortStableFunc(order, func(i, j int) int { return cmp.Compare(rank[i], rank[j]) })
	return order
}

func releaseID(a *Artifact) projectlane.Identity {
	return projectlane.Identity{Name: a.Name, Version: a.Version}
}

// A moving watch and a pin can resolve to the same identity. Submit the
// identity once, at its highest priority, then copy its reading to both.
func (s Snapshot) batch(order []int) (map[projectlane.Identity]int, []cidelta.IdentityReading) {
	indices := map[projectlane.Identity]int{}
	var batch []cidelta.IdentityReading
	for _, i := range order {
		a := s.Results[i].Artifact
		if a == nil {
			continue
		}
		key := releaseID(a)
		if _, exists := indices[key]; exists {
			continue
		}
		indices[key] = len(batch)
		published := a.PublishedAt
		batch = append(batch, cidelta.IdentityReading{Ecosystem: a.Ecosystem, Name: a.Name, Version: a.Version, PublishedAt: &published})
	}
	return indices, batch
}

// Keep registry responses and local filenames out of public evidence.
func releaseGap(err error) string {
	switch {
	case errors.Is(err, catalog.ErrUnlisted):
		return "release_not_listed"
	case errors.Is(err, catalog.ErrRateLimited):
		return "registry_or_archive_rate_limited"
	case errors.Is(err, catalog.ErrUnavailable):
		return "registry_or_archive_unavailable"
	case errors.Is(err, catalog.ErrIntegrity):
		return "archive_integrity_mismatch"
	case errors.Is(err, catalog.ErrPlatform):
		return platformGap
	case errors.Is(err, catalog.ErrUnsupported):
		return "unsupported_release"
	case errors.Is(err, catalog.ErrMetadata):
		return "unverified_registry_metadata"
	case errors.Is(err, catalog.ErrStage):
		return "unverified_staged_archive"
	default:
		return "release_unavailable_or_unverified"
	}
}

func (o Origin) Collect(ctx context.Context, w Watch) (Snapshot, error) {
	start := o.Clock().UTC()
	if err := w.Check(start, o.Public); err != nil {
		return Snapshot{}, err
	}
	if o.Packagist != nil && w.Ecosystem != cidelta.EcosystemComposer {
		return Snapshot{}, errors.New("Packagist requires a Composer watchlist")
	}
	s := Snapshot{SchemaVersion: Schema, PolicyVersion: Policy, Ecosystem: w.Ecosystem, Platform: w.Platform,
		StartedAt: timestamp(start), ExpiresAt: timestamp(start.Add(Lifetime)), Results: make([]Result, len(w.Public))}
	run, cancelRun := context.WithTimeout(ctx, collectionBudget)
	defer cancelRun()
	lookups, cancelLookups := context.WithTimeout(run, lookupBudget)
	defer cancelLookups()
	order := w.priorityOrder()
	for i, r := range w.Public {
		s.Results[i].Request = r
	}
	// One bounded queue. No eligibility or scheduled-time filter on collection.
	jobs := make(chan int, len(order))
	children := w.optionals()
	for _, i := range order {
		if w.Public[i].NPMOptionalOf == "" {
			jobs <- i
		} else {
			s.Results[i].Gap = noParent
		}
	}
	close(jobs)
	var workers sync.WaitGroup
	var limited atomic.Bool
	for range min(4, len(order)) {
		workers.Go(func() {
			for i := range jobs {
				if lookups.Err() != nil || limited.Load() {
					return
				}
				err := o.lookupGroup(lookups, s, i, children[i], start, limited.Load)
				if errors.Is(err, catalog.ErrRateLimited) {
					// Keep other in-flight readings but stop the queue.
					limited.Store(true)
				}
			}
		})
	}
	workers.Wait()
	cancelLookups()
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	for i, r := range s.Results {
		// Stopped and queued lookups must have an explicit gap.
		if r.Artifact == nil && r.Gap == "" {
			s.Results[i].Gap = "release_lookup_timeout"
			if limited.Load() {
				s.Results[i].Gap = releaseGap(catalog.ErrRateLimited)
			}
		}
	}
	indices, batch := s.batch(order)
	if len(batch) > 0 {
		signals, err := o.Signals(run, w.Ecosystem, batch)
		if ctx.Err() != nil {
			return Snapshot{}, ctx.Err()
		}
		if err != nil || len(signals) != len(batch) {
			reason := "audit_batch_unavailable"
			if errors.Is(run.Err(), context.DeadlineExceeded) {
				reason = "audit_batch_timeout"
			}
			signals = make([]cidelta.SignalReadings, len(batch))
			for i := range signals {
				signals[i] = missingSignals(reason)
				if o.Packagist != nil {
					signals[i].Packagist = &cidelta.AdvisorySignal{Status: cidelta.CoverageMissing, Reason: reason, Advisories: []cidelta.AdvisoryHit{}}
				}
			}
		} else if o.Packagist != nil {
			if err := o.packagistChecks(run, batch, signals); err != nil {
				return Snapshot{}, err
			}
			if err := ctx.Err(); err != nil {
				return Snapshot{}, err
			}
		}
		s.checkAliasBlocks(o.AliasBlocked, indices, signals)
		for i := range s.Results {
			a := s.Results[i].Artifact
			if a != nil {
				s.Results[i].Signals = &signals[indices[releaseID(a)]]
			}
		}
	}
	now := o.Clock()
	s.EvaluatedAt = timestamp(now)
	if err := s.Validate(now, o.Public); err != nil {
		return Snapshot{}, errors.New("inconsistent public observation, repeat collection")
	}
	return s, nil
}

func missingSignals(reason string) cidelta.SignalReadings {
	adv := cidelta.AdvisorySignal{Status: cidelta.CoverageMissing, Reason: reason, Advisories: []cidelta.AdvisoryHit{}}
	return cidelta.SignalReadings{OSV: adv, Grype: adv,
		Socket:    cidelta.SocketSignal{Status: cidelta.CoverageMissing, Reason: reason, Finding: cidelta.SocketFindingNone, Reasons: []string{}},
		Blocklist: cidelta.BlocklistSignal{Status: cidelta.CoverageMissing, Reason: reason, Reasons: []string{}}}
}
