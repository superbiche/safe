package sas

import (
	"context"
	"errors"
	"reflect"
	"slices"

	"github.com/superbiche/safe/internal/cidelta"
)

// LocalChecks supplies the second half of a trusted origin. Only the optional
// Prefetch can contact an external service. No signer or project is involved.
type LocalChecks struct {
	Blocked  LocalBlock
	Grype    func(context.Context, []cidelta.IdentityReading) []cidelta.AdvisorySignal
	Socket   func(ecosystem, name, version string) cidelta.SocketSignal
	Prefetch func(context.Context, string, []cidelta.IdentityReading) error
}

// Supplement keeps the collector's public archives and common OSV snapshot.
// The input must come directly from the trusted collector, just as for Sign.
// It is neither verified evidence for a consumer nor a new collection.
func (o Origin) Supplement(ctx context.Context, w Watch, s Snapshot, checks LocalChecks) (Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	now := o.Clock()
	if !s.Matches(w) || s.Validate(now, o.Public) != nil {
		return Snapshot{}, errors.New("invalid or expired collector observation, check the exact public watch and repeat collection")
	}
	if checks.Grype == nil || checks.Socket == nil || checks.Blocked == nil || checks.Prefetch != nil && w.Ecosystem != cidelta.EcosystemNPM {
		return Snapshot{}, errors.New("invalid local checks for this watch")
	}
	indices, batch := s.batch(w.priorityOrder())
	if len(batch) == 0 {
		return s, nil
	}
	expires, _ := cidelta.ParseUTCInstant(s.ExpiresAt)
	run, cancel := context.WithTimeout(ctx, min(collectionBudget, expires.Sub(now)))
	defer cancel()
	readings := make([]cidelta.SignalReadings, len(batch))
	for _, r := range s.Results {
		if r.Artifact != nil {
			readings[indices[releaseID(r.Artifact)]] = *r.Signals
		}
	}
	if err := checks.apply(run, w.Ecosystem, batch, readings); err != nil {
		return Snapshot{}, err
	}
	s.checkAliasBlocks(checks.Blocked, indices, readings)
	if err := run.Err(); err != nil {
		return Snapshot{}, err
	}
	out := s
	out.Results = slices.Clone(s.Results)
	changed := false
	for i, r := range s.Results {
		if r.Artifact == nil {
			continue
		}
		updated := &readings[indices[releaseID(r.Artifact)]]
		if !reflect.DeepEqual(r.Signals, updated) {
			changed = true
		}
		out.Results[i].Signals = updated
	}
	end := o.Clock()
	if changed {
		out.EvaluatedAt = timestamp(end)
	}
	if end.Before(now) || out.Validate(end, o.Public) != nil {
		return Snapshot{}, errors.New("inconsistent or expired supplemental checks, repeat collection")
	}
	if err := run.Err(); err != nil {
		return Snapshot{}, err
	}
	return out, nil
}

func (x LocalChecks) apply(ctx context.Context, eco string, items []cidelta.IdentityReading, readings []cidelta.SignalReadings) error {
	var due []cidelta.IdentityReading
	needGrype := true
	for i, item := range items {
		if err := ctx.Err(); err != nil {
			return err
		}
		sig := &readings[i]
		// Never mix two Grype databases within a comparison, or discard a
		// partial reading that carries an advisory.
		if sig.Grype.Status != cidelta.CoverageMissing || len(sig.Grype.Advisories) > 0 {
			needGrype = false
		}
		blocked, err := x.Blocked(eco, item.Name)
		if err != nil {
			sig.Blocklist.Status = cidelta.CoverageMissing
			sig.Blocklist.Reason = "supplemental blocklist unavailable"
		} else if blocked && !sig.Blocklist.Matched {
			sig.Blocklist.Matched = true
			sig.Blocklist.Reasons = append(slices.Clone(sig.Blocklist.Reasons), "local_blocklist")
		}
		if needsScore(sig.Socket) {
			due = append(due, item)
		}
	}
	if x.Prefetch != nil && len(due) > 0 {
		if err := x.Prefetch(ctx, eco, due); err != nil {
			return err
		}
	}
	for i, item := range items {
		if err := ctx.Err(); err != nil {
			return err
		}
		sig := &readings[i]
		sig.Socket = combineScore(sig.Socket, x.Socket(eco, item.Name, item.Version))
	}
	if !needGrype {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	hits := x.Grype(ctx, items)
	if len(hits) != len(items) {
		return errors.New("incomplete supplemental Grype batch")
	}
	// Every prior reading was missing and carried no advisory. Keep
	// the scanner's diagnosis even when this attempt also failed.
	for i, signal := range hits {
		readings[i].Grype = signal
	}
	return nil
}

func needsScore(s cidelta.SocketSignal) bool {
	return (s.Status == cidelta.CoverageMissing || s.Status == cidelta.CoverageSkipped) &&
		s.Finding == cidelta.SocketFindingNone && len(s.Reasons) == 0
}

// A second cache can supply a missing score or add an adverse result.
// Stale and foreign warnings remain visible even beside a fresh clear score.
func combineScore(old, local cidelta.SocketSignal) cidelta.SocketSignal {
	if local.Finding != cidelta.SocketFindingAdverse {
		// A collector without Socket cannot decide that the trusted
		// scanner also skipped it. Preserve a required gap in either half.
		if needsScore(old) && (local.Status == cidelta.CoverageComplete ||
			old.Status == cidelta.CoverageSkipped && local.Status != cidelta.CoverageSkipped) {
			return local
		}
		return old
	}
	if old.Finding != cidelta.SocketFindingAdverse && len(old.Reasons) == 0 {
		return local
	}
	result := old
	result.Finding = cidelta.SocketFindingAdverse
	result.Reasons = slices.Clone(old.Reasons)
	for _, reason := range local.Reasons {
		if !slices.Contains(result.Reasons, reason) {
			result.Reasons = append(result.Reasons, reason)
		}
	}
	return result
}
