package sas

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/superbiche/safe/internal/cidelta"
)

// Use the virtual clock to exercise whole batches without a real timeout.
func TestDeadlinePreservesResolvedItems(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := testOrigin()
		o.Clock = time.Now
		lookup := o.Lookup
		watch := Watch{SchemaVersion: 1, Platform: platform, Ecosystem: "npm", Public: []Target{{Name: "fix", DisclosedAt: timestamp(time.Now())}}}
		for _, name := range []string{"slow-a", "slow-b", "slow-c", "slow-d", "queued"} {
			watch.Public = append(watch.Public, Target{Name: name})
		}
		o.Lookup = func(ctx context.Context, eco string, r Target, now time.Time) (Artifact, error) {
			if r.Name == "fix" {
				return lookup(ctx, eco, r, now)
			}
			select {
			case <-ctx.Done():
				return Artifact{}, ctx.Err()
			case <-time.After(30 * time.Minute):
				return Artifact{}, errors.New("deadline was not imposed")
			}
		}
		started := time.Now()
		s, err := o.Collect(t.Context(), watch)
		if err != nil || time.Since(started) > 15*time.Minute {
			t.Fatal("did not preserve partial result within the collection budget", err, time.Since(started))
		}
		if s.Results[0].Signals == nil || s.Results[0].Signals.OSV.Status != cidelta.CoverageComplete {
			t.Fatal("lost the urgent release")
		}
		for _, r := range s.Results[1:] {
			if r.Gap != "release_lookup_timeout" || r.Signals != nil || r.Artifact != nil {
				t.Errorf("%s: %+v", r.Request.Name, r)
			}
		}
		if err := s.Validate(time.Now(), allowed); err != nil {
			t.Fatal(err)
		}
	})
}

func TestSignalBudgetAndCallerCancellation(t *testing.T) {
	for _, cancelParent := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			o := testOrigin()
			o.Clock = time.Now
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			w := Watch{SchemaVersion: 1, Platform: platform, Ecosystem: "npm", Public: []Target{{Name: "urgent"}}}
			o.Signals = func(c context.Context, _ string, _ []cidelta.IdentityReading) ([]cidelta.SignalReadings, error) {
				if cancelParent {
					cancel()
				}
				select {
				case <-c.Done():
					return nil, c.Err()
				case <-time.After(30 * time.Minute):
					return nil, errors.New("no budget")
				}
			}
			start := time.Now()
			s, err := o.Collect(ctx, w)
			if cancelParent {
				if !errors.Is(err, context.Canceled) || len(s.Results) != 0 {
					t.Fatal("published despite cancellation", s, err)
				}
				return
			}
			if err != nil || time.Since(start) > 15*time.Minute || len(s.Results) != 1 || s.Results[0].Artifact == nil {
				t.Fatal("lost known identity or allowed an unbounded wait", err, time.Since(start))
			}
			if s.Results[0].Signals.OSV.Status != cidelta.CoverageMissing || s.Results[0].Signals.OSV.Reason != "audit_batch_timeout" {
				t.Fatal("lost reason for missing coverage", s.Results[0].Signals.OSV)
			}
		})
	}
}

func TestSupplementBudgetStopsAtExpiry(t *testing.T) {
	for _, remaining := range []time.Duration{5 * time.Minute, time.Hour} {
		synctest.Test(t, func(t *testing.T) {
			w, s := splitCollection(t)
			o, x := testOrigin(), localChecks()
			start := time.Now()
			o.Clock = func() time.Time { return instant.Add(Lifetime - remaining + time.Since(start)) }
			scan := x.Grype
			x.Grype = func(ctx context.Context, batch []cidelta.IdentityReading) []cidelta.AdvisorySignal {
				select {
				case <-ctx.Done():
				case <-time.After(time.Hour):
					t.Fatal("unbounded supplemental scan")
				}
				return scan(ctx, batch)
			}
			got, err := o.Supplement(t.Context(), w, s, x)
			if !errors.Is(err, context.DeadlineExceeded) || len(got.Results) != 0 || time.Since(start) != min(15*time.Minute, remaining) {
				t.Fatal("expected interruption without publishing", remaining, time.Since(start), err)
			}
		})
	}
}
