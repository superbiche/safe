package sas

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/cidelta"
)

func splitCollection(t *testing.T) (Watch, Snapshot) {
	t.Helper()
	w := Watch{SchemaVersion: 1, Platform: platform, Ecosystem: "npm", Public: []Target{
		{Name: "old", Version: "1.2.0"}, {Name: "fix", Version: "1.1.0"}, {Name: "missing"},
		{Name: "tool", Priority: true}, {Name: "fix", DisclosedAt: timestamp(instant)},
	}}
	s, err := testOrigin().Collect(t.Context(), w)
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range s.Results {
		if r.Artifact == nil {
			continue
		}
		absent := missingSignals("not_available_here")
		s.Results[i].Signals.Grype = absent.Grype
		s.Results[i].Signals.Socket = absent.Socket
	}
	s.Results[0].Signals.OSV.Advisories = []cidelta.AdvisoryHit{{ID: "CVE-2025-1234", Severity: "high", Aliases: []string{}}}
	return w, s
}

func localChecks() LocalChecks {
	return LocalChecks{
		Blocked: noBlock,
		Grype: func(_ context.Context, b []cidelta.IdentityReading) []cidelta.AdvisorySignal {
			out := make([]cidelta.AdvisorySignal, len(b))
			for i := range out {
				out[i] = clearSignals().Grype
			}
			return out
		},
		Socket: func(string, string, string) cidelta.SocketSignal { return clearSignals().Socket },
	}
}

func TestSupplementPreservesOriginAndUsesOneComparableGrypeBatch(t *testing.T) {
	w, s := splitCollection(t)
	before, _ := json.Marshal(s)
	o := testOrigin()
	o.Lookup = nil
	o.Signals = nil
	o.Clock = func() time.Time { return instant.Add(time.Hour) }
	x := localChecks()
	g := x.Grype
	calls := 0
	x.Grype = func(ctx context.Context, b []cidelta.IdentityReading) []cidelta.AdvisorySignal {
		calls++
		if len(b) != 3 || b[0].Name != "fix" || b[0].Version != "1.1.0" || b[1].Name != "tool" || b[2].Name != "old" {
			t.Fatal("wrong scope or priority", b)
		}
		a := g(ctx, b)
		a[0].Advisories = []cidelta.AdvisoryHit{{ID: "MAL-2026-1234", Severity: "critical", Malware: true, Aliases: []string{}}}
		return a
	}
	got, err := o.Supplement(t.Context(), w, s, x)
	if err != nil || calls != 1 {
		t.Fatal(err, calls)
	}
	if got.StartedAt != s.StartedAt || got.ExpiresAt != s.ExpiresAt || got.EvaluatedAt != timestamp(o.Clock()) || !got.Matches(w) {
		t.Fatal("changed the scope or renewed the lifetime")
	}
	for i, row := range got.Results {
		if !reflect.DeepEqual(row.Artifact, s.Results[i].Artifact) || row.Gap != s.Results[i].Gap {
			t.Fatal("rewrote origin evidence", i)
		}
		if row.Artifact == nil {
			continue
		}
		if row.Signals.Socket.Finding != "clear" || row.Signals.Grype.Status != "complete" || !reflect.DeepEqual(row.Signals.OSV, s.Results[i].Signals.OSV) {
			t.Fatal(row.Signals)
		}
		if row.Request.Name == "fix" && (len(row.Signals.Grype.Advisories) != 1 || !row.Signals.Grype.Advisories[0].Malware) {
			t.Fatal("lost malware on converging targets")
		}
	}
	after, _ := json.Marshal(s)
	if string(before) != string(after) {
		t.Fatal("mutated origin input")
	}
	pub, priv := testKey(t)
	signed, err := Sign(got, w, priv, o.Clock(), allowed)
	if err != nil {
		t.Fatal(err)
	}
	v, err := Verify(signed, pub, platform, o.Clock(), allowed)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.CheckTime(o.Clock(), timestamp(instant.Add(time.Second))); err == nil {
		t.Fatal("supplementation replaced a post-disclosure collection")
	}
	old := lock(*s.Results[0].Artifact)
	bound, err := v.Bind(old, old, o.Clock(), "", noBlock)
	if err != nil || bound.Evidence.AdvisorySnapshot.CapturedAt != s.StartedAt {
		t.Fatal("scanner made the advisory batch appear newer", err, bound.Evidence.AdvisorySnapshot)
	}
	if _, err := Verify(signed, pub, platform, instant.Add(Lifetime), allowed); err == nil {
		t.Fatal("extended original expiry")
	}
}

func TestSupplementNeverTradesAwayAnExistingSignal(t *testing.T) {
	w, s := splitCollection(t)
	partial := s.Results[0].Signals
	partial.Grype.Advisories = partial.OSV.Advisories
	partial.Blocklist.Matched = true
	partial.Blocklist.Reasons = []string{"existing"}
	partial.Socket.Finding = cidelta.SocketFindingAdverse
	partial.Socket.Reasons = []string{cidelta.SocketKnownMalware}
	s.Results[3].Signals.Socket = clearSignals().Socket
	x := localChecks()
	x.Blocked = func(_, name string) (bool, error) {
		if name == "old" {
			return false, errors.New("private blocklist detail")
		}
		return name == "tool", nil
	}
	x.Grype = func(context.Context, []cidelta.IdentityReading) []cidelta.AdvisorySignal {
		t.Fatal("mixed scanner generations")
		return nil
	}
	x.Socket = func(_, name, _ string) cidelta.SocketSignal {
		if name == "fix" {
			return cidelta.SocketSignal{Status: cidelta.CoverageSkipped, Reason: "disabled", Finding: "none", Reasons: []string{}}
		}
		if name == "old" {
			return clearSignals().Socket
		}
		return cidelta.SocketSignal{Status: cidelta.CoverageMissing, Reason: "stale", Finding: cidelta.SocketFindingAdverse, Reasons: []string{cidelta.SocketKnownMalware}}
	}
	calls := 0
	x.Prefetch = func(_ context.Context, _ string, items []cidelta.IdentityReading) error {
		calls++
		if len(items) != 1 || items[0].Name != "fix" {
			t.Fatal("not just missing exact identities", items)
		}
		return nil
	}
	got, err := testOrigin().Supplement(t.Context(), w, s, x)
	if err != nil || calls != 1 {
		t.Fatal(err, calls)
	}
	old := got.Results[0].Signals
	if !old.Blocklist.Matched || old.Blocklist.Status != "missing" || old.Blocklist.Reason == "private blocklist detail" || !slices.Contains(old.Socket.Reasons, cidelta.SocketKnownMalware) || !reflect.DeepEqual(old.Grype, partial.Grype) {
		t.Fatal(old)
	}
	tool := got.Results[3].Signals
	if !tool.Blocklist.Matched || !slices.Contains(tool.Socket.Reasons, cidelta.SocketKnownMalware) {
		t.Fatal(tool)
	}
	if got.Results[1].Signals.Socket.Status != "missing" {
		t.Fatal("local policy excused an earlier missing score")
	}
}

func TestSupplementValidatesBeforeAnyLocalOrQuotaWork(t *testing.T) {
	for _, name := range []string{"private-last", "different-watch", "future", "expired", "bad-identity", "duplicate-conflict", "canceled"} {
		t.Run(name, func(t *testing.T) {
			w, s := splitCollection(t)
			x, o := localChecks(), testOrigin()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			x.Blocked = func(string, string) (bool, error) { t.Fatal("consulted before validation"); return false, nil }
			x.Prefetch = func(context.Context, string, []cidelta.IdentityReading) error {
				t.Fatal("charged before validation")
				return nil
			}
			switch name {
			case "private-last":
				o.Public = func(_, name string) bool { return name != "tool" }
			case "different-watch":
				w.Public[0].Priority = true
			case "future":
				o.Clock = func() time.Time { return instant.Add(-time.Second) }
			case "expired":
				o.Clock = func() time.Time { return instant.Add(Lifetime) }
			case "bad-identity":
				s.Results[0].Artifact.Name = "different"
			case "duplicate-conflict":
				s.Results[4].Artifact.SHA256 = Digest([]byte("different"))
			case "canceled":
				cancel()
			}
			got, err := o.Supplement(ctx, w, s, x)
			if err == nil || got.Results != nil {
				t.Fatal("invalid input produced evidence")
			}
		})
	}
}

func TestSupplementInterruptionOrMissingResults(t *testing.T) {
	for _, name := range []string{"partial", "stopped", "expires", "prefetch", "no-op", "clock-step", "outage"} {
		t.Run(name, func(t *testing.T) {
			w, s := splitCollection(t)
			o, x := testOrigin(), localChecks()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			hit := x.Grype
			now := instant.Add(time.Hour)
			o.Clock = func() time.Time { return now }
			x.Grype = func(ctx context.Context, b []cidelta.IdentityReading) []cidelta.AdvisorySignal {
				switch name {
				case "partial":
					return hit(ctx, b[1:])
				case "stopped":
					cancel()
				case "expires":
					now = instant.Add(Lifetime)
				case "clock-step":
					now = instant
				default:
					t.Fatal("unexpected work", name)
				}
				return hit(ctx, b)
			}
			switch name {
			case "prefetch":
				x.Prefetch = func(context.Context, string, []cidelta.IdentityReading) error { return errors.New("batch invalid") }
			case "no-op":
				for _, r := range s.Results {
					if r.Signals != nil {
						*r.Signals = clearSignals()
					}
				}
			case "outage":
				for i, r := range s.Results {
					s.Results[i] = Result{Request: r.Request, Gap: "release_not_listed"}
				}
				x.Socket = func(string, string, string) cidelta.SocketSignal {
					t.Fatal("no releases to score")
					return cidelta.SocketSignal{}
				}
			}
			got, err := o.Supplement(ctx, w, s, x)
			if name == "no-op" || name == "outage" {
				if err != nil || !reflect.DeepEqual(got, s) {
					t.Fatal("refreshed unchanged evidence", err)
				}
			} else if err == nil || got.Results != nil {
				t.Fatal("unexpected evidence", err)
			}
		})
	}
}

func TestSupplementCombinesAdverseSocketReasons(t *testing.T) {
	stale := cidelta.SocketSignal{Status: cidelta.CoverageMissing, Reason: "foreign", Finding: cidelta.SocketFindingAdverse, Reasons: []string{"other"}}
	fresh := cidelta.SocketSignal{Status: cidelta.CoverageComplete, Finding: cidelta.SocketFindingAdverse, Reasons: []string{cidelta.SocketKnownMalware, "other"}}
	for _, order := range [][2]cidelta.SocketSignal{{stale, fresh}, {fresh, stale}} {
		merged := combineScore(order[0], order[1])
		if merged.Finding != cidelta.SocketFindingAdverse || len(merged.Reasons) != 2 || !slices.Contains(merged.Reasons, cidelta.SocketKnownMalware) {
			t.Fatal(merged)
		}
		if got := combineScore(merged, clearSignals().Socket); !reflect.DeepEqual(got, merged) {
			t.Fatal("clean erased adverse", got)
		}
	}
}

func TestSupplementSkippedSocketNeedsTheScannerPolicy(t *testing.T) {
	skipped := cidelta.SocketSignal{Status: cidelta.CoverageSkipped, Reason: "disabled here", Finding: cidelta.SocketFindingNone, Reasons: []string{}}
	missing := missingSignals("no local score").Socket
	clear := clearSignals().Socket
	for _, tc := range []struct {
		label       string
		local, want cidelta.SocketSignal
	}{{"both disabled", skipped, skipped}, {"required on scanner", missing, missing}, {"scanner has a score", clear, clear}} {
		t.Run(tc.label, func(t *testing.T) {
			w, s := splitCollection(t)
			for _, r := range s.Results {
				if r.Signals != nil {
					r.Signals.Socket = skipped
				}
			}
			x := localChecks()
			x.Socket = func(string, string, string) cidelta.SocketSignal { return tc.local }
			got, err := testOrigin().Supplement(t.Context(), w, s, x)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range got.Results {
				if r.Signals != nil && !reflect.DeepEqual(r.Signals.Socket, tc.want) {
					t.Fatalf("got %+v, want %+v", r.Signals.Socket, tc.want)
				}
			}
		})
	}
	w, s := splitCollection(t)
	for _, r := range s.Results {
		if r.Signals != nil {
			r.Signals.Socket = skipped
		}
	}
	x := localChecks()
	batches := 0
	x.Prefetch = func(_ context.Context, eco string, rows []cidelta.IdentityReading) error {
		batches++
		if eco != "npm" || len(rows) != 3 || rows[0].Name != "fix" {
			t.Fatal(eco, rows)
		}
		return nil
	}
	got, err := testOrigin().Supplement(t.Context(), w, s, x)
	if err != nil || batches != 1 || !reflect.DeepEqual(got.Results[1].Signals.Socket, clear) {
		t.Fatal("skipped on the collector but requested on the scanner", err, batches)
	}
}

func TestSupplementReportsTheScannerGrypeGap(t *testing.T) {
	w, s := splitCollection(t)
	o, x := testOrigin(), localChecks()
	o.Clock = func() time.Time { return instant.Add(time.Hour) }
	x.Grype = func(_ context.Context, b []cidelta.IdentityReading) []cidelta.AdvisorySignal {
		out := make([]cidelta.AdvisorySignal, len(b))
		for i := range b {
			out[i] = missingSignals("grype_db_stale").Grype
		}
		return out
	}
	got, err := o.Supplement(t.Context(), w, s, x)
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range got.Results {
		if r.Signals == nil {
			continue
		}
		g := r.Signals.Grype
		if g.Status != cidelta.CoverageMissing || g.Reason != "grype_db_stale" {
			t.Errorf("%d: lost the scanner diagnosis: %+v", i, g)
		}
	}
	if got.ExpiresAt != s.ExpiresAt || s.Results[0].Signals.Grype.Reason != "not_available_here" {
		t.Fatal("changed the original observation or renewed its lifetime")
	}
}
