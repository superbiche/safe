package sas

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/sas/catalog"
)

func TestWatchPriorityIsOptionalAndStrict(t *testing.T) {
	for member, want := range map[string]int{``: 0, `,"priority":false`: 0, `,"priority":true`: 1, `,"priority":null`: -1, `,"PRIORITY":false`: -1, `,"priority":true,"priority":false`: -1, `,"version":""`: -1} {
		w, err := ParseWatch([]byte(`{"schema_version":1,"ecosystem":"npm","platform":"linux/amd64","public":[{"name":"fix"` + member + `}]}`))
		if (err != nil) != (want < 0) || err == nil && (len(w.Public) != 1 || w.Public[0].Priority != (want == 1)) {
			t.Error(member, w, err)
		}
	}
}

func TestReportCannotChangeASubsequentBinding(t *testing.T) {
	v, prev, next := observed(t, "npm", "acme")
	report, err := v.Report(projectlane.ReleasePolicy{}, noBlock)
	if err != nil {
		t.Fatal(err)
	}
	report.Snapshot.Results[0].Signals.OSV.Advisories[0].ID = "OTHER-0001"
	report.Snapshot.Results[1].Artifact.Source = "https://example.invalid"
	b, err := v.Bind(lock(prev), lock(next), instant, "", noBlock)
	if err != nil || b.Evidence.Identities[0].Signals.OSV.Advisories[0].ID != "GHSA-example" {
		t.Fatal("report changed a verified claim", err)
	}
}

func TestGapKindsSurviveSigning(t *testing.T) {
	for cause, gap := range map[error]string{
		catalog.ErrRateLimited: "registry_or_archive_rate_limited",
		catalog.ErrUnlisted:    "release_not_listed", catalog.ErrUnavailable: "registry_or_archive_unavailable", catalog.ErrMetadata: "unverified_registry_metadata",
		catalog.ErrIntegrity: "archive_integrity_mismatch", catalog.ErrStage: "unverified_staged_archive", catalog.ErrUnsupported: "unsupported_release",
	} {
		o := testOrigin()
		o.Lookup = func(context.Context, string, Target, time.Time) (Artifact, error) {
			return Artifact{}, fmt.Errorf("%w: do not publish", cause)
		}
		w := Watch{SchemaVersion: 1, Platform: platform, Ecosystem: "npm", Public: []Target{{Name: "fix", Version: "1.2.3"}}}
		s, err := o.Collect(t.Context(), w)
		if err != nil || s.Results[0].Gap != gap {
			t.Fatal(gap, err)
		}
		pub, priv := testKey(t)
		raw, err := Sign(s, w, priv, instant, allowed)
		if err != nil {
			t.Fatal(err)
		}
		v, err := Verify(raw, pub, platform, instant, allowed)
		if err != nil || v.snapshot.Results[0].Gap != gap {
			t.Fatal(gap, err)
		}
	}
}

func TestRateLimitStopsQueuedWork(t *testing.T) {
	o := testOrigin()
	w := Watch{SchemaVersion: 1, Platform: platform, Ecosystem: "composer"}
	for i := range 50 {
		w.Public = append(w.Public, Target{Name: fmt.Sprintf("test/package-%d", i)})
	}
	var calls atomic.Int32
	o.Lookup = func(context.Context, string, Target, time.Time) (Artifact, error) {
		calls.Add(1)
		return Artifact{}, catalog.ErrRateLimited
	}
	s, err := o.Collect(t.Context(), w)
	if err != nil || calls.Load() > 4 || calls.Load() == 0 || len(s.Results) != len(w.Public) {
		t.Fatalf("calls=%d, err=%v", calls.Load(), err)
	}
	for _, r := range s.Results {
		if r.Gap != "registry_or_archive_rate_limited" {
			t.Fatalf("missing explicit gap: %s", r.Gap)
		}
	}
}

func TestLargeWatchWithExplicitCapacity(t *testing.T) {
	w := Watch{SchemaVersion: 1, Platform: platform, Ecosystem: "npm"}
	for i := range maxTargets {
		w.Public = append(w.Public, Target{Name: fmt.Sprintf("item-%d", i), Version: "1.0.0"})
	}
	s, err := testOrigin().Collect(t.Context(), w)
	if err != nil || len(s.Results) != maxTargets {
		t.Fatal(err)
	}
	pub, priv := testKey(t)
	signed, err := Sign(s, w, priv, instant, allowed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(signed, pub, platform, instant, allowed); err != nil {
		t.Fatal(err)
	}
	w.Public = append(w.Public, Target{Name: "extra"})
	if w.Check(instant, allowed) == nil {
		t.Fatal("unbounded batch")
	}
}

func TestMalwareOutranksMissingScores(t *testing.T) {
	var c Candidate
	s := missingSignals("unavailable")
	s.OSV.Advisories = []cidelta.AdvisoryHit{{ID: "MAL-2026-001", Malware: true, Severity: "critical", Aliases: []string{}}}
	c.summarize(s)
	if c.Checks != "blocked" || !c.HasFindings || len(c.CoverageGaps) == 0 {
		t.Fatal("malware was hidden behind an outage")
	}
	s = missingSignals("unavailable")
	s.Socket.Reasons = []string{cidelta.SocketKnownMalware}
	c.summarize(s)
	if c.Checks != "blocked" || !c.HasFindings || len(c.CoverageGaps) == 0 {
		t.Fatal("socket malware was hidden behind an outage")
	}
}
