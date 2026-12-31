package sas

import (
	"slices"
	"testing"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/projectlane"
)

func TestReportCoverageKeepsFindingsAndGapsVisible(t *testing.T) {
	w, s := example(t)
	pub, priv := testKey(t)
	a := s.Results[0].Signals
	a.OSV.Advisories = []cidelta.AdvisoryHit{{ID: "GHSA-example", Severity: "high", Aliases: []string{}}}
	a.Socket = missingSignals("unavailable").Socket
	s.Results[1].Signals.Grype = missingSignals("unavailable").Grype
	for count, want := range []string{"partial", "partial", "none"} {
		if count > 0 {
			s.Results[count-1] = Result{Request: w.Public[count-1], Gap: "registry_or_archive_unavailable"}
		}
		raw, err := Sign(s, w, priv, instant, allowed)
		if err != nil {
			t.Fatal(err)
		}
		v, err := Verify(raw, pub, platform, instant, allowed)
		if err != nil {
			t.Fatal(err)
		}
		feed, err := v.Report(projectlane.ReleasePolicy{}, noBlock)
		if err != nil {
			t.Fatal(err)
		}
		if feed.Availability != want || feed.Requested != 3 || feed.Observed != 2-count {
			t.Errorf("availability: %+v", feed.ReleaseCounts)
		}
		if count == 0 {
			if got := feed.Candidates[0]; got.Checks != "findings" || !got.HasFindings || !slices.Equal(got.CoverageGaps, []string{"socket:missing"}) {
				t.Errorf("hidden finding or gap: %+v", got)
			}
			if got := feed.Candidates[1]; got.Checks != "incomplete" || got.HasFindings || !slices.Equal(got.CoverageGaps, []string{"grype:missing"}) {
				t.Errorf("missing evidence: %+v", got)
			}
			blocked, err := v.Report(projectlane.ReleasePolicy{}, func(string, string) (bool, error) { return true, nil })
			if err != nil || blocked.Candidates[0].Checks != "blocked" || !blocked.Candidates[0].HasFindings {
				t.Error("a local block must win", err)
			}
		}
		if got := feed.Candidates[2]; got.HasFindings || got.Checks != s.Results[2].Gap || !slices.Equal(got.CoverageGaps, []string{s.Results[2].Gap}) {
			t.Errorf("lost release gap: %+v", got)
		}
	}
}
