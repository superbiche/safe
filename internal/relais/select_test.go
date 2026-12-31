package relais

import (
	"slices"
	"testing"

	"github.com/superbiche/safe/internal/cidelta"
)

func TestPreselectionChecksTheScopedFixBeforeAgeFiltering(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(*Policy, *cidelta.IdentityReading)
		want string
	}{
		"emergency":                    {func(p *Policy, _ *cidelta.IdentityReading) { p.To = "" }, NeedsDelta},
		"advisory alias":               {func(p *Policy, _ *cidelta.IdentityReading) { p.Advisory = aliasID }, NeedsDelta},
		"routine compatibility update": {func(p *Policy, _ *cidelta.IdentityReading) { p.Tier, p.Advisory, p.ExposureAt = TierRoutine, "", "" }, StatusWaiting},
		"enforcement":                  {func(p *Policy, _ *cidelta.IdentityReading) { p.Enforce = true }, StatusWaiting},
		"advisory not yet observed":    {func(p *Policy, _ *cidelta.IdentityReading) { p.Advisory = "DEMO-other" }, StatusIncomplete},
		"unchanged advisory under alias": {func(_ *Policy, c *cidelta.IdentityReading) {
			c.Signals.Grype.Advisories = []cidelta.AdvisoryHit{hit(aliasID, "high")}
		}, StatusUnavailable},
		"early disclosure": {func(p *Policy, _ *cidelta.IdentityReading) {
			p.Tier, p.ExposureAt, p.DisclosedAt, p.AnnouncedFor = TierImmediate, "", "2026-01-08T10:00:00Z", "2026-01-10T00:00:00Z"
		}, NeedsDelta},
		"revised notice": {func(p *Policy, _ *cidelta.IdentityReading) {
			p.Tier, p.ExposureAt, p.AnnouncedFor = TierImmediate, "", "2026-01-08T05:00:00Z"
		}, StatusPreparing},
		"harmful introduction": {func(_ *Policy, c *cidelta.IdentityReading) {
			c.Signals.OSV.Advisories = []cidelta.AdvisoryHit{hit("DEMO-new", "high")}
		}, StatusBlocked},
		"informational introduction": {func(_ *Policy, c *cidelta.IdentityReading) {
			c.Signals.OSV.Advisories = []cidelta.AdvisoryHit{hit("DEMO-new", "low")}
		}, NeedsDelta},
		"missing scanner": {func(_ *Policy, c *cidelta.IdentityReading) {
			c.Signals.Grype.Status, c.Signals.Grype.Reason = "missing", "offline"
		}, StatusIncomplete},
		"blocklist": {func(_ *Policy, c *cidelta.IdentityReading) {
			c.Signals.Blocklist.Matched = true
			c.Signals.Blocklist.Reasons = []string{"operator"}
		}, StatusBlocked},
	} {
		t.Run(name, func(t *testing.T) {
			s := fixScenario()
			old, next := s.readings["demo-child@2.0.0"], s.readings["demo-child@2.0.1"]
			tc.edit(&s.policy, next)
			result, err := Screen(s.policy, instant(t, testNow), *old, *next, SelectionChecks{})
			if err != nil || result.Status != tc.want || result.NormalAgeAt != "2026-01-15T00:00:00Z" || !result.BeforeCooldown {
				t.Fatal(result, err)
			}
		})
	}
}

func TestMissingBaselineCannotEstablishIntroduction(t *testing.T) {
	s := fixScenario()
	old := s.readings["demo-child@2.0.0"]
	old.Signals.Grype = cidelta.AdvisorySignal{Status: cidelta.CoverageMissing, Reason: "offline", Advisories: []cidelta.AdvisoryHit{}}
	next := s.readings["demo-child@2.0.1"]
	next.Signals.OSV.Advisories = []cidelta.AdvisoryHit{hit("DEMO-new", "high")}
	got, err := Screen(s.policy, instant(t, testNow), *old, *next, SelectionChecks{})
	if err != nil || got.Status != StatusIncomplete || !slices.Contains(got.Reasons, "evidence_coverage_gap") ||
		slices.Contains(got.Reasons, "introduced_adverse_advisory") {
		t.Fatal(got, err)
	}
}

func TestExposureIsScopedToKnownVersionsOfTheSamePackage(t *testing.T) {
	s := fixScenario()
	old, fixed := *s.readings["demo-child@2.0.0"], *s.readings["demo-child@2.0.1"]
	check := func(want string, row cidelta.IdentityReading, others ...cidelta.IdentityReading) {
		t.Helper()
		if got := PackageExposure(aliasID, row, others); got != want {
			t.Fatalf("want %s, got %s", want, got)
		}
	}
	check("affected", old)
	check("unverified", fixed)
	check("not_affected", fixed, old)
	other := old
	other.Name = "other"
	check("unverified", fixed, other)
	other = old
	other.Ecosystem = "other"
	check("unverified", fixed, other)
	gap := &cidelta.AdvisorySignal{Status: cidelta.CoverageMissing, Reason: "unavailable", Advisories: []cidelta.AdvisoryHit{}}
	fixed.Signals.Packagist = gap
	old.Signals.Packagist = gap
	check("unverified", fixed, old)
	check("affected", old)
	if PackageExposure("", fixed, nil) != "not_applicable" {
		t.Fatal("no scoped advisory")
	}
}

func TestAgeDoesNotTurnAnAffectedReleaseIntoAFix(t *testing.T) {
	s := fixScenario()
	s.reading("demo-child@2.0.1", oldPub, hit(aliasID, "critical"))
	d := s.plan(t)
	if d.Prepared.Status == StatusReady || d.State == StateClosed {
		t.Fatal("age alone qualified a still-affected version", d)
	}
	has(t, "removal", d.Prepared.Reasons, "candidate_still_affected")
	eq(t, "mitigate while candidate remains affected", d.Mitigation.Status, MitigationRecommended)
}

func TestPreselectionChecksWatchedExecutables(t *testing.T) {
	for _, test := range []struct{ label, want string }{
		{"same advisory", StatusUnavailable}, {"new advisory on alias", StatusBlocked},
		{"malware", StatusBlocked}, {"missing", StatusIncomplete}, {"young", StatusWaiting}, {"immediate", NeedsDelta},
	} {
		t.Run(test.label, func(t *testing.T) {
			s := fixScenario()
			old := s.readings["demo-child@2.0.0"]
			next := s.reading("demo-child@2.0.1", oldPub)
			exe := s.reading("demo-child@2.0.1-linux-x64", youngPub)
			switch test.label {
			case "same advisory":
				exe.Signals.Grype.Advisories = []cidelta.AdvisoryHit{hit(aliasID, "critical")}
			case "new advisory on alias":
				exe.Signals.OSV.Advisories = []cidelta.AdvisoryHit{hit("DEMO-new", "high")}
			case "malware":
				exe.Signals.OSV.Advisories = []cidelta.AdvisoryHit{{ID: "MAL-2026-1", Severity: "critical", Malware: true, Aliases: []string{}}}
			case "missing":
				exe.Signals.Socket = cidelta.SocketSignal{Status: "missing", Reason: "cache miss", Finding: "none", Reasons: []string{}}
			case "young":
				s.policy.Enforce = true
			case "immediate":
				s.policy.Tier, s.policy.ExposureAt, s.policy.DisclosedAt = TierImmediate, "", "2026-01-08T01:00:00Z"
			}
			checks := SelectionChecks{Companions: []cidelta.IdentityReading{*exe}}
			result, err := Screen(s.policy, instant(t, testNow), *old, *next, checks)
			if err != nil || result.Status != test.want || !result.BeforeCooldown || result.NormalAgeAt != "2026-01-15T00:00:00Z" {
				t.Fatal(result, err)
			}
		})
	}
}
