package relais

import (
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
			result, err := Screen(s.policy, instant(t, testNow), *old, *next, false)
			if err != nil || result.Status != tc.want || result.NormalAgeAt != "2026-01-15T00:00:00Z" || !result.BeforeCooldown {
				t.Fatal(result, err)
			}
		})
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
