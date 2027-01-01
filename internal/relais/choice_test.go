package relais

import (
	"slices"
	"testing"

	"github.com/superbiche/safe/internal/relais/requirements"
)

func TestResolvedConstraintsIgnoreOnlyUnchangedRestrictions(t *testing.T) {
	before := requirements.Requirements{
		Root:     []requirements.Rule{{Section: "require", Expression: "^1@stable"}},
		Require:  []string{"<1.0", "^1"},
		Conflict: []string{"<1.1"},
	}
	if got := ResolvedConstraintGap("composer", before, "1.0.0", nil); got != "resolved_root_constraint_mismatch" {
		t.Fatal("a selected target still needs every constraint", got)
	}
	for _, test := range []struct {
		parent, conflict []string
		version, want    string
	}{
		{before.Require, before.Conflict, "1.0.0", ""},
		{[]string{"<1.0", "^1", "~1.0"}, []string{"<1.1", "^2"}, "1.0.0", ""},
		{[]string{"<1.0", "^1", "^2"}, before.Conflict, "1.0.0", "resolved_parent_constraint_mismatch"},
		{before.Require, []string{"<1.1", "^1"}, "1.0.0", "resolved_project_conflict"},
		{before.Require, []string{"^2"}, "", "resolved_project_conflict"},
	} {
		after := before
		after.Require, after.Conflict = test.parent, test.conflict
		if got := ResolvedConstraintGap("composer", after, test.version, &before); got != test.want {
			t.Errorf("%v: %s", test, got)
		}
	}
}

func TestChoiceIndependentOfFeedOrder(t *testing.T) {
	policy := Policy{Ecosystem: "composer", From: "v7.16.3", Tier: TierRoutine}
	req := requirements.Requirements{
		Root:    []requirements.Rule{{Section: "require", Expression: "^7.2"}},
		Require: []string{"^6.3 || ^7.0", "^6.5.8|^7.8.1", "^6.5|^7.4.5|^7.2|^8.0", "^7", "^7.0 || ^8.0", "^7.2", "^7.8", "^7.8.2 || ^8.0"},
	}
	release := func(version string) Option {
		return Option{Version: version, Screening: Screening{Status: NeedsDelta, NormalAgeAt: "2026-01-03T00:00:00Z"}}
	}
	options := []Option{release("7.99.0"), release("7.17.10"), release("7.17.9"), release("v7.20.0"), release("7.16.3"), release("7.15.0"), release("8.0.0"), release("7.21.1-beta.0")}
	options[0].Status = StatusUnavailable
	for range len(options) {
		choice := Choose(policy, req, options, false)
		if choice.Selected() != "v7.20.0" || choice.Normal != choice.Selected() || choice.Expedited != "" {
			t.Fatal(choice)
		}
		incident := policy
		incident.Tier, incident.Advisory = TierEmergency, "CVE-demo"
		if c := Choose(incident, req, options, false); c.Normal != "7.17.9" {
			t.Fatal(c)
		}
		options = append(options[1:], options[0])
	}
}

func TestChoicePrefersNormalFixAndKeepsTheClock(t *testing.T) {
	p := Policy{Ecosystem: "npm", Tier: TierImmediate, From: "1.0.0", Advisory: "CVE-demo"}
	req := requirements.Requirements{Require: []string{"^1.0"}}
	young := Option{Version: "1.0.1", Screening: Screening{NormalAgeAt: "2027-01-02T00:00:00Z", BeforeCooldown: true, Status: NeedsDelta, Reasons: []string{"potential_security_fix"}}}
	sooner := young
	sooner.Version, sooner.NormalAgeAt = "1.1.1", "2027-01-01T22:00:00Z"
	old := Option{Version: "1.2.0", Screening: Screening{NormalAgeAt: "2026-12-29T00:00:00Z", Status: NeedsDelta}}
	c := Choose(p, req, []Option{sooner, young, old}, false)
	if c.Normal != old.Version || c.Expedited != "" || c.Next != sooner.Version || c.NextAt != sooner.NormalAgeAt {
		t.Fatal(c)
	}
	for _, tier := range []string{TierImmediate, TierEmergency} {
		p.Tier = tier
		c = Choose(p, req, []Option{sooner, young}, false)
		if c.Normal != "" || c.Expedited != young.Version || c.Next != sooner.Version || c.Selected() != young.Version {
			t.Fatal(c)
		}
	}
	p.Enforce = true
	if c = Choose(p, req, []Option{young}, false); c.Selected() != "" || c.Next != young.Version {
		t.Fatal(c)
	}
	p.Enforce = false
	p.Tier = TierRoutine
	if c = Choose(p, req, []Option{young}, false); c.Selected() != "" {
		t.Fatal(c)
	}
	p.Tier = TierImmediate
	for _, status := range []string{StatusBlocked, StatusIncomplete, StatusUnavailable, StatusPreparing, StatusWaiting} {
		young.Status = status
		if c = Choose(p, req, []Option{young}, false); c.Selected() != "" || (status == StatusWaiting) != (c.Next != "") {
			t.Fatal(c)
		}
	}
	young.Status = NeedsDelta
	young.NormalAgeAt = ""
	if c = Choose(p, req, []Option{young}, false); c.Selected() != "" || c.Next != "" {
		t.Fatal(c)
	}
}

func TestConstraintExclusionsAndPins(t *testing.T) {
	for _, test := range []struct {
		old, next, root, parent, conflict string
		pins                              bool
		want                              string
	}{
		{"v1.0.0", "1.1.0", "1.0.0", "", "", false, "root_pin_change_required"},
		{"v1.0.0", "1.1.0", "= 1.0.0", "", "", true, ""},
		{"v1.0.0", "1.1.0", "1.2.0", "", "", true, "installed_constraint_mismatch"},
		{"v1.0.0", "1.1.0", "~1.0.0", "", "", true, "outside_root_constraint"},
		{"v1.0.0", "1.1.0", "1.0.0", "1.0.0", "", true, "outside_parent_constraint"},
		{"1.0.0", "1.1.0", "^1", "*", "^1.1", false, "project_conflict"},
		{"1.0.0", "1.1.0", "", "^1", "dev-main", false, "unsupported_constraint"},
		{"1.0.0", "1.1.0", "", "^1", "", false, ""},
		{"1.0.0", "1.1.0", "", "", "", false, "no_project_requirement"},
		{"1.0.0", "v1.0.0", "^1", "", "", false, "not_an_upgrade"},
		{"1.0.0", "v1.0.0.0", "^1", "", "", false, "not_an_upgrade"},
		{"0.5.0", "0.6.0", "*", "", "", false, "major_upgrade_required"},
		{"1.0.0", "2.0.0", "^1 || ^2", "", "", true, "major_upgrade_required"},
		{"1.0.0", "1.1.0-rc.1", "^1", "", "", true, "stable_release_required"},
	} {
		req := requirements.Requirements{}
		if test.root != "" {
			req.Root = []requirements.Rule{{Section: "require", Expression: test.root}}
		}
		if test.parent != "" {
			req.Require = []string{test.parent}
		}
		if test.conflict != "" {
			req.Conflict = []string{test.conflict}
		}
		opt := Option{Version: test.next, Screening: Screening{NormalAgeAt: "2026-12-01T00:00:00Z", Status: NeedsDelta}}
		c := Choose(Policy{From: test.old, Ecosystem: "composer", Tier: TierRoutine}, req, []Option{opt}, test.pins)
		if test.want == "" && c.Selected() != test.next || test.want != "" && (c.Selected() != "" || !slices.Contains(c.Options[0].Excluded, test.want)) {
			t.Errorf("%+v => %+v", test, c)
		}
	}
	for _, item := range [][4]string{{"composer", "= v2.4.0", "2.5.0", "= v2.5.0"}, {"composer", "2.4.0", "v2.5.0", "2.5.0"}, {"npm", "2.4.0", "2.5.0", "2.5.0"}, {"npm", "2.4", "2.5.0", "2.4"}} {
		if got := UpdatedPin(item[0], item[1], item[2]); got != item[3] {
			t.Fatal(item, got)
		}
	}
}
