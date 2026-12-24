package lane

import (
	"strings"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/projectlane"
)

func TestOnlyMissingEvidenceAboutNothingNewLeavesABuildToTheOrdinaryGate(t *testing.T) {
	gap := projectlane.Report{Outcome: projectlane.Outcome{Class: projectlane.ClassMissingEvidence}, Coverage: []projectlane.CoverageGap{{Gap: "advisories"}}}
	for what, c := range map[string]struct {
		change func(*Run, *decision)
		want   string
	}{
		"a build on the committed lockfile": {func(*Run, *decision) {}, "advisories"},
		"a command that may not leave":      {func(r *Run, _ *decision) { r.Plan.Fallback = false }, ""},
		"a command that changes files":      {func(r *Run, _ *decision) { r.Plan.Unchanged = false }, ""},
		"another baseline":                  {func(r *Run, _ *decision) { r.base.Kind = "recorded" }, ""},
		"a new artifact": {func(_ *Run, d *decision) {
			d.difference.Introduced = append(d.difference.Introduced, projectlane.Introduced{})
		}, ""},
		"a finding": {func(_ *Run, d *decision) { d.report.Outcome.Class = "" }, ""},
	} {
		r := &Run{}
		r.Plan.Fallback, r.Plan.Unchanged, r.base.Kind = true, true, "committed"
		d := &decision{report: gap}
		c.change(r, d)
		if got := r.onlyGaps(d); got != c.want {
			t.Errorf("%s: %q, not %q", what, got, c.want)
		}
	}
}

func TestABuildWaitsForTheOneThatJudgesItsProject(t *testing.T) {
	first, _ := newRun(t, tool{})
	if stop := first.takeLock(); stop != nil {
		t.Fatal(stop.Stake)
	}
	second, _ := newRun(t, tool{})
	second.Project = first.Project
	if stop := second.takeLock(); stop == nil || !strings.Contains(stop.Stake, "holds this project's lock") {
		t.Fatalf("a command without patience: %+v", stop)
	}
	second.unlock()
	second.Plan.Patience = time.Minute
	time.AfterFunc(60*time.Millisecond, first.unlock)
	if stop := second.takeLock(); stop != nil {
		t.Fatal(stop.Stake)
	}
	second.unlock()
}
