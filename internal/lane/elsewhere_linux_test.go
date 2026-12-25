package lane

import (
	"os"
	"path/filepath"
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

type filteredTool struct {
	tool
	seen []string
}

func (f *filteredTool) ForScan(_ *Run, name string, raw []byte) ([]byte, int) {
	f.seen = append(f.seen, name)
	if strings.Contains(string(raw), "secret.test") {
		return []byte(strings.ReplaceAll(string(raw), "secret.test", "omitted")), 1
	}
	return raw, 0
}

func TestScannedFiltersManifestsAndLockfiles(t *testing.T) {
	m := &filteredTool{}
	r, _ := newRun(t, m)
	if err := os.WriteFile(filepath.Join(r.Project, "go.mod"), []byte("module own.test/m\nrequire secret.test/x v1.0.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.Project, "go.sum"), []byte("secret.test/x v1.0.0 h1:abc=\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir, reason := r.scanned()
	if reason != "" || dir == r.Project {
		t.Fatalf("scanned: dir=%q reason=%q", dir, reason)
	}
	for _, name := range []string{"go.mod", "go.sum"} {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if strings.Contains(string(raw), "secret.test") {
			t.Errorf("%s leaked private name: %s", name, raw)
		}
	}
}
