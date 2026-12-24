//go:build linux

package projectlane

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// layoutFx is a project whose manager installs in vendor/, with the project's
// own code in src/.
func layoutFx(t *testing.T) *bindFx {
	t.Helper()
	f := newBindFx(t)
	put(t, f.project+"/plan.json", "{}", 0o644)
	put(t, f.project+"/plan.lock", "old", 0o644)
	put(t, f.project+"/vendor/a/a/code", "old", 0o644)
	put(t, f.project+"/src/ours", "ours", 0o644)
	f.req.Publish = []File{{Rel: "plan.json", Content: []byte(`{"new":1}`)}, {Rel: "plan.lock", Content: []byte("new")}}
	f.req.Copy, f.req.Selection = nil, Selection{}
	f.req.Live = map[string]string{"plan.json": sum("{}"), "plan.lock": sum("old"), "other.lock": "absent"}
	f.command(`echo ran > "$MARK"; mkdir -p vendor/a/a && cat plan.lock src/ours > vendor/a/a/code`)
	f.req.Layout = &TreeLayout{Root: "vendor", Absent: []string{"other.lock"}, Links: []string{"src", "gone"}, Assumptions: []string{"ours"},
		Check: func(_ context.Context, trees map[string]string) (TreeReport, error) {
			raw, err := os.ReadFile(trees[""] + "/a/a/code")
			if err != nil {
				return TreeReport{}, err
			}
			report := TreeReport{Checked: 1, Present: []TreePresent{{Name: "a/a", Version: "1.0.0", Path: "vendor/a/a"}}}
			if string(raw) != "newours" {
				report.Problems = []TreeProblem{{Path: "vendor/a/a", Problem: TreeWrongOrigin}}
			}
			return report, nil
		}}
	return f
}

func TestBindPublishesATreeTheManagersOwnCheckAccepts(t *testing.T) {
	f := layoutFx(t)
	report := f.bind()
	wantOutcome(t, report, OutcomePublished, ExitPublished)
	for rel, want := range map[string]string{"plan.json": `{"new":1}`, "plan.lock": "new", "vendor/a/a/code": "newours", "src/ours": "ours", "node_modules/old/data": "old tree content"} {
		if raw, err := os.ReadFile(filepath.Join(f.project, rel)); err != nil || string(raw) != want {
			t.Errorf("%s: %q %v", rel, raw, err)
		}
	}
	if info, err := os.Lstat(f.project + "/src"); err != nil || !info.IsDir() {
		t.Errorf("the project's own code was replaced: %v %v", info, err)
	}
	v := report.Verification
	if !v.Ok || v.SchemaVersion != TreeSchema || len(v.PresentAll) != 1 || v.Problems == nil || report.Assumptions[0] != "ours" || strings.Contains(strings.Join(report.Assumptions, " "), "npm") {
		t.Errorf("the report is not whole: %+v %v", v, report.Assumptions)
	}
	noStaging(t, f.project)
}

func TestBindPublishesNothingTheManagersOwnCheckRefuses(t *testing.T) {
	for what, change := range map[string]func(*bindFx){
		"another tree": func(f *bindFx) { f.command(`mkdir -p vendor/a/a && echo other > vendor/a/a/code`) },
		"no tree":      func(f *bindFx) { f.command(`true`) },
		"a check that fails": func(f *bindFx) {
			f.req.Layout.Check = func(context.Context, map[string]string) (TreeReport, error) {
				return TreeReport{}, errors.New("unreadable")
			}
		},
	} {
		f := layoutFx(t)
		change(f)
		before := snapshot(t, f.project)
		report := f.bind()
		wantOutcome(t, report, OutcomeVerificationFailed, ExitVerificationFailed)
		if report.Verification != nil && (report.Verification.Ok || len(report.Verification.Present) != 0) {
			t.Errorf("%s: a tree with a problem vouches for %+v", what, report.Verification)
		}
		sameSnapshot(t, before, snapshot(t, f.project))
	}
}

func TestBindPublishesATreeForEachMember(t *testing.T) {
	f := layoutFx(t)
	put(t, f.project+"/packages/one/keep", "x", 0o644)
	put(t, f.project+"/packages/two/vendor/old", "x", 0o644)
	f.req.Layout.Links = nil
	f.req.Layout.Members = []string{"packages/two", "packages/one"}
	f.command(`mkdir -p vendor packages/one/vendor packages/two && echo new > packages/one/vendor/new`)
	var seen map[string]string
	f.req.Layout.Check = func(_ context.Context, trees map[string]string) (TreeReport, error) {
		seen = trees
		return TreeReport{}, nil
	}
	wantOutcome(t, f.bind(), OutcomePublished, ExitPublished)
	if _, two := seen["packages/two"]; len(seen) != 2 || two {
		t.Errorf("the check saw %v", seen)
	}
	if raw, err := os.ReadFile(f.project + "/packages/one/vendor/new"); err != nil || string(raw) != "new\n" {
		t.Errorf("the member's tree: %q %v", raw, err)
	}
	if _, err := os.Lstat(f.project + "/packages/two/vendor"); !os.IsNotExist(err) {
		t.Errorf("a tree the plan does not have is still there: %v", err)
	}
}

func TestBindRefusesALayoutItCannotHold(t *testing.T) {
	for what, change := range map[string]func(*bindFx){
		"a tree below another directory": func(f *bindFx) { f.req.Layout.Root = "lib/vendor" },
		"a tree above the project":       func(f *bindFx) { f.req.Layout.Root = ".." },
		"no check":                       func(f *bindFx) { f.req.Layout.Check = nil },
		"a competing lockfile":           func(f *bindFx) { f.req.Live["other.lock"] = sum("x") },
		"a judged file in the tree":      func(f *bindFx) { f.req.Publish[0].Rel = "vendor/plan.json"; f.req.Live["vendor/plan.json"] = "absent" },
		"a link out of the project":      func(f *bindFx) { f.req.Layout.Links = []string{".."} },
		"a link to the tree":             func(f *bindFx) { f.req.Layout.Links = []string{"vendor"} },
		"a link over a judged file":      func(f *bindFx) { f.req.Layout.Links = []string{"plan.lock"} },
		"a member in the tree":           func(f *bindFx) { f.req.Layout.Members = []string{"vendor/a"} },
		"a link the project made": func(f *bindFx) {
			if err := os.Symlink("/etc", f.project+"/elsewhere"); err != nil {
				t.Fatal(err)
			}
			f.req.Layout.Links = []string{"elsewhere"}
		},
	} {
		f := layoutFx(t)
		change(f)
		before := snapshot(t, f.project)
		if report := f.bind(); report.Outcome != OutcomeRefused || f.ran() {
			t.Errorf("%s: %s (%s), ran %v", what, report.Outcome, report.Detail, f.ran())
		}
		sameSnapshot(t, before, snapshot(t, f.project))
	}
}

func TestBindPublishesTheFilesOfAManagerWithoutATree(t *testing.T) {
	f := layoutFx(t)
	f.req.FilesOnly, f.req.Argv, f.req.Env, f.req.Layout.Links = true, nil, nil, nil
	wantOutcome(t, f.bind(), OutcomePublished, ExitPublished)
	if raw, _ := os.ReadFile(f.project + "/vendor/a/a/code"); string(raw) != "old" {
		t.Errorf("the tree was touched: %q", raw)
	}
}
