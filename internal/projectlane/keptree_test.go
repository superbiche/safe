//go:build linux

package projectlane

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// keptFx is a project that a transaction has installed: vendor/ has a folder
// for each word of plan.lock, and the manager's record in vendor/.state. The
// manager works as they do: it leaves a folder that is there alone.
func keptFx(t *testing.T) *bindFx {
	t.Helper()
	f := layoutFx(t)
	f.req.Layout.Links = nil
	f.req.Layout.Key, f.req.Layout.Mark = "key", ".state"
	f.req.Layout.Check = func(_ context.Context, trees map[string]string) (TreeReport, error) {
		report := TreeReport{Checked: 1}
		entries, err := os.ReadDir(trees[""])
		var found []string
		for _, entry := range entries {
			if !strings.HasPrefix(entry.Name(), ".") {
				found = append(found, entry.Name())
			}
		}
		if raw, _ := os.ReadFile(f.project + "/want"); !slices.Equal(found, strings.Fields(string(raw))) {
			report.Problems = []TreeProblem{{Path: "vendor", Problem: "extra"}}
		}
		return report, err
	}
	f.command(`echo ran >> "$MARK"; mkdir -p vendor; for name in $(cat plan.lock); do test -d vendor/$name || { mkdir vendor/$name; echo new > vendor/$name/package.json; }; done
		for at in vendor/*; do grep -qw "${at#vendor/}" plan.lock || rm -r "$at"; done; cat plan.lock > vendor/.state`)
	f.plan("one two", map[string]string{"one": "1", "two": "2"})
	wantOutcome(t, f.bind(), OutcomePublished, ExitPublished)
	f.judged()
	put(t, f.project+"/vendor/one/built", "by a script", 0o755)
	put(t, f.project+"/vendor/.cache/big", "x", 0o644)
	put(t, f.project+"/vendor/.tool/made", "x", 0o644)
	os.Remove(f.mark)
	return f
}

// plan asks for a tree with these folders.
func (f *bindFx) plan(names string, artifacts map[string]string) {
	f.req.Publish = []File{{Rel: "plan.json", Content: []byte("{}")}, {Rel: "plan.lock", Content: []byte(names)}}
	f.req.Layout.Artifacts = artifacts
	put(f.t, f.project+"/want", names, 0o644)
}

// judged reads the live files again, as the next command does.
func (f *bindFx) judged() {
	for _, name := range []string{"plan.json", "plan.lock"} {
		raw, _ := os.ReadFile(f.project + "/" + name)
		f.req.Live[name] = sum(string(raw))
	}
}

func (f *bindFx) built() bool {
	raw, _ := os.ReadFile(f.project + "/vendor/one/built")
	return string(raw) == "by a script"
}

func TestATreeThatIsThereIsKept(t *testing.T) {
	f := keptFx(t)
	before := snapshot(t, f.project)
	report := f.bind()
	wantOutcome(t, report, OutcomePublished, ExitPublished)
	if f.ran() || report.Reason != ReasonKept || report.Verification == nil || !report.Verification.Ok || report.Install.Ran {
		t.Errorf("ran %v, %+v", f.ran(), report)
	}
	sameSnapshot(t, before, snapshot(t, f.project))
	noStaging(t, f.project)
}

func TestATreeThatIsNotKnownIsInstalled(t *testing.T) {
	for what, change := range map[string]func(*bindFx){
		"another plan":        func(f *bindFx) { f.req.Layout.Key = "other" },
		"no key":              func(f *bindFx) { f.req.Layout.Key = "" },
		"a file to publish":   func(f *bindFx) { f.req.Publish[0].Content = []byte(`{"new":1}`) },
		"written again":       func(f *bindFx) { put(f.t, f.project+"/vendor/.state", "one two", 0o644) },
		"no record in it":     func(f *bindFx) { os.Remove(f.project + "/vendor/.state") },
		"no tree":             func(f *bindFx) { os.RemoveAll(f.project + "/vendor") },
		"something else too":  func(f *bindFx) { put(f.t, f.project+"/vendor/foreign/x", "x", 0o644) },
		"a folder is missing": func(f *bindFx) { os.RemoveAll(f.project + "/vendor/two") },
		"a copy of it": func(f *bindFx) {
			os.Mkdir(f.project+"/copy", 0o755)
			if err := copyTree(context.Background(), f.project+"/vendor", f.project+"/copy"); err != nil {
				f.t.Fatal(err)
			}
			os.RemoveAll(f.project + "/vendor")
			os.Rename(f.project+"/copy", f.project+"/vendor")
		},
		"a record that was changed": func(f *bindFx) {
			dir := f.records()
			for _, name := range dir {
				raw, _ := os.ReadFile(name)
				os.WriteFile(name, []byte(strings.Replace(string(raw), `"key"`, `"KEY"`, 1)), 0o600)
			}
			if len(dir) != 1 {
				f.t.Fatalf("%d records", len(dir))
			}
		},
	} {
		f := keptFx(t)
		change(f)
		report := f.bind()
		if report.Outcome != OutcomePublished || !f.ran() || report.Reason == ReasonKept {
			t.Errorf("%s: %s (%s), ran %v", what, report.Outcome, report.Detail, f.ran())
		}
		if entries, _ := filepath.Glob(f.project + "/vendor/[^.]*"); len(entries) != 2 {
			t.Errorf("%s: the tree has %v", what, entries)
		}
		noStaging(t, f.project)
	}
}

func (f *bindFx) records() (files []string) {
	filepath.WalkDir(f.req.StateDir, func(name string, entry os.DirEntry, err error) error {
		if err == nil && entry.Type().IsRegular() && filepath.Base(filepath.Dir(name)) == "installed-vendor" {
			files = append(files, name)
		}
		return nil
	})
	return files
}

func TestAnInstallationStartsFromTheTree(t *testing.T) {
	f := keptFx(t)
	f.req.Layout.Key = "next"
	f.plan("one three", map[string]string{"one": "1", "three": "3"})
	report := f.bind()
	wantOutcome(t, report, OutcomePublished, ExitPublished)
	if !f.ran() || !f.built() {
		t.Errorf("ran %v, what was built is there: %v", f.ran(), f.built())
	}
	if info, err := os.Stat(f.project + "/vendor/one/built"); err != nil || info.Mode().Perm() != 0o755 {
		t.Errorf("its mode: %v %v", info, err)
	}
	for name, want := range map[string]bool{"three": true, "two": false, ".tool/made": true, ".cache": false} {
		if _, err := os.Lstat(f.project + "/vendor/" + name); (err == nil) != want {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, want := range map[string]bool{"one": true, "three": false} {
		at := "vendor/" + name + "/package.json"
		if got := report.Carried[at] != "" && report.Carried[at] == FileIdentity(f.project+"/"+at); got != want {
			t.Errorf("%s was carried over: %v", name, got)
		}
	}
	noStaging(t, f.project)
	os.Remove(f.mark)
	f.judged()
	if report := f.bind(); report.Reason != ReasonKept || f.ran() {
		t.Errorf("the new tree is not known: %+v", report)
	}
}

func TestAnInstallationStartsAfresh(t *testing.T) {
	for what, change := range map[string]func(*bindFx){
		"another artifact of a version": func(f *bindFx) { f.req.Layout.Artifacts["one"] = "other" },
		// The manager does not take away what it did not put there: the first
		// check fails, and a whole installation follows.
		"a folder nobody knows": func(f *bindFx) {
			put(f.t, f.project+"/vendor/foreign/x", "x", 0o644)
			f.req.Argv[2] = strings.Replace(f.req.Argv[2], "for at in", "test ! -d vendor/foreign || exit 0; for at in", 1)
		},
		"a special file": func(f *bindFx) {
			if err := syscall.Mkfifo(f.project+"/vendor/one/pipe", 0o600); err != nil {
				f.t.Skip(err)
			}
		},
	} {
		f := keptFx(t)
		f.req.Layout.Key = "next"
		f.plan("one three", map[string]string{"one": "1", "three": "3"})
		change(f)
		report := f.bind()
		wantOutcome(t, report, OutcomePublished, ExitPublished)
		if f.built() || len(report.Carried) > 0 {
			t.Errorf("%s: what was built is there: %v, carried %v", what, f.built(), report.Carried)
		}
		if entries, _ := filepath.Glob(f.project + "/vendor/[^.]*"); len(entries) != 2 {
			t.Errorf("%s: the tree has %v", what, entries)
		}
		noStaging(t, f.project)
	}
}

func TestAKnownTreeCopiedToAnotherProject(t *testing.T) {
	f := keptFx(t)
	known := FindTree(f.req.StateDir, f.project, "vendor")
	if known == nil || !known.Is(FindTree(f.req.StateDir, f.project, "vendor")) {
		t.Fatal("the tree is not known")
	}
	other := evalDir(t)
	if FindTree(f.req.StateDir, other, "vendor") != nil {
		t.Error("a project without a tree has a known one")
	}
	if err := os.Mkdir(other+"/vendor", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := copyTree(context.Background(), f.project+"/vendor", other+"/vendor"); err != nil {
		t.Fatal(err)
	}
	if FindTree(f.req.StateDir, other, "vendor") != nil {
		t.Error("a copy is known without a record")
	}
	if err := known.Copied(f.req.StateDir, other); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"plan.json", "plan.lock"} {
		raw, _ := os.ReadFile(f.project + "/" + name)
		put(t, other+"/"+name, string(raw), 0o644)
	}
	f.req.Project = other
	lock, err := os.Open(other)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	f.req.Lock = LockMode{FD: int(lock.Fd())}
	if report := f.bind(); report.Reason != ReasonKept || f.ran() {
		t.Errorf("the copy is not kept: %s %s", report.Outcome, report.Detail)
	}
	var none *KnownTree
	if none.Is(known) || known.Is(none) {
		t.Error("no record is a record")
	}
}

func TestAnAnswerIsForOneQuestion(t *testing.T) {
	state, project := evalDir(t), evalDir(t)
	if err := os.Chmod(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if got := ReadAnswer(state, project, "plan", "a"); got != nil {
		t.Errorf("an answer from nowhere: %q", got)
	}
	for i, asked := range []string{"a", "b"} {
		if err := RecordAnswer(state, project, "plan", asked, fmt.Appendf(nil, "said %d\nmore", i)); err != nil {
			t.Fatal(err)
		}
	}
	for asked, want := range map[string]string{"b": "said 1\nmore", "a": "", "": ""} {
		if got := ReadAnswer(state, project, "plan", asked); string(got) != want {
			t.Errorf("%q: %q", asked, got)
		}
	}
}

func TestAFailedInstallationIsRepairedOnce(t *testing.T) {
	for _, known := range []bool{true, false} {
		for _, helps := range []bool{true, false} {
			f := keptFx(t)
			if f.req.Layout.Key = "next"; !known {
				f.req.Layout.Mark = "another"
			}
			broken := evalDir(t) + "/broken"
			put(t, broken, "x", 0o644)
			f.req.Argv[2] = "test ! -e " + broken + " || exit 3; " + f.req.Argv[2]
			tries := 0
			f.req.Layout.Repair = func() bool {
				tries++
				return helps && os.Remove(broken) == nil
			}
			report := f.bind()
			if want := map[bool]string{true: OutcomePublished, false: OutcomeInstallFailed}[helps]; report.Outcome != want || tries != 1 {
				t.Errorf("known tree %v, repaired %v: %s after %d tries: %s", known, helps, report.Outcome, tries, report.Detail)
			}
			noStaging(t, f.project)
		}
	}
}

// A manager that writes no record of its tree: the lane knows the tree by the
// manifests in it.
func TestATreeIsKnownByItsPackages(t *testing.T) {
	f := keptFx(t)
	f.req.Layout.Key, f.req.Layout.Mark = "files", ""
	f.req.Layout.Files = func() []string { return []string{"vendor/one/package.json", "vendor/two/package.json"} }
	wantOutcome(t, f.bind(), OutcomePublished, ExitPublished)
	f.judged()
	os.Remove(f.mark)
	if report := f.bind(); report.Reason != ReasonKept || f.ran() {
		t.Errorf("the tree is not kept: %+v", report)
	}
	put(t, f.project+"/vendor/one/built", "by a script", 0o755)
	f.plan("one three two", map[string]string{"one": "1", "two": "2", "three": "3"})
	f.req.Layout.Key = "another"
	if report := f.bind(); report.Outcome != OutcomePublished || !f.built() || !f.ran() {
		t.Errorf("an installation does not start from it: %+v", report)
	}
	f.judged()
	os.Remove(f.mark)
	// The same bytes, written by somebody else.
	raw, _ := os.ReadFile(f.project + "/vendor/two/package.json")
	os.Remove(f.project + "/vendor/two/package.json")
	put(t, f.project+"/vendor/two/package.json", string(raw), 0o644)
	if report := f.bind(); report.Reason == ReasonKept || !f.ran() {
		t.Errorf("a tree that somebody changed is kept: %+v", report)
	}
}

func TestFreshAndNoSeedControlReuseOfKnownTrees(t *testing.T) {
	f := keptFx(t)
	f.req.Layout.NoSeed = true
	wantOutcome(t, f.bind(), OutcomePublished, ExitPublished)
	f.judged()
	os.Remove(f.mark)
	if report := f.bind(); report.Reason != ReasonKept || f.ran() {
		t.Errorf("NoSeed prevented keeping an unchanged tree: %+v", report)
	}
	put(t, f.project+"/vendor/one/built", "by a script", 0o755)
	f.req.Layout.Key = "next"
	if report := f.bind(); report.Outcome != OutcomePublished || f.built() || !f.ran() {
		t.Errorf("NoSeed seeded from the earlier tree: %+v (built=%v)", report, f.built())
	}
	f.judged()
	os.Remove(f.mark)
	f.req.Layout.Fresh = true
	if report := f.bind(); report.Outcome != OutcomePublished || report.Reason == ReasonKept || !f.ran() {
		t.Errorf("Fresh kept the earlier tree instead of installing anew: %+v", report)
	}
	f.judged()
	os.Remove(f.mark)
	f.req.Layout.Fresh = false
	if report := f.bind(); report.Reason != ReasonKept || f.ran() {
		t.Errorf("tree installed with Fresh was not recorded for the next install: %+v", report)
	}
}
