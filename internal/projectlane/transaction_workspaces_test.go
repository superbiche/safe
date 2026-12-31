//go:build linux

package projectlane

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
)

type wsBindFx struct {
	t        *testing.T
	project  string
	stateDir string
	src      *treeFx
	lock     *os.File
	output   bytes.Buffer
	req      BindRequest
}

func newWsBindFx(t *testing.T, withOldTrees bool) *wsBindFx {
	t.Helper()
	f := &wsBindFx{t: t, project: evalDir(t), stateDir: privateStateDir(t)}

	rootManifest := `{"name":"ws-root","version":"1.0.0","workspaces":["packages/*"],"dependencies":{"root-only":"1.0.0"}}`
	alphaOldManifest := `{"name":"@ws/alpha","version":"1.0.0","bin":{"alpha-cli":"bin/cli.js"}}`
	alphaNewManifest := `{"name":"@ws/alpha","version":"1.0.0","bin":{"alpha-cli":"bin/cli.js"},"dependencies":{"shared":"1.0.0"}}`
	betaManifest := `{"name":"beta","bin":"cli.js","dependencies":{"shared":"2.0.0"}}`

	put(t, filepath.Join(f.project, "package.json"), rootManifest, 0o640)
	put(t, filepath.Join(f.project, "package-lock.json"), oldLockfile, 0o600)
	put(t, filepath.Join(f.project, ".npmrc"), "ignore-scripts=true\n", 0o600)
	put(t, filepath.Join(f.project, "packages/alpha/package.json"), alphaOldManifest, 0o644)
	put(t, filepath.Join(f.project, "packages/alpha/bin/cli.js"), "#!/usr/bin/env node\nconsole.log('real-alpha');\n", 0o755)
	put(t, filepath.Join(f.project, "packages/beta/package.json"), betaManifest, 0o644)
	put(t, filepath.Join(f.project, "packages/beta/cli.js"), "#!/usr/bin/env node\nconsole.log('real-beta');\n", 0o755)

	if withOldTrees {
		put(t, filepath.Join(f.project, "node_modules/old/package.json"), `{"name":"old","version":"1.0.0"}`, 0o644)
		put(t, filepath.Join(f.project, "packages/alpha/node_modules/stale/package.json"), `{"name":"stale","version":"1.0.0"}`, 0o644)
		put(t, filepath.Join(f.project, "packages/beta/node_modules/oldbeta/package.json"), `{"name":"oldbeta","version":"1.0.0"}`, 0o644)
	}

	src, sel := makeWorkspaceTreeFx(t, true)
	f.src = src

	var err error
	if f.lock, err = os.Open(f.project); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.lock.Close() })

	// Fake install verifies that member bin 0-byte stubs exist in staging, then
	// copies root node_modules and packages/beta/node_modules from FAKE_TREE.
	script := `set -e
test -f packages/alpha/bin/cli.js
test ! -s packages/alpha/bin/cli.js
test -f packages/beta/cli.js
test ! -s packages/beta/cli.js
cp -a "$FAKE_TREE/node_modules" node_modules
cp -a "$FAKE_TREE/packages/beta/node_modules" packages/beta/node_modules
`
	f.req = BindRequest{
		Project:  f.project,
		StateDir: f.stateDir,
		Publish: []File{
			{Rel: "packages/alpha/package.json", Content: []byte(alphaNewManifest)},
			{Rel: "package-lock.json", Content: f.src.lockBytes()},
		},
		Copy: []File{
			{Rel: "package.json", Content: []byte(rootManifest)},
			{Rel: "packages/beta/package.json", Content: []byte(betaManifest)},
			{Rel: ".npmrc", Content: []byte("ignore-scripts=true\n")},
		},
		MemberBins: []MemberBin{
			{Member: "packages/alpha", Rel: "bin/cli.js"},
			{Member: "packages/beta", Rel: "cli.js"},
		},
		Argv:        []string{"/bin/sh", "-c", script},
		Env:         []string{"PATH=/usr/bin:/bin", "FAKE_TREE=" + f.src.root},
		Selection:   sel,
		Lock:        LockMode{FD: int(f.lock.Fd())},
		ChildOutput: &f.output,
	}
	f.judge()
	return f
}

func (f *wsBindFx) judge() {
	f.req.Live = map[string]string{"npm-shrinkwrap.json": "absent"}
	for _, rel := range []string{"package.json", "package-lock.json", ".npmrc", "packages/alpha/package.json", "packages/beta/package.json"} {
		raw, err := os.ReadFile(filepath.Join(f.project, filepath.FromSlash(rel)))
		if err != nil {
			f.req.Live[rel] = "absent"
			continue
		}
		f.req.Live[rel] = sum(string(raw))
	}
}

func (f *wsBindFx) bind() BindReport {
	f.t.Helper()
	return Bind(context.Background(), f.req)
}

func TestWorkspaceBindPublishAndRemoveOld(t *testing.T) {
	f := newWsBindFx(t, true)
	report := f.bind()
	if report.Outcome != OutcomePublished || report.Exit != ExitPublished {
		t.Fatalf("outcome=%s exit=%d reason=%s detail=%s output=%s", report.Outcome, report.Exit, report.Reason, report.Detail, f.output.String())
	}
	if !report.Staging.Removed {
		t.Fatalf("expected staging removed, got %+v", report.Staging)
	}
	if report.Publication.Tree != StateVerified {
		t.Fatalf("root tree state = %s, want verified", report.Publication.Tree)
	}
	wantMT := []FileState{
		{Path: "packages/alpha/node_modules", State: StateNone},
		{Path: "packages/beta/node_modules", State: StateVerified},
	}
	if !reflect.DeepEqual(report.Publication.MemberTrees, wantMT) {
		t.Fatalf("member_trees = %+v, want %+v", report.Publication.MemberTrees, wantMT)
	}
	// Old packages/alpha/node_modules must be gone (removeOld).
	if _, err := os.Lstat(filepath.Join(f.project, "packages/alpha/node_modules")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected packages/alpha/node_modules removed, err=%v", err)
	}
	// New packages/beta/node_modules/shared must be in place, oldbeta gone.
	if _, err := os.Stat(filepath.Join(f.project, "packages/beta/node_modules/shared/package.json")); err != nil {
		t.Fatalf("expected beta/node_modules/shared installed: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(f.project, "packages/beta/node_modules/oldbeta")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected oldbeta gone, err=%v", err)
	}
	// Live member bin files must keep their original content (stubs never published).
	raw, err := os.ReadFile(filepath.Join(f.project, "packages/alpha/bin/cli.js"))
	if err != nil || !bytes.Contains(raw, []byte("real-alpha")) {
		t.Fatalf("live member bin was altered: %q err=%v", string(raw), err)
	}
}

func TestWorkspaceBindFromScratch(t *testing.T) {
	f := newWsBindFx(t, false)
	report := f.bind()
	if report.Outcome != OutcomePublished {
		t.Fatalf("outcome=%s reason=%s detail=%s", report.Outcome, report.Reason, report.Detail)
	}
	wantMT := []FileState{
		{Path: "packages/alpha/node_modules", State: StateNone},
		{Path: "packages/beta/node_modules", State: StateVerified},
	}
	if !reflect.DeepEqual(report.Publication.MemberTrees, wantMT) {
		t.Fatalf("member_trees = %+v, want %+v", report.Publication.MemberTrees, wantMT)
	}
	if _, err := os.Stat(filepath.Join(f.project, "packages/beta/node_modules/shared/package.json")); err != nil {
		t.Fatalf("expected beta/node_modules/shared: %v", err)
	}
}

func TestWorkspaceBindFilesOnly(t *testing.T) {
	f := newWsBindFx(t, true)
	f.req.FilesOnly = true
	f.req.Argv = nil
	f.req.Env = nil
	f.req.MemberBins = nil
	f.req.Selection = Selection{Members: []string{"packages/alpha", "packages/beta"}}
	report := f.bind()
	if report.Outcome != OutcomePublished {
		t.Fatalf("outcome=%s reason=%s detail=%s", report.Outcome, report.Reason, report.Detail)
	}
	// Trees must be untouched.
	if _, err := os.Stat(filepath.Join(f.project, "packages/alpha/node_modules/stale/package.json")); err != nil {
		t.Fatalf("files-only must not touch member trees: %v", err)
	}
}

func TestWorkspaceBindMemberBinSymlinkRefused(t *testing.T) {
	f := newWsBindFx(t, false)
	outside := filepath.Join(evalDir(t), "evil.js")
	put(t, outside, "evil", 0o644)
	_ = os.Remove(filepath.Join(f.project, "packages/alpha/bin/cli.js"))
	if err := os.Symlink(outside, filepath.Join(f.project, "packages/alpha/bin/cli.js")); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, f.project)
	report := f.bind()
	if report.Outcome != OutcomeRefused || report.Reason != ReasonInputUnsafe {
		t.Fatalf("outcome=%s reason=%s detail=%s, want refused/input_unsafe", report.Outcome, report.Reason, report.Detail)
	}
	if report.Install.Ran {
		t.Fatalf("install must not run when member bin is a symlink")
	}
	if !reflect.DeepEqual(before, snapshot(t, f.project)) {
		t.Fatalf("project changed after bin symlink refusal")
	}
}

func TestWorkspaceBindMemberDirReplacedBeforePublish(t *testing.T) {
	f := newWsBindFx(t, true)
	before := snapshot(t, f.project)
	var restored bool
	bindHook = func(stage string) error {
		if stage == "publish:prepared" {
			// Replace packages/beta directory with a new directory holding identical files.
			moved := filepath.Join(evalDir(t), "beta-old")
			if err := os.Rename(filepath.Join(f.project, "packages/beta"), moved); err != nil {
				return err
			}
			put(t, filepath.Join(f.project, "packages/beta/package.json"), `{"name":"beta","bin":"cli.js","dependencies":{"shared":"2.0.0"}}`, 0o644)
			put(t, filepath.Join(f.project, "packages/beta/cli.js"), "#!/usr/bin/env node\nconsole.log('real-beta');\n", 0o755)
			put(t, filepath.Join(f.project, "packages/beta/node_modules/oldbeta/package.json"), `{"name":"oldbeta","version":"1.0.0"}`, 0o644)
			restored = true
		}
		return nil
	}
	t.Cleanup(func() { bindHook = nil })
	report := f.bind()
	if !restored {
		t.Fatalf("hook did not fire")
	}
	if report.Outcome != OutcomeInputsChanged || report.Exit != ExitInputsChanged {
		t.Fatalf("outcome=%s exit=%d reason=%s detail=%s, want inputs_changed", report.Outcome, report.Exit, report.Reason, report.Detail)
	}
	if report.Publication.State != PublicationNotStarted {
		t.Fatalf("publication state = %s, want not_started (member dir change must stop before publication)", report.Publication.State)
	}
	// Root package-lock.json must still be old (nothing published).
	if raw, _ := os.ReadFile(filepath.Join(f.project, "package-lock.json")); string(raw) != oldLockfile {
		t.Fatalf("package-lock.json was published despite replaced member dir")
	}
	_ = before
}

func TestWorkspaceBindFaultInjectionRollback(t *testing.T) {
	cases := []struct {
		name         string
		withOldTrees bool
		bindStage    string
		faultOp      string
	}{
		{"fail before member 0", true, "publish:member-tree:0:before", ""},
		{"fail after member 0 (rolls back removeOld + root + files)", true, "publish:member-tree:1:before", ""},
		{"fail on removeOld move", true, "", "move:member-tree:packages/alpha:remove"},
		{"fail on member exchange", true, "", "exchange:member-tree:packages/beta"},
		{"fail on member move-in from scratch", false, "", "move:member-tree:packages/beta"},
		{"fail after all member trees at publish:checked", true, "publish:checked", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newWsBindFx(t, tc.withOldTrees)
			before := snapshot(t, f.project)
			bindHook = nil
			faultHook = nil
			if tc.bindStage != "" {
				bindHook = func(stage string) error {
					if stage == tc.bindStage {
						return errors.New("injected " + stage)
					}
					return nil
				}
			}
			if tc.faultOp != "" {
				faultHook = func(op string) error {
					if op == tc.faultOp {
						return errors.New("injected " + op)
					}
					return nil
				}
			}
			t.Cleanup(func() { bindHook = nil; faultHook = nil })
			report := f.bind()
			if report.Outcome != OutcomePublicationFailed {
				t.Fatalf("outcome=%s reason=%s detail=%s, want publication_failed", report.Outcome, report.Reason, report.Detail)
			}
			if report.Publication.State != PublicationRolledBack {
				t.Fatalf("publication state = %s, want rolled_back (conflicts=%v retained=%v)", report.Publication.State, report.Publication.Conflicts, report.Publication.Retained)
			}
			if !report.Staging.Removed {
				t.Fatalf("expected staging removed after clean rollback, got %+v", report.Staging)
			}
			after := snapshot(t, f.project)
			if !reflect.DeepEqual(before, after) {
				t.Fatalf("project not byte-for-byte restored after rollback")
			}
		})
	}
}

func TestWorkspaceBindUndoFailureRetainsOldMemberTree(t *testing.T) {
	f := newWsBindFx(t, true)
	bindHook = func(stage string) error {
		if stage == "publish:checked" {
			return errors.New("trigger undo")
		}
		return nil
	}
	faultHook = func(op string) error {
		if op == "move:member-tree:packages/alpha:remove-undo" {
			return errors.New("cannot put alpha old tree back")
		}
		return nil
	}
	t.Cleanup(func() { bindHook = nil; faultHook = nil })

	report := f.bind()
	if report.Publication.State != PublicationPartial {
		t.Fatalf("state=%s, want partial", report.Publication.State)
	}
	if report.Staging.Removed {
		t.Fatalf("staging must be kept when old member tree could not be put back")
	}
	if len(report.Publication.Retained) == 0 {
		t.Fatalf("expected retained object recorded, got none")
	}
}

func TestWorkspaceBindConcurrentMemberTreeReplacement(t *testing.T) {
	f := newWsBindFx(t, true)
	newcomer := filepath.Join(f.project, "packages/beta/node_modules/newcomer/package.json")
	bindHook = func(stage string) error {
		if stage == "publish:member-tree:1:before" {
			// Concurrent writer replaces packages/beta/node_modules with a fresh tree.
			aside := filepath.Join(evalDir(t), "aside")
			if err := os.Rename(filepath.Join(f.project, "packages/beta/node_modules"), aside); err != nil {
				return err
			}
			put(t, newcomer, `{"name":"newcomer","version":"1.0.0"}`, 0o644)
		}
		return nil
	}
	t.Cleanup(func() { bindHook = nil })

	report := f.bind()
	if report.Outcome != OutcomeInputsChanged || report.Exit != ExitInputsChanged {
		t.Fatalf("outcome=%s exit=%d reason=%s detail=%s, want inputs_changed", report.Outcome, report.Exit, report.Reason, report.Detail)
	}
	if report.Publication.State != PublicationRolledBack {
		t.Fatalf("publication state = %s, want rolled_back", report.Publication.State)
	}
	// Newcomer must have been exchanged back and preserved!
	if _, err := os.Stat(newcomer); err != nil {
		t.Fatalf("concurrent newcomer tree was lost: %v", err)
	}
	// Root package-lock.json and alpha's old tree must be rolled back.
	if raw, _ := os.ReadFile(filepath.Join(f.project, "package-lock.json")); string(raw) != oldLockfile {
		t.Fatalf("package-lock.json was not rolled back")
	}
	if _, err := os.Stat(filepath.Join(f.project, "packages/alpha/node_modules/stale/package.json")); err != nil {
		t.Fatalf("packages/alpha old tree was not restored: %v", err)
	}
}

func TestWorkspaceBindCrashMidMultiTreeKeepsStagingAcrossNextRun(t *testing.T) {
	f := newWsBindFx(t, true)
	bindHook = func(stage string) error {
		if stage == "publish:member-tree:0:before" {
			return errCrash
		}
		return nil
	}
	crashed := f.bind()
	bindHook = nil
	if crashed.Outcome != OutcomePublicationFailed {
		t.Fatalf("expected simulated crash outcome, got %+v", crashed)
	}
	// A subsequent run must NOT sweep the kept staging dir; it must report it in Recovery.Left.
	f.judge()
	next := f.bind()
	if len(next.Recovery.Left) != 1 {
		t.Fatalf("expected 1 kept staging dir in recovery.left, got %+v", next.Recovery)
	}
}

func TestWorkspaceBindMemberTreeAppearsDuringRun(t *testing.T) {
	// Mirrors TestReview2Point3ATreeRootThatAppearsDuringTheRunIsNotTakenForTheOldTree
	// for a workspace member tree: when packages/beta/node_modules was absent at
	// the start and appears before publication ("installed") or right before its
	// move-in ("publish:member-tree:1:before"), it must NOT be taken for an old
	// tree, exchanged out, or discarded; it stays byte-for-byte intact and nothing
	// is published.
	for _, tc := range []struct {
		name      string
		stage     string
		wantState string
	}{
		{"appears_before_publish_check", "installed", PublicationNotStarted},
		{"appears_during_publication", "publish:member-tree:1:before", PublicationRolledBack},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newWsBindFx(t, false)
			preciousPath := filepath.Join(f.project, "packages/beta/node_modules/precious")
			bindHook = func(stage string) error {
				if stage == tc.stage {
					put(t, preciousPath, "mine-member-tree", 0o644)
				}
				return nil
			}
			t.Cleanup(func() { bindHook = nil })

			report := f.bind()
			if report.Outcome != OutcomeInputsChanged || report.Exit != ExitInputsChanged {
				t.Fatalf("outcome=%s exit=%d reason=%s detail=%s, want inputs_changed", report.Outcome, report.Exit, report.Reason, report.Detail)
			}
			if report.Publication.State != tc.wantState {
				t.Fatalf("publication state = %s, want %s", report.Publication.State, tc.wantState)
			}
			raw, err := os.ReadFile(preciousPath)
			if err != nil || string(raw) != "mine-member-tree" {
				t.Fatalf("member tree that appeared was discarded or altered: raw=%q err=%v", string(raw), err)
			}
			if lockRaw, _ := os.ReadFile(filepath.Join(f.project, "package-lock.json")); string(lockRaw) != oldLockfile {
				t.Fatalf("package-lock.json was published despite member tree appearing")
			}
			if _, err := os.Lstat(filepath.Join(f.project, "node_modules")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("root node_modules was left behind after refusal/rollback: err=%v", err)
			}
		})
	}
}
