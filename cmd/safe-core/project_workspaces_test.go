//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/superbiche/safe/internal/projectlane"
)

func TestCLIProjectWorkspaces(t *testing.T) {
	dir := t.TempDir()
	snap := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("package.json", `{"name":"ws-root","version":"1.0.0","workspaces":["packages/*"]}`)
	write("packages/alpha/package.json", `{"name":"@ws/alpha","version":"1.0.0","bin":{"a":"cli.js"}}`)
	write("packages/alpha/cli.js", "#!/usr/bin/env node\n")

	var out, errBuf bytes.Buffer
	code := run([]string{"project-workspaces", "--project", dir, "--snapshot-dir", snap}, bytes.NewReader(nil), &out, &errBuf)
	if code != 0 {
		t.Fatalf("code=%d stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}
	var doc projectlane.WorkspaceDiscovery
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, out.String())
	}
	if !doc.Ok || !doc.HasWorkspaces || len(doc.Candidates) != 1 || doc.Candidates[0].Path != "packages/alpha" {
		t.Fatalf("unexpected discovery doc: %+v", doc)
	}
	if _, err := os.Stat(filepath.Join(snap, "packages/alpha/package.json")); err != nil {
		t.Fatalf("expected snapshot manifest: %v", err)
	}

	// Unsafe pattern prints ok=false with ReasonWorkspacePattern.
	write("package.json", `{"name":"ws-root","workspaces":["../escape"]}`)
	out.Reset()
	errBuf.Reset()
	code = run([]string{"project-workspaces", "--project", dir}, bytes.NewReader(nil), &out, &errBuf)
	if code != 0 {
		t.Fatalf("unsafe pattern code=%d, want 0 (document written)", code)
	}
	var bad projectlane.WorkspaceDiscovery
	if err := json.Unmarshal(out.Bytes(), &bad); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if bad.Ok || bad.Reason != projectlane.ReasonWorkspacePattern {
		t.Fatalf("unsafe pattern doc = %+v, want ok=false reason=%s", bad, projectlane.ReasonWorkspacePattern)
	}
}

func TestCLIProjectAdmitAndLockfileWithWorkspaces(t *testing.T) {
	dir := t.TempDir()
	rootPkg := filepath.Join(dir, "package.json")
	alphaPkg := filepath.Join(dir, "alpha.json")
	lockFile := filepath.Join(dir, "package-lock.json")
	if err := os.WriteFile(rootPkg, []byte(`{"name":"ws-root","version":"1.0.0","workspaces":["packages/*"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(alphaPkg, []byte(`{"name":"@ws/alpha","version":"1.0.0","dependencies":{"lodash":"4.17.21"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	lock := `{"name":"ws-root","lockfileVersion":3,"packages":{"":{"name":"ws-root","workspaces":["packages/*"]},"packages/alpha":{"name":"@ws/alpha","version":"1.0.0"},"node_modules/@ws/alpha":{"resolved":"packages/alpha","link":true},"node_modules/lodash":{"version":"4.17.21","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz","integrity":"sha512-abc"}}}`
	if err := os.WriteFile(lockFile, []byte(lock), 0o644); err != nil {
		t.Fatal(err)
	}

	// project-admit without --allow-workspaces prints admitted=false.
	var out, errBuf bytes.Buffer
	code := run([]string{"project-admit", "--manifest", rootPkg}, bytes.NewReader(nil), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected admit document exit 0, got %d stderr=%s", code, errBuf.String())
	}
	var res projectlane.Admission
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("invalid admit json: %v", err)
	}
	if res.Ok {
		t.Fatalf("expected ok=false without --allow-workspaces, got %+v", res)
	}

	// project-admit with --allow-workspaces and --member-manifest prints ok=true.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"project-admit", "--manifest", rootPkg, "--allow-workspaces", "--member-manifest", "packages/alpha=" + alphaPkg}, bytes.NewReader(nil), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected admit 0, got %d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	var resOK projectlane.Admission
	if err := json.Unmarshal(out.Bytes(), &resOK); err != nil {
		t.Fatalf("invalid admit json: %v", err)
	}
	if !resOK.Ok {
		t.Fatalf("expected ok=true with --allow-workspaces, got %+v", resOK)
	}

	// project-lockfile-admit without --member refuses, with --member admits.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"project-lockfile-admit", lockFile}, bytes.NewReader(nil), &out, &errBuf); code != projectlane.ExitRefused {
		t.Fatalf("expected lockfile admit refusal without --member, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"project-lockfile-admit", "--member", "packages/alpha", lockFile}, bytes.NewReader(nil), &out, &errBuf); code != 0 {
		t.Fatalf("expected lockfile admit 0 with --member, got %d stderr=%s", code, errBuf.String())
	}
}

func TestCLIProjectTreeAndScriptsWithWorkspaces(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("package.json", `{"name":"ws-root","version":"1.0.0","workspaces":["packages/*"]}`)
	write("packages/alpha/package.json", `{"name":"@ws/alpha","version":"1.0.0","scripts":{"prepare":"echo hi"},"dependencies":{"dep":"1.0.0"}}`)
	write("node_modules/dep/package.json", `{"name":"dep","version":"1.0.0","scripts":{"postinstall":"echo p"}}`)
	if err := os.MkdirAll(filepath.Join(dir, "node_modules/@ws"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../packages/alpha", filepath.Join(dir, "node_modules/@ws/alpha")); err != nil {
		t.Fatal(err)
	}
	lock := `{"name":"ws-root","lockfileVersion":3,"packages":{"":{"name":"ws-root","workspaces":["packages/*"]},"packages/alpha":{"name":"@ws/alpha","version":"1.0.0","dependencies":{"dep":"1.0.0"}},"node_modules/@ws/alpha":{"resolved":"packages/alpha","link":true},"node_modules/dep":{"version":"1.0.0","resolved":"https://registry.npmjs.org/dep/-/dep-1.0.0.tgz","integrity":"sha512-abc","hasInstallScript":true}}}`
	write("package-lock.json", lock)

	var out, errBuf bytes.Buffer
	code := run([]string{
		"project-tree", "--os", "linux", "--cpu", "x64",
		"--member", "packages/alpha", "--selected-root", "packages/alpha",
		filepath.Join(dir, "package-lock.json"), dir,
	}, bytes.NewReader(nil), &out, &errBuf)
	if code != 0 {
		t.Fatalf("project-tree code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"project-scripts",
		"--lock", filepath.Join(dir, "package-lock.json"),
		"--tree", filepath.Join(dir, "node_modules"),
		"--project", dir,
		"--member", "packages/alpha",
		"--member-manifest", "packages/alpha=" + filepath.Join(dir, "packages/alpha/package.json"),
	}, bytes.NewReader(nil), &out, &errBuf)
	if code != 0 {
		t.Fatalf("project-scripts code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	var srep projectlane.ScriptsReport
	if err := json.Unmarshal(out.Bytes(), &srep); err != nil {
		t.Fatalf("invalid scripts json: %v", err)
	}
	if srep.Total != 1 || len(srep.MemberRoots) != 1 || srep.MemberRoots[0].Rel != "packages/alpha" {
		t.Fatalf("unexpected scripts report: %+v", srep)
	}
}

func TestParseBindArgsWorkspaces(t *testing.T) {
	parsed, ok := parseBindArgs([]string{
		"--project", "/p", "--take-lock",
		"--publish", "package-lock.json=/l",
		"--copy", "package.json=/m",
		"--live", "package-lock.json=absent",
		"--member", "packages/alpha",
		"--select-root", "--selected-root", "packages/alpha",
		"--member-bin", "packages/alpha=bin/cli.js",
		"--env-file", "/e", "--state-dir", "/s",
		"--os", "linux", "--cpu", "x64",
		"--", "/usr/bin/npm", "ci",
	})
	if !ok {
		t.Fatalf("expected valid workspace bind args")
	}
	if len(parsed.selected.members) != 1 || len(parsed.selected.selectedRoots) != 2 || len(parsed.memberBins) != 1 {
		t.Fatalf("unexpected parsed args: %+v", parsed)
	}
	// --files-only accepts --member, rejects --member-bin and --selected-root.
	if _, ok := parseBindArgs([]string{
		"--files-only", "--project", "/p", "--take-lock",
		"--publish", "package-lock.json=/l", "--live", "package-lock.json=absent",
		"--member", "packages/alpha", "--state-dir", "/s",
	}); !ok {
		t.Fatalf("expected --files-only with --member to be accepted")
	}
	if _, ok := parseBindArgs([]string{
		"--files-only", "--project", "/p", "--take-lock",
		"--publish", "package-lock.json=/l", "--live", "package-lock.json=absent",
		"--member", "packages/alpha", "--member-bin", "packages/alpha=cli.js", "--state-dir", "/s",
	}); ok {
		t.Fatalf("expected --files-only with --member-bin to be rejected")
	}
}

func TestProjectWorkspacesAncestorAndCheckOnlyCLI(t *testing.T) {
	dir := t.TempDir()
	snap := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "package.json"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Non-strict --ancestor skips directory package.json
	var out, errBuf bytes.Buffer
	code := run([]string{"project-workspaces", "--ancestor", "--project", dir, "--snapshot-dir", snap}, bytes.NewReader(nil), &out, &errBuf)
	if code != 0 {
		t.Fatalf("--ancestor code=%d stderr=%s", code, errBuf.String())
	}
	var doc projectlane.WorkspaceDiscovery
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || !doc.Ok || doc.HasWorkspaces {
		t.Fatalf("--ancestor directory: got doc=%+v err=%v", doc, err)
	}
	// Strict --strict-ancestor refuses directory package.json
	out.Reset()
	errBuf.Reset()
	code = run([]string{"project-workspaces", "--strict-ancestor", "--project", dir, "--snapshot-dir", snap}, bytes.NewReader(nil), &out, &errBuf)
	if code != 0 {
		t.Fatalf("--strict-ancestor code=%d stderr=%s", code, errBuf.String())
	}
	doc = projectlane.WorkspaceDiscovery{}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Ok || doc.Reason != projectlane.ReasonWorkspaceUnreadable {
		t.Fatalf("--strict-ancestor directory: got doc=%+v err=%v", doc, err)
	}
	// An ancestor whose package.json is not there (the gate listed it, so it
	// vanished during the check) is a refusal document in both modes, exit 0.
	bare := t.TempDir()
	for _, flag := range []string{"--ancestor", "--strict-ancestor"} {
		out.Reset()
		errBuf.Reset()
		code = run([]string{"project-workspaces", flag, "--project", bare, "--snapshot-dir", snap}, bytes.NewReader(nil), &out, &errBuf)
		if code != 0 {
			t.Fatalf("%s on an absent manifest: code=%d stderr=%s", flag, code, errBuf.String())
		}
		doc = projectlane.WorkspaceDiscovery{}
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Ok || doc.HasWorkspaces || doc.Reason != projectlane.ReasonWorkspaceUnreadable || doc.Detail != projectlane.AncestorManifestVanished {
			t.Fatalf("%s on an absent manifest: got doc=%+v err=%v", flag, doc, err)
		}
	}
	// --check-only with --snapshot-dir is a usage error (exit 2)
	out.Reset()
	errBuf.Reset()
	code = run([]string{"project-workspaces", "--check-only", "--project", dir, "--snapshot-dir", snap}, bytes.NewReader(nil), &out, &errBuf)
	if code != 2 {
		t.Fatalf("--check-only + --snapshot-dir: want exit 2, got %d", code)
	}
	// Combining --ancestor and --strict-ancestor is exit 2
	out.Reset()
	errBuf.Reset()
	code = run([]string{"project-workspaces", "--ancestor", "--strict-ancestor", "--project", dir}, bytes.NewReader(nil), &out, &errBuf)
	if code != 2 {
		t.Fatalf("--ancestor + --strict-ancestor: want exit 2, got %d", code)
	}
}
