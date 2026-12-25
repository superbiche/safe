package setup

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/wrapper"
)

const testVersion = "9.8.7"

// TestMain lets the test binary stand for the programs it installs: they are
// links to a copy of it.
func TestMain(m *testing.M) {
	switch name := filepath.Base(os.Args[0]); {
	case name == "safe" && slices.Equal(os.Args[1:], []string{"--version"}):
		fmt.Println("safe " + testVersion)
	case name == "safe":
		fmt.Println(`{"features":{"npm_project_lane":"on","npm_project_lane_readiness":{"state":"not_ready","causes":[1,2]}}}`)
	case name == "safe-run":
		os.WriteFile(filepath.Dir(os.Args[0])+"/../asked", []byte(strings.Join(os.Args[1:], " ")), 0o600)
	default:
		os.Exit(m.Run())
	}
}

// machine is a home of its own with a checkout beside it. It is never the
// passwd home, so no run speaks to the service manager.
type machine struct {
	t              *testing.T
	home, checkout string
	environ        []string
	stderr         string
}

func newMachine(t *testing.T) *machine {
	t.Helper()
	dir := t.TempDir()
	m := &machine{t: t, home: dir + "/home", checkout: dir + "/checkout"}
	for _, path := range []string{m.home, m.checkout} {
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return m
}

func (m *machine) bin(name string) string { return m.home + "/.local/bin/" + name }

func (m *machine) config(name string) string { return m.home + "/.config/safe/" + name }

func (m *machine) run(installing bool, args ...string) error {
	m.t.Helper()
	exe, err := os.Executable()
	if err != nil {
		m.t.Fatal(err)
	}
	null, err := os.Open(os.DevNull)
	if err != nil {
		m.t.Fatal(err)
	}
	defer null.Close()
	output, err := os.Create(m.t.TempDir() + "/stderr")
	if err != nil {
		m.t.Fatal(err)
	}
	defer output.Close()
	args = append([]string{"--home-dir", m.home}, args...)
	if installing {
		args = append(args, "--checkout", m.checkout)
	}
	opt, err := readOptions(args, installing)
	if err != nil {
		return err
	}
	s := &session{ctx: context.Background(), opt: opt, h: &host.Host{
		Name: "install", Version: testVersion, Exe: exe, Dir: filepath.Dir(exe), Caller: callerenv.Capture(m.environ),
		Stdin: null, Stdout: output, Stderr: output,
	}}
	do := (*session).uninstall
	if installing {
		do = (*session).install
	}
	err = do(s)
	m.stderr = m.read(output.Name())
	return err
}

func (m *machine) install(args ...string) {
	m.t.Helper()
	if err := m.run(true, args...); err != nil {
		m.t.Fatalf("install %q: %v\n%s", args, err, m.stderr)
	}
}

func (m *machine) uninstall(args ...string) {
	m.t.Helper()
	if err := m.run(false, args...); err != nil {
		m.t.Fatalf("uninstall %q: %v\n%s", args, err, m.stderr)
	}
}

// refused runs the installer or the uninstaller and wants this status, these
// words, and not one file changed.
func (m *machine) refused(installing bool, code int, words string, args ...string) {
	m.t.Helper()
	before := m.files()
	err := m.run(installing, args...)
	f, _ := errors.AsType[*failure](err)
	if f == nil || f.code != code || !strings.Contains(f.text, words) {
		m.t.Errorf("%q: got %v, want %d with %q", args, err, code, words)
	}
	if after := m.files(); !slices.Equal(before, after) {
		m.t.Errorf("%q was refused and changed files:\n%q\n%q", args, before, after)
	}
}

func (m *machine) read(path string) string {
	m.t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		m.t.Fatal(err)
	}
	return string(raw)
}

func (m *machine) write(path, text string) {
	m.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		m.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
		m.t.Fatal(err)
	}
}

func (m *machine) link(target, path string) {
	m.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		m.t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		m.t.Fatal(err)
	}
}

// files lists the home, with where each link leads and the size and time of
// each file.
func (m *machine) files() (list []string) {
	m.t.Helper()
	err := filepath.WalkDir(m.home, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		line := strings.TrimPrefix(path, m.home)
		if target, err := os.Readlink(path); err == nil {
			line += " -> " + target
		} else if !entry.IsDir() {
			line += fmt.Sprint(" ", info.Mode(), info.Size(), info.ModTime().UnixNano())
		}
		list = append(list, line)
		return nil
	})
	if err != nil {
		m.t.Fatal(err)
	}
	return list
}

func (m *machine) names() (list []string) {
	for _, line := range m.files() {
		name, _, _ := strings.Cut(line, " ")
		list = append(list, name)
	}
	return list
}

func TestInstallAndUninstall(t *testing.T) {
	m := newMachine(t)
	m.install()
	for _, name := range []string{"safe", "safe-run", "safe-audit"} {
		if target, _ := os.Readlink(m.bin(name)); target != "safe-core" {
			t.Errorf("%s leads to %q", name, target)
		}
	}
	if info, err := os.Lstat(m.bin("safe-core")); err != nil || info.Mode() != 0o755 {
		t.Errorf("safe-core: %v %v", info, err)
	}
	record, err := roots.Read(m.bin("safe-roots"))
	if want := roots.Defaults(m.home); err != nil || describe(record) != describe(want) {
		t.Errorf("the record: %v %v", record, err)
	}
	if got := m.read(m.bin("safe-components")); got != "schema=1\ncomponents=audit,run,wrappers\n" {
		t.Errorf("the components: %q", got)
	}
	if text := m.read(m.bin("safe-scanner.mjs")); !strings.Contains(text, `"`+m.bin("safe-audit")+`"`) || strings.Contains(text, "__SAFE_AUDIT_EXE__") {
		t.Error("the scanner does not name the installed auditor")
	}
	for _, tool := range wrapper.Tools {
		if wrapper.Marked(m.bin(tool), tool) != wrapper.Ours {
			t.Errorf("no wrapper for %s", tool)
		}
		if text := m.read(m.bin(tool)); !strings.HasPrefix(text, "#!/usr/bin/bash -p\n") && !strings.HasPrefix(text, "#!/bin/bash -p\n") {
			t.Errorf("the wrapper of %s starts under %q", tool, text[:30])
		}
	}
	for _, name := range wrapper.Runners {
		if !sameFile(m.bin(name), m.bin("safe-core")) {
			t.Errorf("%s is not linked", name)
		}
	}
	if got, want := m.read(m.config("runner-links")), strings.Join(wrapper.Runners, "\n")+"\n"; got != want {
		t.Errorf("runner-links: %q", got)
	}
	if want := `{"schema":"safe-release-follow/1","checkout":"` + m.checkout + `","install_flags":["--all"]}` + "\n"; m.read(m.config("release-follow.json")) != want {
		t.Errorf("release-follow.json: %s", m.read(m.config("release-follow.json")))
	}
	for _, path := range []string{m.config("run/config.json"), m.config("audit/machines.json"), m.home + "/.local/share/safe/skills/safe/SKILL.md"} {
		if !isFile(path) {
			t.Errorf("no %s", path)
		}
	}
	if exists(m.home + "/.zshrc") {
		t.Error("a .zshrc was made")
	}
	if strings.Contains(m.stderr, "NOT READY") {
		t.Errorf("a PATH without the wrappers says nothing of the operator's npm:\n%s", m.stderr)
	}

	// A second run replaces safe's own files and keeps the operator's.
	m.write(m.config("run/config.json"), `{"mine":true}`)
	m.environ = []string{"PATH=" + m.home + "/.local/bin:/usr/bin"}
	m.install()
	if !strings.Contains(m.stderr, "NOT READY for this machine (causes: 2)") {
		t.Errorf("the lane is not ready and nothing says so:\n%s", m.stderr)
	}
	if m.read(m.config("run/config.json")) != `{"mine":true}` {
		t.Error("the operator's configuration was replaced")
	}

	m.uninstall()
	for _, name := range m.names() {
		if strings.HasPrefix(name, "/.local/bin/") || strings.Contains(name, "/skills/") || strings.Contains(name, "bash-completion/completions/") {
			t.Errorf("%s is still there", name)
		}
	}
	if !isFile(m.config("run/config.json")) {
		t.Error("an uninstall without --purge removed the stores")
	}
	m.install()
	m.uninstall("--purge")
	for _, dir := range []string{".config/safe", ".local/share/safe", ".cache/safe"} {
		if exists(m.home + "/" + dir) {
			t.Errorf("--purge left %s", dir)
		}
	}
}

func TestRootsAreClosedToOtherWriters(t *testing.T) {
	m := newMachine(t)
	dirs := []string{m.config("run"), m.home + "/.config/safe", m.home + "/.local/share/safe", m.home + "/.cache/safe"}
	for _, dir := range dirs {
		if err := errors.Join(os.MkdirAll(dir, 0o755), os.Chmod(dir, 0o775)); err != nil {
			t.Fatal(err)
		}
	}
	m.install()
	for _, dir := range dirs {
		if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o755 {
			t.Errorf("%s: %v %v", dir, info.Mode(), err)
		}
		if !strings.Contains(m.stderr, dir+" could be written by its group") {
			t.Errorf("nothing says that %s changed:\n%s", dir, m.stderr)
		}
	}
	m.install()
	if strings.Contains(m.stderr, "could be written") {
		t.Errorf("a second run found something to change:\n%s", m.stderr)
	}
}

func TestRootsBehindALinkKeepTheirMode(t *testing.T) {
	m := newMachine(t)
	outside := []string{m.home + "/dotfiles/safe", m.home + "/dotfiles/safe/run", m.home + "/shared-cache"}
	for _, dir := range outside {
		if err := errors.Join(os.MkdirAll(dir, 0o755), os.Chmod(dir, 0o775)); err != nil {
			t.Fatal(err)
		}
	}
	m.link("../dotfiles/safe", m.home+"/.config/safe")
	m.link("../shared-cache", m.home+"/.cache/safe")
	m.install()
	for _, dir := range outside {
		if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o775 {
			t.Errorf("%s changed: %v %v", dir, info.Mode(), err)
		}
	}
}

func TestNothingStagedIsLeft(t *testing.T) {
	m := newMachine(t)
	m.install("--review-timer", "--tools-scan-timer")
	for _, name := range m.names() {
		if strings.Contains(name, "safe-stage") {
			t.Errorf("%s is left", name)
		}
	}
}

// What earlier runs selected stays selected for the release that follows.
func TestFollowRecordKeepsTheSelection(t *testing.T) {
	m := newMachine(t)
	m.install("--run", "--review-timer")
	m.install("--audit")
	if got := m.read(m.config("release-follow.json")); !strings.Contains(got, `["--no-wrappers","--review-timer"]`) {
		t.Errorf("the flags: %s", got)
	}
	if got := m.read(m.bin("safe-components")); got != "schema=1\ncomponents=audit,run\n" {
		t.Errorf("the components: %q", got)
	}
	m.write(m.config("release-follow.json"), `{"install_flags":["--unknown"]}`)
	m.refused(true, 1, "names an unsupported option")
}

func TestOperatorFilesStay(t *testing.T) {
	m := newMachine(t)
	m.write(m.bin("npm"), "#!/bin/sh\necho mine\n")
	m.link("/nowhere/cargo", m.bin("cargo"))
	m.install()
	if m.read(m.bin("npm")) != "#!/bin/sh\necho mine\n" || !isLink(m.bin("cargo")) {
		t.Error("a file safe did not write was replaced")
	}
	if !strings.Contains(m.stderr, "gating NOT active for (remove them and rerun to gate these tools): npm cargo") {
		t.Errorf("nothing names them:\n%s", m.stderr)
	}
	m.uninstall()
	if !exists(m.bin("npm")) || !exists(m.bin("cargo")) {
		t.Error("the uninstaller removed a file safe did not write")
	}
}

func TestDisplacedToolComesBack(t *testing.T) {
	const real = "#!/bin/sh\necho real\n"
	m := newMachine(t)
	for _, name := range displaced {
		m.write(m.bin(name), real)
	}
	m.link(m.bin("safe-run"), m.bin(wrapper.Runners[1]))
	m.install()
	if got, want := m.read(m.config("runner-links")), strings.Join(wrapper.Runners, "\n")+"\n"; got != want {
		t.Errorf("the order of runner-links depends on how each link was made: %q", got)
	}
	for _, name := range displaced {
		if m.read(m.bin(name)+".original") != real || m.read(m.bin(name)) == real {
			t.Errorf("%s was not moved aside", name)
		}
	}
	if !strings.Contains(m.read(m.config("run/config.json")), m.bin(displaced[1])+".original") {
		t.Error("the runner does not know where the real one is")
	}
	m.uninstall()
	for _, name := range displaced {
		if m.read(m.bin(name)) != real || exists(m.bin(name)+".original") {
			t.Errorf("%s did not come back", name)
		}
	}
}

// Safe moves only files aside. Another thing of that name stays, and does not
// keep the wrapper in place.
func TestForeignOriginalStays(t *testing.T) {
	m := newMachine(t)
	m.install()
	m.write(m.bin("npm.original")+"/file", "mine")
	m.link("npm.original/file", m.bin("yarn.original"))
	m.uninstall()
	if exists(m.bin("npm")) || exists(m.bin("yarn")) {
		t.Error("a wrapper is still there")
	}
	if m.read(m.bin("npm.original")+"/file") != "mine" || m.read(m.bin("yarn.original")) != "mine" {
		t.Error("what is not safe's was moved")
	}
}

// safe-run finds a runner that was moved aside only through its configuration.
func TestUnrecordedRunnerGoesBack(t *testing.T) {
	name := displaced[1]
	for _, config := range []string{"not json", ""} {
		m := newMachine(t)
		m.write(m.bin(name), "real")
		m.write(m.config("run/config.json"), config)
		err := m.run(true)
		if f, _ := errors.AsType[*failure](err); f == nil || f.code != 1 || !strings.Contains(f.text, "could not be installed for: "+name) {
			t.Errorf("%q: got %v", config, err)
		}
		if m.read(m.bin(name)) != "real" || isLink(m.bin(name)) || exists(m.bin(name)+".original") {
			t.Errorf("%q: %s is not back where it was", config, name)
		}
		linked := slices.DeleteFunc(slices.Clone(wrapper.Runners), func(runner string) bool { return runner == name })
		if got := m.read(m.config("runner-links")); got != strings.Join(linked, "\n")+"\n" {
			t.Errorf("%q: runner-links: %q", config, got)
		}
		if m.read(m.config("run/config.json")) != config {
			t.Errorf("%q: the configuration changed", config)
		}
		if !strings.Contains(m.stderr, "could not record the real "+name+" in "+m.config("run/config.json")) || strings.Contains(m.stderr, "moved real runners aside") {
			t.Errorf("%q: the report:\n%s", config, m.stderr)
		}
		m.write(m.config("run/config.json"), `{"kept":true}`)
		m.install()
		if got := m.read(m.config("run/config.json")); !isLink(m.bin(name)) || !strings.Contains(got, `"kept"`) || !strings.Contains(got, m.bin(name)+".original") {
			t.Errorf("%q: the next run did not link %s: %s", config, name, got)
		}
	}
}

// The stores cannot be written: the run stops before it moves a tool.
func TestUnwritableStoresMoveNothing(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes everywhere")
	}
	m := newMachine(t)
	m.write(m.bin(displaced[1]), "real")
	m.write(m.config("run/config.json"), "{}")
	if err := os.Chmod(m.config("run"), 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(m.config("run"), 0o700) })
	err := m.run(true)
	if f, _ := errors.AsType[*failure](err); f == nil || f.code != 1 || !strings.Contains(f.text, m.config("run")) {
		t.Errorf("got %v", err)
	}
	if m.read(m.bin(displaced[1])) != "real" || exists(m.bin(displaced[1])+".original") {
		t.Error("the tool was moved")
	}
}

func TestRunLinkIsNamedWhereItIsNeeded(t *testing.T) {
	m := newMachine(t)
	m.install()
	if strings.Contains(m.stderr, "safe run link") {
		t.Errorf("the runners are linked, and the next step is to link them:\n%s", m.stderr)
	}
	m = newMachine(t)
	m.install("--run")
	if !strings.Contains(m.stderr, "safe run link") {
		t.Errorf("no runner is linked, and nothing says how:\n%s", m.stderr)
	}
}

// What safe had put in the tool's place is gone. The uninstaller cannot tell
// which file is the one to keep, and says where the other one is.
func TestStrandedOriginalIsNamed(t *testing.T) {
	m := newMachine(t)
	for _, name := range displaced {
		m.write(m.bin(name), "old")
	}
	m.install()
	for _, name := range displaced {
		os.Remove(m.bin(name))
		m.write(m.bin(name), "new")
	}
	m.install()
	if !strings.Contains(m.stderr, "so these stay ungated: "+displaced[0]) {
		t.Errorf("the installer does not say that the tool is not gated:\n%s", m.stderr)
	}
	m.uninstall()
	for _, name := range displaced {
		if m.read(m.bin(name)) != "new" || m.read(m.bin(name)+".original") != "old" {
			t.Errorf("one of the two files of %s is gone", name)
		}
		if !strings.Contains(m.stderr, "left "+m.bin(name)+".original in place") {
			t.Errorf("nothing names %s.original:\n%s", name, m.stderr)
		}
	}

	runner := displaced[1]
	for _, elsewhere := range []string{"", "/usr/bin/true"} {
		m = newMachine(t)
		m.write(m.bin(runner), "old")
		m.install()
		os.Remove(m.bin(runner))
		if elsewhere != "" {
			m.link(elsewhere, m.bin(runner))
		}
		m.uninstall()
		if now, _ := os.Readlink(m.bin(runner)); now != elsewhere || exists(m.bin(runner)) != (elsewhere != "") {
			t.Errorf("the operator's change of %s was undone: now %q", runner, now)
		}
		if m.read(m.bin(runner)+".original") != "old" || !strings.Contains(m.stderr, "left "+m.bin(runner)+".original in place") {
			t.Errorf("the original is gone, or nothing names it:\n%s", m.stderr)
		}
	}
}

func TestPreviousReleaseIsCleaned(t *testing.T) {
	m := newMachine(t)
	const mine = "export EDITOR=vi\n"
	m.write(m.home+"/dotfiles/zshrc", mine+"\n# safe persistent install wrappers\nsource \"$HOME/.config/safe/install-wrappers.zsh\"\n"+
		"\n# safe zsh completions\nfpath=(\"$HOME/.local/share/zsh/site-functions\" $fpath)\nalias ll='ls -l'\n")
	m.link("dotfiles/zshrc", m.home+"/.zshrc")
	m.write(m.home+"/.local/share/zsh/site-functions/_safe", "#compdef safe safe-run\n")
	m.write(m.home+"/.local/share/zsh/site-functions/_other", "#compdef other\n")
	for _, name := range previousBin {
		m.write(m.bin(name), "old")
	}
	for _, name := range previousConfig {
		m.write(m.config(name), "old")
	}
	for _, name := range []string{"safe", "safe-run", "safe-audit", "safe-core"} {
		m.write(m.bin(name), "#!/bin/sh\necho old\n")
	}
	m.write(m.bin("safe-roots"), roots.Defaults(m.home).Text())
	m.write(m.config("run/host-allow.json"), `{"packages":{"a":{"version":"1.0.0","reason":"because"}}}`)
	m.install()
	if got := m.read(m.home + "/dotfiles/zshrc"); got != mine+"alias ll='ls -l'\n" || !isLink(m.home+"/.zshrc") {
		t.Errorf("the .zshrc: %q", got)
	}
	for _, name := range previousBin {
		if exists(m.bin(name)) {
			t.Errorf("%s is still there", name)
		}
	}
	for _, name := range previousConfig {
		if exists(m.config(name)) {
			t.Errorf("%s is still there", name)
		}
	}
	if exists(m.home+"/.local/share/zsh/site-functions/_safe") || !exists(m.home+"/.local/share/zsh/site-functions/_other") {
		t.Error("the zsh completions: only safe's own goes")
	}
	if got := m.read(m.config("run/host-allow.json")); strings.Contains(got, "because") || !strings.Contains(got, `"1.0.0"`) {
		t.Errorf("the grants: %s", got)
	}
}

// The record of an earlier release names the zsh directory. That is no change
// of the roots, so an unattended upgrade goes through.
func TestUpgradeMovesTheCompletionUnattended(t *testing.T) {
	m := newMachine(t)
	before := roots.Defaults(m.home)
	before.Completions = m.home + "/" + roots.ZshCompletions
	m.write(m.bin("safe-roots"), before.Text())
	m.install("--completions-dir", before.Completions)
	record, err := roots.Read(m.bin("safe-roots"))
	if err != nil || record.Completions != roots.Defaults(m.home).Completions || !isFile(record.Completions+"/safe") {
		t.Errorf("the completion: %v %v", record, err)
	}
}

func TestRefusals(t *testing.T) {
	m := newMachine(t)
	m.refused(true, host.Policy, "needs an absolute path", "--data-dir", "relative")
	m.refused(true, host.Policy, "needs an absolute path", "--data-dir", "/a\nb")
	m.refused(true, host.Policy, "is not a directory of safe's own", "--config-dir", m.home)
	m.refused(true, host.Policy, "is not a directory of safe's own", "--config-dir", m.home+"/.local")
	m.write(m.bin("safe"), "#!/bin/sh\n")
	m.refused(true, host.Operator, "a dispatcher with no record is installed in "+filepath.Dir(m.bin("safe")))
	os.Remove(m.bin("safe"))
	m.install()

	m.refused(true, host.Operator, "the roots differ from this installation's", "--data-dir", m.home+"/data")
	m.refused(false, host.Operator, "the roots differ from this installation's", "--purge", "--data-dir", m.home+"/data")
	if err := m.run(true, "--print-record", "--data-dir", m.home+"/data"); err != nil || !strings.Contains(m.stderr, "would need the typed confirmation") {
		t.Errorf("--print-record over other roots: %v\n%s", err, m.stderr)
	}
	record := roots.Defaults(m.home)
	record.Config = m.home
	m.write(m.bin("safe-roots"), record.Text())
	m.refused(false, host.Policy, "is not a directory of safe's own", "--purge")
	m.write(m.bin("safe-roots"), "schema=2\n")
	m.refused(true, host.Operator, "cannot be read")
	m.refused(false, host.Policy, "nothing is guessed")
	usual := roots.Defaults(m.home)
	m.uninstall("--bin-dir", usual.Bin, "--config-dir", usual.Config, "--data-dir", usual.Data,
		"--completions-dir", usual.Completions, "--cache-dir", usual.Cache, "--zshrc", usual.Zshrc)
	if exists(m.bin("safe")) || !isDir(usual.Config) {
		t.Error("an uninstall that is told every root removes the programs and keeps the stores")
	}
}

// The programs refuse a record that is too long, so none is written.
func TestRecordThatNobodyWouldRead(t *testing.T) {
	m := newMachine(t)
	long := m.home + strings.Repeat("/"+strings.Repeat("d", 200), roots.MaxRecordBytes/200)
	err := m.run(true, "--cache-dir", long)
	if f, _ := errors.AsType[*failure](err); f == nil || f.code != host.Policy || !strings.Contains(f.text, "make a record of more than") {
		t.Errorf("got %v", err)
	}
	if exists(m.bin("safe-roots")) || exists(m.bin("safe")) {
		t.Error("something was installed")
	}
}

// A variable that named a root once is refused when it names another place, and
// does nothing when it agrees.
func TestRootVariables(t *testing.T) {
	m := newMachine(t)
	usual := roots.Defaults(m.home)
	agree := []string{"SAFE_AGENT_SKILL_DIRS=" + m.home + "/.claude/skills:" + m.home + "/.codex/skills", "XDG_CONFIG_HOME=/elsewhere", "XDG_DATA_HOME=/elsewhere"}
	for _, v := range rootVariables {
		want := usual.Get(v.key) + v.below
		agree = append(agree, v.name+"="+want+"/")
		m.environ = []string{v.name + "=/elsewhere"}
		m.refused(true, host.Policy, v.name+"=/elsewhere is set and differs from the root chosen here ("+want+")")
	}
	m.environ = []string{"SAFE_AGENT_SKILL_DIRS=/elsewhere"}
	m.refused(true, host.Policy, "SAFE_AGENT_SKILL_DIRS=/elsewhere is set and differs")
	m.environ = agree
	m.install()
	if record, err := roots.Read(m.bin("safe-roots")); err != nil || describe(record) != describe(usual) {
		t.Errorf("the record: %v %v", record, err)
	}
}

// Stores that are not in the usual places are removed only on the operator's
// word.
func TestWipeOfOtherRootsIsConfirmed(t *testing.T) {
	m := newMachine(t)
	m.install("--data-dir", m.home+"/data")
	m.refused(false, host.Operator, "these directories would be removed recursively", "--purge")
	m.uninstall()
	if !isDir(m.home + "/data") {
		t.Error("the data is gone")
	}
}

// The configuration can be a link, and a record written by hand can end its path
// with a slash. What the link leads to is not safe's.
func TestWipeRemovesTheLinkOnly(t *testing.T) {
	m := newMachine(t)
	m.install()
	mine := m.home + "/dotfiles/safe"
	m.write(mine+"/note", "mine")
	os.RemoveAll(m.home + "/.config/safe")
	m.link(mine, m.home+"/.config/safe")
	record := roots.Defaults(m.home)
	record.Config += "/"
	m.write(m.bin("safe-roots"), record.Text())
	m.uninstall("--purge")
	if exists(m.home+"/.config/safe") || m.read(mine+"/note") != "mine" {
		t.Error("--purge goes through a link")
	}
}

// "safe ref" takes the right to write from the clones it keeps.
func TestWipeRemovesReadOnlyClones(t *testing.T) {
	m := newMachine(t)
	m.install()
	clone := m.home + "/.local/share/safe/references/x/repo"
	m.write(clone+"/dir/file", "text")
	for _, dir := range []string{clone + "/dir", clone} {
		if err := os.Chmod(dir, 0o555); err != nil {
			t.Fatal(err)
		}
	}
	m.uninstall("--purge")
	if exists(m.home + "/.local/share/safe") {
		t.Error("the clones are still there")
	}
}

// The first releases had aliases for the runners, and "safe run link" makes
// links outside the directory of the programs, which only safe-run knows.
func TestUninstallOfAnEarlierRelease(t *testing.T) {
	m := newMachine(t)
	m.install()
	aliases := []string{"safe-install", "safe-npx", "safe-bunx", "safe-uvx", "safe-pipx-run"}
	for _, name := range aliases {
		m.write(m.bin(name), "old")
	}
	m.uninstall()
	for _, name := range aliases {
		if exists(m.bin(name)) {
			t.Errorf("%s is still there", name)
		}
	}
	if got := m.read(m.home + "/.local/asked"); got != "unlink" {
		t.Errorf("safe-run was asked %q", got)
	}
}

// A tool whose wrapper cannot be written keeps its name and is reported.
func TestFailedWrapperGivesTheToolBack(t *testing.T) {
	path := t.TempDir() + "/" + displaced[0]
	if err := os.WriteFile(path, []byte("real"), 0o755); err != nil {
		t.Fatal(err)
	}
	var o outcome
	o.place(path, false, func() error { return errors.New("no space") })
	raw, _ := os.ReadFile(path)
	if string(raw) != "real" || exists(path+".original") || !slices.Equal(o.failed, displaced[:1]) || len(o.moved)+len(o.done) > 0 {
		t.Errorf("the tool: %q, %+v", raw, o)
	}
}

func TestUninstallSaysWhatIsLeft(t *testing.T) {
	m := newMachine(t)
	m.install()
	os.Remove(m.bin("safe-scanner.mjs"))
	m.write(m.bin("safe-scanner.mjs")+"/file", "")
	err := m.run(false)
	if f, _ := errors.AsType[*failure](err); f == nil || f.code != 1 || !strings.Contains(f.text, m.bin("safe-scanner.mjs")+" (a directory") {
		t.Errorf("got %v", err)
	}
}

func TestMiseShims(t *testing.T) {
	m := newMachine(t)
	shims := m.home + "/.local/share/mise/shims"
	real := m.home + "/real/mise"
	m.write(real, "#!/bin/sh\n")
	for _, name := range []string{"node", "npm"} {
		m.link(real, shims+"/"+name)
	}
	m.write(shims+"/script", "#!/bin/sh\n")
	m.environ = []string{"PATH=" + m.home + "/.local/bin:" + m.home + "/real"}
	leads := func(want string) {
		t.Helper()
		for _, name := range []string{"node", "npm"} {
			if got, _ := os.Readlink(shims + "/" + name); got != want {
				t.Errorf("%s leads to %s, want %s", name, got, want)
			}
		}
		if !isFile(shims + "/script") {
			t.Error("a file mise did not make was changed")
		}
	}
	m.install()
	leads(m.bin("mise"))
	m.uninstall()
	leads(real)

	m.install()
	m.environ = []string{"PATH=" + m.home + "/.local/bin"}
	m.uninstall()
	leads(m.bin("mise"))
	if !strings.Contains(m.stderr, "run 'mise reshim'") {
		t.Errorf("nothing says how to repair the shims:\n%s", m.stderr)
	}
}

// The shims are given to the first mise a shell would start, as long as a link
// can name it.
func TestRealMise(t *testing.T) {
	dir := t.TempDir()
	program := func(name, text string, mode os.FileMode) {
		t.Helper()
		path := dir + "/" + name + "/mise"
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o755), os.WriteFile(path, []byte(text), 0o600), os.Chmod(path, mode)); err != nil {
			t.Fatal(err)
		}
	}
	const real = "#!/bin/sh\n"
	program("real", real, 0o755)
	program("other", real, 0o755)
	program("line\n", real, 0o755)
	program("unreadable", "\x7fELF", 0o111)
	program("wrapper", real+wrapper.Marker("mise")+"\n", 0o755)
	program("here", real, 0o755)
	program("here/sub", real, 0o755)
	program("here/\n", real, 0o755)
	program("nothing", real, 0o644)
	const relative, none = "a version manager found through a relative PATH entry", "no non-wrapper mise"
	for _, c := range []struct{ cwd, path, want, why string }{
		{"here", "@real", "@real", ""},
		{"here", "@wrapper:@nothing:@real:@other", "@real", ""},
		{"here", "@real/", "@real", ""},
		{"here", "@real:", "@real", ""},
		{"here", "@line\n", "@line\n", ""},
		{"here", "@unreadable:@real", "@unreadable", ""}, // it can only be executed: no script, so no wrapper
		{"here", ":@real", "", relative},
		{"here", "@nothing::@real", "", relative},
		{"here", "@wrapper:", "", relative},
		{"here", "", "", relative},
		{"here", ".:@real", "", relative},
		{"here", "sub:@real", "", relative},
		{"here", "@nothing:\n", "", relative},
		{"nothing", "@nothing:\n", "", none},
		{"nothing", "@nothing:\n:@real", "@real", ""},
		{"nothing", "sub:@wrapper", "", none},
	} {
		t.Chdir(dir + "/" + c.cwd)
		at := strings.NewReplacer("@", dir+"/")
		s := &session{h: &host.Host{Caller: callerenv.Capture([]string{"PATH=" + at.Replace(c.path)})}}
		want := at.Replace(c.want)
		if want != "" {
			want += "/mise"
		}
		if path, why := s.realMise(); path != want || !strings.Contains(why, c.why) || (why == "") != (c.why == "") {
			t.Errorf("in %s, PATH=%q: got %q %q, want %q %q", c.cwd, c.path, path, why, want, c.why)
		}
	}
}

func TestSkillLinks(t *testing.T) {
	m := newMachine(t)
	skill := m.home + "/.local/share/safe/skills/safe"
	for _, dir := range []string{"/.claude", "/.codex/skills/safe"} {
		if err := os.MkdirAll(m.home+dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	m.write(skill+"/dropped.md", "of an earlier release")
	m.install("--agent-skills")
	if got, _ := os.Readlink(m.home + "/.claude/skills/safe"); got != skill {
		t.Errorf("the link leads to %q", got)
	}
	if isLink(m.home+"/.codex/skills/safe") || !strings.Contains(m.stderr, "already exists; left as is") {
		t.Errorf("an entry of the operator's:\n%s", m.stderr)
	}
	if exists(skill + "/dropped.md") {
		t.Error("a file this release does not have is still in the skill")
	}
	m.uninstall()
	if exists(m.home+"/.claude/skills/safe") || !exists(m.home+"/.codex/skills/safe") {
		t.Error("the uninstaller removes its own link and no other entry")
	}
}

func TestTimersOfAnotherHome(t *testing.T) {
	m := newMachine(t)
	m.install("--tools-scan-timer")
	unit := m.home + "/.config/systemd/user/safe-tools-scan"
	text := m.read(unit + ".service")
	if strings.Contains(text, "%h") || !strings.Contains(text, `ExecStart="`+m.bin("safe")+`" audit`) || !isFile(unit+".timer") {
		t.Errorf("the unit:\n%s", text)
	}
	if !strings.Contains(m.stderr, "NOT enabled") {
		t.Errorf("nothing says that the timer does not run:\n%s", m.stderr)
	}
	m.uninstall()
	if exists(unit+".service") || exists(unit+".timer") {
		t.Error("the units are still there")
	}
}

func TestNoTimerWhereNoneCanStart(t *testing.T) {
	m := newMachine(t)
	m.install("--review-timer", "--bin-dir", m.home+`/it's`)
	if exists(m.home+"/.config/systemd/user") || !strings.Contains(m.stderr, "starts no program whose path has a quote") {
		t.Errorf("a unit the service manager refuses:\n%s", m.stderr)
	}
}

func TestUnitText(t *testing.T) {
	const text = "ExecStart=\"%h/.local/bin/safe\" audit\nWorkingDirectory=%h\n"
	if got := unitText(text, "/home/a", "/home/a/.local/bin", true); got != text {
		t.Errorf("the usual roots: %q", got)
	}
	want := "ExecStart=\"/b\\\"\\\\ %%&/safe\" audit\nWorkingDirectory=/h\"\\ %%\n"
	if got := unitText(text, `/h"\ %`, `/b"\ %&`, false); got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestQuoted(t *testing.T) {
	if got := quoted(`a'b $c`); got != `'a'\''b $c'` {
		t.Error(got)
	}
}
