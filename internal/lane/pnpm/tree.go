//go:build linux

package pnpm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/projectlane"
)

// assumptions are what the check of the tree takes as given.
var assumptions = []string{
	"pnpm holds each archive to the integrity hash of the judged lockfile when it puts it in the lane's store",
	"nothing but the lane writes to its pnpm store: pnpm takes a file from there by its date, not by its content",
	"a package that bundles others is held to its own archive: what it bundles is not compared one by one",
}

var limits = []string{
	"attests which package Node reaches under each name, and its name and version, not the bytes of its files",
	"the commands in .bin and the records pnpm keeps of the tree are as pnpm wrote them",
}

// verify is the check the transaction runs on the installed trees. pnpm writes
// the directory it installs in into its records and its commands, and the
// store it took the files from: those are put right first, since the trees are
// moved and the store is the lane's.
func (c *command) verify(r *lane.Run) func(context.Context, map[string]string) (projectlane.TreeReport, error) {
	store := c.userStore(r)
	return func(_ context.Context, trees map[string]string) (projectlane.TreeReport, error) {
		var report projectlane.TreeReport
		staged := regexp.MustCompile(regexp.QuoteMeta(r.Project) + `/\.safe-bind-[0-9a-f]+`)
		for _, tree := range trees {
			if err := relocate(tree, func(raw []byte) []byte {
				raw = staged.ReplaceAllLiteral(raw, []byte(r.Project))
				if store != "" {
					raw = bytes.ReplaceAll(raw, []byte(r.Storage.Dir("pnpm-store")+"/"), []byte(store+"/"))
				}
				return raw
			}); err != nil {
				return report, err
			}
			if err := c.restate(tree, store); err != nil {
				return report, err
			}
		}
		plan := c.plan.plan(c.line.groups(), c.platform())
		result, err := plan.Verify(trees)
		if err != nil {
			return report, err
		}
		for _, p := range result.Problems {
			report.Problems = append(report.Problems, projectlane.TreeProblem{Path: p.Path, Problem: p.Problem, Name: p.Name, Version: p.Version, FoundName: p.FoundName, FoundVersion: p.FoundVersion, Detail: p.Detail})
		}
		c.at = map[string][]string{}
		for key, places := range result.At {
			pkg := c.plan.snapshots[key].pkg
			c.at[pkg] = append(c.at[pkg], places...)
		}
		for pkg := range c.at {
			e := c.plan.packages[pkg]
			report.Present = append(report.Present, projectlane.TreePresent{Name: e.name, Version: e.version, Path: place(pkg)})
		}
		slices.SortFunc(report.Present, func(a, b projectlane.TreePresent) int { return strings.Compare(a.Path, b.Path) })
		report.Checked, report.Absent, report.Limits = len(c.at), len(result.Absent), limits
		return report, nil
	}
}

// Settled reports whether the installed tree is already the one of the plan,
// as after a second install: pnpm finds nothing to do for the lockfile and the
// settings, and the tree holds every package of the plan where Node looks.
func (c *command) Settled(r *lane.Run) bool {
	if !c.inPlace || len(c.changed) > 0 || !c.untouched(r) {
		return false
	}
	// pnpm keeps the lockfile it installed, without what the command left out.
	raw, err := lane.ReadFile(r.Project + "/" + c.TreeRecord())
	if err != nil {
		return false
	}
	installed, err := readLockfile(raw)
	if err != nil || !c.plan.installed(installed, c.line.groups()) {
		return false
	}
	trees := map[string]string{}
	for _, dir := range append([]string{""}, c.members...) {
		if tree := path.Join(r.Project, dir, "node_modules"); lane.Exists(tree) {
			trees[dir] = tree
		}
	}
	result, err := c.plan.plan(c.line.groups(), c.platform()).Verify(trees)
	return err == nil && len(result.Problems) == 0
}

// nothingToDo asks pnpm whether the installed tree is up to date with the
// manifests, the lockfile and the settings, as it does before it runs a
// script. The lockfile then fits the manifests as well, and the frozen check,
// which is slow for a large one, has nothing to add.
func (c *command) nothingToDo(r *lane.Run) bool {
	if c.line.verb != "install" || c.line.lockOnly || c.line.dryRun || c.line.scripts || len(c.placed) > 0 || slices.Contains(c.line.quiet, "--force") ||
		!lane.Exists(r.Project+"/"+c.TreeRecord()) {
		return false
	}
	user := c.user(r)
	// The lane turns this check off for the scripts it could start.
	user.env = slices.DeleteFunc(user.env, func(entry string) bool { return strings.HasPrefix(entry, settingPrefix+"verify_deps_before_run=") })
	_, code := user.output(r.Project, answerLimit, "--config.verify-deps-before-run=error", "exec", "/usr/bin/true")
	c.inPlace = code == 0
	return c.inPlace
}

// platform is the machine the optional packages are for: any, when the
// project asks for other ones too.
func (c *command) platform() platform {
	if c.workspace.foreign {
		return platform{}
	}
	return machine()
}

// user is pnpm as the user runs it here, without the settings the lane
// decides about its store and its release-age filter.
func (c *command) user(r *lane.Run) runtime {
	user := c.rt
	user.env = slices.DeleteFunc(slices.Clone(c.rt.env), func(entry string) bool { return strings.HasPrefix(entry, settingPrefix+"store_dir=") })
	for _, name := range r.Gate.Host.Caller.Names() {
		if strings.ReplaceAll(strings.ToLower(name), "-", "_") == settingPrefix+"store_dir" {
			user.env = append(user.env, name+"="+r.Gate.Host.Caller.Get(name))
		}
	}
	return user
}

// userStore is the store pnpm uses here without the lane. The tree is made of
// copies and depends on no store, but pnpm refuses to change a tree whose
// record names another one.
func (c *command) userStore(r *lane.Run) string {
	user := c.user(r)
	answer, code := user.output(r.Project, answerLimit, "store", "path")
	path := strings.TrimSpace(string(answer))
	if code != 0 || !filepath.IsAbs(path) || strings.ContainsAny(path, "\n\"\\") {
		return ""
	}
	return filepath.Dir(path)
}

// restate puts the settings of the project back into the record pnpm keeps of
// the ones it installed with. pnpm run compares it with those in effect, and
// asks for another install when the lane's are still there.
func (c *command) restate(tree, store string) error {
	for _, name := range []string{".pnpm-workspace-state-v1.json", ".pnpm-workspace-state.json"} {
		file := tree + "/" + name
		if !lane.Regular(file) {
			continue
		}
		raw, err := lane.ReadFile(file)
		if err != nil {
			return err
		}
		var state, settings map[string]json.RawMessage
		if json.Unmarshal(raw, &state) != nil || json.Unmarshal(state["settings"], &settings) != nil || settings == nil {
			return fmt.Errorf("the record %s of pnpm cannot be read", name)
		}
		for _, key := range []string{"minimumReleaseAge", "minimumReleaseAgeExclude", "minimumReleaseAgeStrict"} {
			delete(settings, key)
			if value := c.age[key]; value != nil {
				settings[key] = value
			}
		}
		switch {
		case settings["minimumReleaseAge"] == nil:
			settings["minimumReleaseAge"] = json.RawMessage(defaultAge)
		case settings["minimumReleaseAgeStrict"] == nil:
			// pnpm holds to a window that somebody set.
			settings["minimumReleaseAgeStrict"] = json.RawMessage("true")
		}
		if !c.ownStore || store == "" {
			delete(settings, "storeDir")
		}
		if state["pnpmfiles"] == nil {
			state["pnpmfiles"] = json.RawMessage("[]")
		}
		if state["settings"], err = json.Marshal(settings); err != nil {
			return err
		}
		if raw, err = json.MarshalIndent(state, "", "  "); err != nil {
			return err
		}
		if err := replace(file, raw, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// defaultAge is the window pnpm 11 and 12 record when nobody sets one, in
// minutes.
const defaultAge = "1440"

// replace puts a new file in the place of one, so that no other name of the
// old one changes with it.
func replace(path string, content []byte, mode os.FileMode) error {
	next, err := os.CreateTemp(filepath.Dir(path), ".safe-")
	if err != nil {
		return err
	}
	defer next.Close()
	if _, err := next.Write(content); err != nil {
		return err
	}
	if err := next.Chmod(mode); err != nil {
		return err
	}
	return os.Rename(next.Name(), path)
}

// relocate rewrites the files of a tree that can hold the path it was made at:
// the commands of every .bin and pnpm's own records.
func relocate(tree string, change func([]byte) []byte) error {
	rewrite := func(path string) error {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			return nil
		}
		raw, err := lane.ReadFile(path)
		if err != nil {
			return err
		}
		changed := change(raw)
		if bytes.Equal(raw, changed) {
			return nil
		}
		return replace(path, changed, info.Mode().Perm())
	}
	for _, name := range stateFiles {
		if err := rewrite(tree + "/" + name); err != nil {
			return err
		}
	}
	if _, err := os.Lstat(tree); err != nil {
		return err
	}
	return filepath.WalkDir(tree+"/.", func(path string, entry fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case entry.IsDir() || filepath.Base(filepath.Dir(path)) != ".bin":
			return nil
		}
		return rewrite(path)
	})
}

// Scripts lists the packages that have install-time scripts, from their own
// files: a version 9 lockfile does not say. The project's own are read as
// npm's are.
func (c *command) Scripts(r *lane.Run, manifest string, request projectlane.ScriptsRequest) (projectlane.ScriptsReport, error) {
	previous, unreadable := request.Previous, request.PreviousUnreadable
	tree := request.TreeRoot != ""
	empty := r.Scratch + "/no-packages.json"
	if err := lane.WriteFile(empty, []byte(`{"lockfileVersion":3,"packages":{"":{}}}`)); err != nil {
		return projectlane.ScriptsReport{}, err
	}
	request.Previous, request.PreviousUnreadable, request.TreeRoot = nil, false, ""
	report, err := projectlane.ReadScriptsFiles(empty, "", manifest, request)
	if err != nil || !tree {
		return report, err
	}
	report.Source = projectlane.ScriptsSource
	var old *lockfile
	switch {
	case unreadable:
		report.Previous = "unreadable"
	case previous != nil:
		report.Previous = "read"
		if old, err = readLockfile(previous); err != nil {
			old, report.Previous = nil, "unreadable"
		}
	}
	c.rebuilds = map[string]string{}
	for pkg, places := range c.at {
		e := c.plan.packages[pkg]
		if c.rebuilt && slices.Contains(c.workspace.allowed, e.name) {
			continue
		}
		if old != nil {
			if was, had := old.packages[pkg]; had && was.integrity == e.integrity {
				continue
			}
		}
		slices.Sort(places)
		at := places[0]
		item := projectlane.ScriptPackage{Name: e.name, Version: e.version, Path: at, RebuildPath: at, Events: []string{}}
		c.rebuilds[at] = e.name
		events, gyp, err := projectlane.InstallScripts(r.Project + "/" + at)
		switch {
		case err != nil:
			report.Unread = append(report.Unread, item)
		case len(events) > 0 || gyp:
			item.Events, item.Gyp = append(item.Events, events...), gyp
			report.Packages = append(report.Packages, item)
		}
	}
	for _, list := range [][]projectlane.ScriptPackage{report.Packages, report.Unread} {
		slices.SortFunc(list, func(a, b projectlane.ScriptPackage) int { return strings.Compare(a.Path, b.Path) })
	}
	report.Total, report.UnreadTotal = len(report.Packages), len(report.Unread)
	if len(report.Packages) > request.Limit || len(report.Unread) > request.Limit {
		return report, fmt.Errorf("more than %d packages have scripts", request.Limit)
	}
	return report, nil
}

// Finish runs lifecycle scripts on the verified tree when the command asked
// for them and the operator's own pnpm configuration does not keep scripts
// off. It uses pnpm rebuild so nothing resolves or fetches again.
func (c *command) Finish(r *lane.Run) *lane.Stop {
	if !c.line.scripts {
		return nil
	}
	if c.userScriptsOff {
		r.Say("install scripts did not run: the operator's pnpm configuration sets ignoreScripts: true")
		return nil
	}
	rebuild := c.user(r)
	rebuild.env = slices.DeleteFunc(rebuild.env, func(entry string) bool {
		return strings.HasPrefix(entry, settingPrefix+"ignore_scripts=")
	})
	rebuild.env = append(rebuild.env, settingPrefix+"ignore_scripts=false")
	args := []string{"rebuild", "--config.ignore-scripts=false"}
	if len(c.members) > 0 {
		args = append(args, "-r")
	}
	if said, code := rebuild.run(r.Project, c.ages(false), args...); code != 0 {
		return failed(r, "running install scripts on the verified tree failed", said, code, "fix the failing build script and retry")
	}
	c.rebuilt = true
	r.Say("ran install scripts on the verified tree, with the scripts the project allows")
	return nil
}
