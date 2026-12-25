//go:build linux

package bun

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path"
	goruntime "runtime"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/projectlane"
)

// assumptions are what the check of the tree takes as given.
var assumptions = []string{
	"install_command_trusted: the install command is the operator's Bun with scripts off; it runs with the installing user's filesystem access and its writes are not confined",
	"archive_rests_on_bun: Bun holds each archive to the integrity hash of the judged lockfile when it downloads it, and never later",
	"store_is_the_lanes: a package that was downloaded before comes from the lane's own store, under that hash; nothing but the lane writes there, and its files are not read again",
}

var limits = []string{
	"attests which package Node reaches under each name, and its name and version, not the bytes of its files",
	"a package that bundles others is held to its own archive: what it bundles is not compared one by one",
	"a peer dependency is held to be one of the packages of its name in the lockfile: which one an importer gets is Bun's choice",
	"a file edited in place since the lane installed it is not seen when the tree is kept or built upon; removing node_modules has everything installed anew",
	"the commands in .bin are as Bun linked them",
}

// Publication is the judged lockfile with the manifests Bun rewrote, and the
// frozen install that puts it down.
func (c *command) Publication(r *lane.Run) (request projectlane.BindRequest, stop *lane.Stop) {
	add := func(to *[]projectlane.File, from, name string) {
		raw, err := lane.ReadFile(from + "/" + name)
		if err != nil {
			stop = lane.Broken("the judged "+name+" cannot be read back", "fix temporary storage and retry")
		}
		*to = append(*to, projectlane.File{Rel: name, Content: raw})
	}
	request.Live = c.live
	add(&request.Publish, c.projection, "bun.lock")
	for _, name := range c.changed {
		add(&request.Publish, c.projection, name)
	}
	request.Layout = &projectlane.TreeLayout{Root: "node_modules"}
	if r.Plan.LockOnly || stop != nil {
		return request, stop
	}
	for _, name := range c.files {
		if name != "bun.lock" && name != bunfig && name != ".npmrc" && !slices.Contains(c.changed, name) {
			add(&request.Copy, c.snapshot, name)
		}
	}
	packages, cache := store{r.Storage.Dir("bun-packages")}, r.Scratch+"/cache"
	stocked, err := packages.stock(cache, c.plan)
	if err == nil {
		err = c.rt.write(c.settings, 0, nil)
	}
	if err != nil {
		return request, lane.Broken("cannot prepare the package cache of this command", "fix temporary storage and retry")
	}
	layout := request.Layout
	layout.Members, layout.Assumptions = r.Plan.Members, assumptions
	layout.Check = func(ctx context.Context, trees map[string]string) (projectlane.TreeReport, error) {
		report, err := c.verify(ctx, trees)
		if err == nil && len(report.Problems) == 0 {
			packages.harvest(cache, c.plan)
		}
		return report, err
	}
	layout.Repair = func() bool {
		// Whatever of the store stood in the way, Bun downloads it.
		again := stocked && os.RemoveAll(cache) == nil && os.MkdirAll(cache, 0o700) == nil
		stocked = false
		return again
	}
	layout.Key, layout.Files, layout.Artifacts = c.treeKey(request), c.manifestsOfTree, map[string]string{}
	for key, e := range c.plan.packages {
		layout.Artifacts[key+" "+e.version] = e.integrity
	}
	request.Env = append(slices.Clone(c.rt.env), cacheVariable+cache)
	request.Argv = c.rt.argv("install", slices.Concat([]string{"--frozen-lockfile", "--ignore-scripts", "--backend=copyfile"}, c.line.omitted(), c.line.both)...)
	return request, stop
}

// treeKey names everything that decides the tree: the judged files, the groups
// of the command, the settings of Bun and the Bun that installs.
func (c *command) treeKey(request projectlane.BindRequest) string {
	key := struct {
		Bun, Machine, Config string
		Options, Without     []string
		Files                map[string]string
	}{c.rt.version, goruntime.GOOS + "/" + goruntime.GOARCH, string(c.settings.config(0, nil)), c.line.both, slices.Clone(c.line.without), map[string]string{}}
	slices.Sort(key.Without)
	key.Without = slices.Compact(key.Without)
	for _, file := range slices.Concat(request.Publish, request.Copy) {
		key.Files[file.Rel] = lane.Digest(file.Content)
	}
	raw, err := json.Marshal(key)
	if err != nil {
		return ""
	}
	return lane.Digest(raw)
}

// manifestsOfTree are the files the tree is known by afterwards: Bun writes no
// record of its own.
func (c *command) manifestsOfTree() (files []string) {
	for _, places := range c.at {
		for _, at := range places {
			files = append(files, at+"/package.json")
		}
	}
	slices.Sort(files)
	return files
}

// verify is the check the transaction runs on the installed trees.
func (c *command) verify(_ context.Context, trees map[string]string) (projectlane.TreeReport, error) {
	report := projectlane.TreeReport{Limits: limits}
	result, err := c.plan.plan(c.line.groups(), c.line.foreign).Verify(trees)
	if err != nil {
		return report, err
	}
	for _, p := range result.Problems {
		report.Problems = append(report.Problems, projectlane.TreeProblem{Path: p.Path, Problem: p.Problem, Name: p.Name, Version: p.Version, FoundName: p.FoundName, FoundVersion: p.FoundVersion, Detail: p.Detail})
	}
	c.at = result.At
	for _, key := range sortedKeys(c.at) {
		e := c.plan.packages[key]
		report.Present = append(report.Present, projectlane.TreePresent{Name: e.name, Version: e.version, Path: place(key)})
	}
	report.PresentAll = report.Present
	report.Checked, report.Absent = len(c.at), len(result.Absent)
	return report, nil
}

// --- the scripts ----------------------------------------------------------------------------

// Scripts lists what the frozen install left unrun, from the installed files: a
// bun.lock does not say. A package that was carried over from the last tree is
// not listed again. The project's own scripts are read as npm's are.
func (c *command) Scripts(r *lane.Run, manifest string, request projectlane.ScriptsRequest) (projectlane.ScriptsReport, error) {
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
	report.Source, c.waiting = projectlane.ScriptsSource, map[string]unrun{}
	listed := map[string]bool{}
	for _, key := range sortedKeys(c.at) {
		e, places := c.plan.packages[key], slices.Clone(c.at[key])
		slices.Sort(places)
		for _, at := range places {
			// The hoisted linker makes a copy of a package in each place, and
			// each one has its own scripts to run.
			if r.Carried(at) || listed[at] {
				continue
			}
			listed[at] = true
			item := projectlane.ScriptPackage{Name: e.name, Version: e.version, Path: at, RebuildPath: at, Events: []string{}}
			events, gyp, err := projectlane.InstallScripts(r.Project + "/" + at)
			switch {
			case err != nil:
				report.Unread = append(report.Unread, item)
			case len(events) > 0 || gyp:
				item.Events, item.Gyp = append(item.Events, events...), gyp
				report.Packages = append(report.Packages, item)
				c.waiting[at] = unrun{e.name, events, gyp}
			}
		}
	}
	for _, list := range [][]projectlane.ScriptPackage{report.Packages, report.Unread} {
		slices.SortFunc(list, func(a, b projectlane.ScriptPackage) int {
			return strings.Compare(path.Clean(a.Path), path.Clean(b.Path))
		})
	}
	report.Total, report.UnreadTotal = len(report.Packages), len(report.Unread)
	if len(report.Packages) > request.Limit || len(report.Unread) > request.Limit {
		return report, errors.New("more packages have scripts than a report lists")
	}
	return report, nil
}
