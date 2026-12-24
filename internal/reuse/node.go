package reuse

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/nodetree"
)

// The lockfiles of the JavaScript package managers, the first one first when
// nothing says which manager wrote a tree.
var nodeLockfiles = []string{"npm-shrinkwrap.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"}

// The caches that tools write in node_modules: never copied, never checked.
var nodeCaches = []string{".cache", ".vite", ".vite-temp"}

const yarnState = ".yarn/install-state.gz"

func lockfilesIn(dir string) []string {
	var present []string
	for _, name := range nodeLockfiles {
		if isFile(dir + "/" + name) {
			present = append(present, name)
		}
	}
	return present
}

// primaryLockfile is the one the installed tree was written from: the one of
// the manager whose own state is in the tree, else the first.
func primaryLockfile(dir string) string {
	present := lockfilesIn(dir)
	if len(present) == 0 {
		return ""
	}
	for _, manager := range []struct{ states, lockfiles []string }{
		{[]string{".modules.yaml", ".pnpm"}, []string{"pnpm-lock.yaml"}},
		{[]string{".yarn-state.yml", ".yarn-integrity"}, []string{"yarn.lock"}},
		{[]string{".bun", ".bun-tag"}, []string{"bun.lock", "bun.lockb"}},
		{[]string{".package-lock.json"}, []string{"npm-shrinkwrap.json", "package-lock.json"}},
	} {
		if !slices.ContainsFunc(manager.states, func(name string) bool { return exists(dir + "/node_modules/" + name) }) {
			continue
		}
		for _, name := range manager.lockfiles {
			if slices.Contains(present, name) {
				return name
			}
		}
	}
	return present[0]
}

// moduleDirs are the node_modules directories to copy, relative to the
// project: its own, and those of its workspace packages. A folder with a
// lockfile of its own is another project, and a workspace folder this checkout
// does not have needs nothing.
func (p *project) moduleDirs() []string {
	dirs := []string{"node_modules"}
	tracked, _ := p.git(p.source, "ls-files", "-z", "--", "*/package.json").Output()
	for path := range strings.SplitSeq(string(tracked), "\x00") {
		dir := filepath.Dir(path)
		if path == "" || dir == "." || strings.Contains("/"+dir+"/", "/node_modules/") {
			continue
		}
		modules, err := os.Lstat(p.source + "/" + dir + "/node_modules")
		own := slices.ContainsFunc(nodeLockfiles, func(name string) bool { return exists(p.source + "/" + dir + "/" + name) })
		if err == nil && modules.IsDir() && !own && isFile(p.target+"/"+dir+"/package.json") {
			dirs = append(dirs, dir+"/node_modules")
		}
	}
	return dirs
}

// moduleItems is what a copy carries, relative to the project, and the caches
// it leaves behind.
func (p *project) moduleItems(dirs []string) (items, skipped []string) {
	for _, dir := range dirs {
		entries, _ := os.ReadDir(p.source + "/" + dir)
		for _, entry := range entries {
			if path := dir + "/" + entry.Name(); slices.Contains(nodeCaches, entry.Name()) {
				skipped = append(skipped, path)
			} else {
				items = append(items, path)
			}
		}
	}
	if info, err := os.Lstat(p.source + "/" + yarnState); err == nil && info.Mode().IsRegular() {
		items = append(items, yarnState)
	}
	slices.Sort(items)
	return items, skipped
}

// modulesProblem says why the trees below root, which is laid out like the
// project, are not what the lockfile describes.
func (p *project) modulesProblem(root string, dirs []string) (string, nodetree.Report) {
	report, err := nodetree.Check(nodetree.Options{
		Lockfile: p.target + "/" + p.primary, Source: root, Target: p.target, Modules: dirs, Exclude: nodeCaches,
	})
	if err != nil {
		return fmt.Sprintf("the tree cannot be checked against %s (%v)", p.primary, err), nodetree.Report{Format: "unknown"}
	}
	return firsts(report.Problems), report
}

// installScripts are the scripts of the project an install would have run.
func installScripts(dir string) []string {
	var manifest struct {
		Scripts map[string]any `json:"scripts"`
	}
	readJSON(dir+"/package.json", &manifest)
	var names []string
	for _, name := range []string{"install", "postinstall", "preinstall", "prepare"} {
		if _, declared := manifest.Scripts[name]; declared {
			names = append(names, name)
		}
	}
	return names
}
