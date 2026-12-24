package discovery

import (
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// The files a JavaScript package manager installs from.
var javascript = names(`package.json package-lock.json npm-shrinkwrap.json pnpm-lock.yaml yarn.lock bun.lock bun.lockb`)

// OutsideWorkspace removes from the inventory the JavaScript projects that an
// install at base does not touch: base declares a workspace, and they have a
// lockfile of their own in a directory that no pattern of it names (a vendored
// copy of another repository). It returns their directories.
//
// A repository that declares no workspace is left as it is: nothing says then
// which of its projects an install is about.
func (v *Inventory) OutsideWorkspace(base string) []string {
	patterns := workspace(base)
	if len(patterns) == 0 {
		return nil
	}
	outside := map[string]bool{}
	var dirs []string
	for _, file := range v.Lockfiles {
		dir := filepath.Dir(file)
		rel, err := filepath.Rel(base, dir)
		if err != nil || rel == "." || !javascript[filepath.Base(file)] || outside[dir] || member(patterns, rel) {
			continue
		}
		outside[dir] = true
		dirs = append(dirs, dir)
	}
	if len(dirs) == 0 {
		return nil
	}
	covered := func(dir string) bool {
		for ; len(dir) > len(base); dir = filepath.Dir(dir) {
			if outside[dir] {
				return true
			}
		}
		return false
	}
	keep := func(files []string) []string {
		var kept []string
		for _, file := range files {
			if !javascript[filepath.Base(file)] || !covered(filepath.Dir(file)) {
				kept = append(kept, file)
			}
		}
		return kept
	}
	v.Lockfiles, v.Manifests, v.Sources = keep(v.Lockfiles), keep(v.Manifests), keep(v.Sources)
	// A root stays when something else than JavaScript made it one.
	other := map[string]bool{}
	for _, file := range v.Manifests {
		other[filepath.Dir(file)] = true
	}
	var roots []string
	for _, root := range v.Roots {
		if !covered(root) || other[root] {
			roots = append(roots, root)
		}
	}
	v.Roots = roots
	v.outside = outside
	return dirs
}

// Outside reports whether a root is a JavaScript project left out of the
// inventory: its other ecosystems are still audited.
func (v *Inventory) Outside(root string) bool {
	for dir := root; ; dir = filepath.Dir(dir) {
		if v.outside[dir] {
			return true
		}
		if dir == filepath.Dir(dir) {
			return false
		}
	}
}

// workspace reads the patterns of the workspace base declares, nil when it
// declares none or when they cannot be read with certainty.
func workspace(base string) []string {
	if raw, err := os.ReadFile(filepath.Join(base, "pnpm-workspace.yaml")); err == nil {
		return pnpmPatterns(string(raw))
	}
	raw, err := os.ReadFile(filepath.Join(base, "package.json"))
	if err != nil {
		return nil
	}
	var manifest struct {
		Workspaces json.RawMessage `json:"workspaces"`
	}
	if json.Unmarshal(raw, &manifest) != nil || len(manifest.Workspaces) == 0 {
		return nil
	}
	var patterns []string
	if json.Unmarshal(manifest.Workspaces, &patterns) == nil {
		return patterns
	}
	var object struct{ Packages []string }
	if json.Unmarshal(manifest.Workspaces, &object) != nil {
		return nil
	}
	return object.Packages
}

// pnpmPatterns reads the list under packages:, one pattern per line as pnpm
// documents it. Another shape gives nil.
func pnpmPatterns(text string) []string {
	var patterns []string
	inside := false
	for line := range strings.Lines(text) {
		if at := strings.Index(line, " #"); at >= 0 {
			line = line[:at]
		}
		body := strings.TrimSpace(line)
		if body == "" || body[0] == '#' {
			continue
		}
		value, item := strings.CutPrefix(body, "-")
		switch {
		case body == "packages:" && line[0] == 'p':
			inside = true
		case inside && item:
			value = strings.Trim(strings.TrimSpace(value), `"'`)
			if value == "" || strings.ContainsAny(value, `"'`) {
				return nil
			}
			patterns = append(patterns, value)
		case line[0] != ' ':
			if strings.HasPrefix(body, "packages") {
				return nil
			}
			inside = false
		case inside:
			return nil
		}
	}
	return patterns
}

// member reports whether a directory of the workspace root is one of its
// packages. The last pattern that names it decides, as a leading ! excludes.
func member(patterns []string, rel string) bool {
	found := false
	for _, pattern := range patterns {
		pattern, not := strings.CutPrefix(pattern, "!")
		pattern = strings.TrimSuffix(strings.TrimPrefix(pattern, "./"), "/")
		if segments(strings.Split(pattern, "/"), strings.Split(rel, "/")) {
			found = !not
		}
	}
	return found
}

func segments(pattern, name []string) bool {
	if len(pattern) == 0 {
		return len(name) == 0
	}
	if pattern[0] == "**" {
		for i := 0; i <= len(name); i++ {
			if segments(pattern[1:], name[i:]) {
				return true
			}
		}
		return false
	}
	if len(name) == 0 {
		return false
	}
	// A pattern path.Match cannot read (braces are not special to it) may
	// name the directory. Nothing is left out on a guess.
	ok, err := path.Match(pattern[0], name[0])
	return (ok || err != nil || strings.ContainsAny(pattern[0], "{}()|")) && segments(pattern[1:], name[1:])
}
