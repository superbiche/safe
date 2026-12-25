//go:build linux

package golang

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/projectlane"
)

// document is what the lane judges: the files that say which modules go may
// fetch and what their content is. Two projects with the same document have the
// same modules, and it is the same in each checkout of a repository.
type document struct {
	Schema int `json:"schema"`
	// Whole: every module with a hash counts, not only those go.mod lists.
	Whole bool     `json:"whole,omitempty"`
	Mods  []member `json:"mods"`
	// Work has the replacements of an active go.work. The rest of that file
	// says where the modules are, and go.work.sum only holds what the go.mod
	// files lead to.
	Work string `json:"work,omitempty"`
	// Vendor is vendor/modules.txt when go builds from there.
	Vendor string `json:"vendor,omitempty"`
}

// member is one module of the project. Dir is relative to the project.
type member struct {
	Dir string `json:"dir"`
	Mod string `json:"mod"`
	Sum string `json:"sum"`
}

// module files of a project, by absolute path.
type source struct{ dir, mod, sum string }

func readDocument(raw []byte) (d document, err error) {
	if err = json.Unmarshal(raw, &d); err == nil && (d.Schema != 1 || len(d.Mods) == 0) {
		err = errors.New("not a document of the lane")
	}
	return d, err
}

// Document implements lane.Several.
func (c *command) Document(read func(dir, name string) (lane.Committed, error)) (lane.Committed, error) {
	d := document{Schema: 1, Whole: c.whole}
	file := func(path string) (lane.Committed, error) { return read(filepath.Dir(path), filepath.Base(path)) }
	out := lane.Committed{Found: true}
	for i, m := range c.modules {
		mod, err := file(m.mod)
		if err != nil {
			return out, err
		}
		if i == 0 {
			out.Repository = mod.Repository
		}
		if !mod.Found {
			out.Found = false
			return out, nil
		}
		sum, err := file(m.sum)
		if err != nil {
			return out, err
		}
		dir, err := filepath.Rel(c.root, m.dir)
		if err != nil {
			return out, err
		}
		d.Mods = append(d.Mods, member{dir, string(mod.Raw), string(sum.Raw)})
	}
	if c.workFile != "" {
		work, err := file(c.workFile)
		if err != nil {
			return out, err
		}
		if d.Work, err = replacements(work.Raw); err != nil {
			return out, err
		}
	}
	if c.vendor != "" {
		vendored, err := file(c.vendor)
		if err != nil {
			return out, err
		}
		d.Vendor = string(vendored.Raw)
	}
	raw, err := json.Marshal(d)
	out.Raw = raw
	return out, err
}

// replacements are those of a go.work, in go's own form.
func replacements(raw []byte) (string, error) {
	work, err := readModfile(raw)
	if err != nil {
		return "", err
	}
	var out strings.Builder
	for _, r := range work.replaces {
		fmt.Fprintf(&out, "replace %s => %s\n", r.old.quoted(), r.with.quoted())
	}
	return out.String(), nil
}

func (m module) quoted() string {
	text := strconv.Quote(m.path)
	if m.version != "" {
		text += " " + m.version
	}
	return text
}

// found is a module that go may compile.
type found struct {
	module
	// alias is the path it stands in for, by a replacement.
	alias, hash string
	direct      bool
}

// contents is what a document says.
type contents struct {
	modules []found
	// unhashed are the required modules whose content hash go.sum does not hold.
	unhashed []found
	// own are the module paths of the document's own go.mod files.
	own []string
	// local are the replacements by a directory, unbuilt the modules that have
	// a hash and that go.mod does not list.
	local, unbuilt []string
}

var goVersion = regexp.MustCompile(`\A1\.(\d+)`)

// minor is the N of "go 1.N". A go.mod without the line is of go 1.16.
func (m *modfile) minor() int {
	if found := goVersion.FindStringSubmatch(m.goVersion); found != nil {
		n, _ := strconv.Atoi(found[1])
		return n
	}
	return 16
}

// read lists the modules of a document. Since go 1.17 go.mod lists every
// module that provides a package to the main module; before that, and in a
// workspace, only the hashes in go.sum say what go may fetch.
func (d document) read() (out contents, err error) {
	sums := map[module]string{}
	type listed struct {
		requirement
		replaces []replacement
	}
	var requires []listed
	work, err := readModfile([]byte(d.Work))
	if err != nil {
		return out, fmt.Errorf("go.work: %w", err)
	}
	for _, m := range d.Mods {
		mod, err := readModfile([]byte(m.Mod))
		if err != nil {
			return out, fmt.Errorf("go.mod: %w", err)
		}
		if err := readSums([]byte(m.Sum), sums); err != nil {
			return out, fmt.Errorf("go.sum: %w", err)
		}
		if mod.module != "" && !slices.Contains(out.own, mod.module) {
			out.own = append(out.own, mod.module)
		}
		replaces := append(slices.Clone(work.replaces), mod.replaces...)
		for _, r := range mod.requires {
			requires = append(requires, listed{r, replaces})
		}
	}
	seen := map[module]*found{}
	seenUnhashed := map[module]*found{}
	addTo := func(dst map[module]*found, f found) {
		if known := dst[f.module]; known != nil {
			known.direct = known.direct || f.direct
			return
		}
		dst[f.module] = &f
	}
	add := func(f found) { addTo(seen, f) }
	for _, r := range requires {
		with, replaced, local := resolved(r.module, r.replaces)
		if local {
			if !slices.Contains(out.local, r.path) {
				out.local = append(out.local, r.path)
			}
			continue
		}
		if slices.Contains(out.own, with.path) {
			continue
		}
		if d.Vendor == "" {
			f := found{module: with, hash: sums[with], direct: !r.indirect}
			if replaced && with.path != r.path {
				f.alias = r.path
			}
			if f.hash != "" {
				add(f)
			} else {
				addTo(seenUnhashed, f)
			}
		}
	}
	if d.Vendor != "" {
		vendored, err := readVendored([]byte(d.Vendor))
		if err != nil {
			return out, fmt.Errorf("vendor/modules.txt: %w", err)
		}
		for _, m := range vendored {
			hash := sums[m]
			if hash == "" {
				hash = "vendored"
			}
			add(found{module: m, hash: hash, direct: slices.ContainsFunc(requires, func(r listed) bool { return r.path == m.path && !r.indirect })})
		}
	}
	for m, hash := range sums {
		if seen[m] != nil {
			continue
		}
		if d.Whole && d.Vendor == "" {
			add(found{module: m, hash: hash})
		} else {
			out.unbuilt = append(out.unbuilt, m.path+"@"+m.version)
		}
	}
	for _, f := range seen {
		out.modules = append(out.modules, *f)
	}
	for _, f := range seenUnhashed {
		out.unhashed = append(out.unhashed, *f)
	}
	byModule := func(a, b found) int { return strings.Compare(a.path+"@"+a.version, b.path+"@"+b.version) }
	slices.SortFunc(out.modules, byModule)
	slices.SortFunc(out.unhashed, byModule)
	slices.Sort(out.unbuilt)
	return out, nil
}

// Graph implements lane.Manager.
func (c *command) Graph(r *lane.Run, file string, hosts projectlane.Hosts) (projectlane.Graph, error) {
	raw, err := lane.ReadFile(file)
	if err != nil {
		return projectlane.Graph{}, err
	}
	d, err := readDocument(raw)
	if err != nil {
		return projectlane.Graph{}, err
	}
	read, err := d.read()
	if err != nil {
		return projectlane.Graph{}, err
	}
	if file == r.Plan.Lockfile || r.Baseline().IsDisk {
		// What the committed files of a workspace lead to is there already.
		read.modules = append(read.modules, c.led...)
	}
	artifacts := make([]projectlane.Artifact, 0, len(read.modules))
	for _, f := range read.modules {
		a := projectlane.Artifact{Name: f.path, Version: f.version, Alias: f.alias, Hash: f.hash, Path: f.path + "@" + f.version, Registry: registryHost}
		if f.direct || slices.ContainsFunc(r.Plan.Roots, func(root projectlane.NamedRoot) bool { return root.Name == f.path }) {
			a.NamedBy = []string{""}
		}
		origin, unlisted := c.origin(f.path)
		if unlisted {
			a.Kind = projectlane.KindUnlisted
		}
		a.Source = origin + "/" + escape(f.path) + "/@v/" + escape(f.version) + ".zip"
		if origin != publicOrigin {
			a.Registry = ""
		}
		artifacts = append(artifacts, a)
	}
	return projectlane.NewGraph(ecosystem, artifacts, hosts)
}

// ForScan gives the project scan copies of go.mod and go.sum without the
// modules that the lane treats as private.
func (c *command) ForScan(r *lane.Run, name string, raw []byte) (filtered []byte, hidden int) {
	if name != "go.mod" && name != "go.sum" {
		return raw, 0
	}
	view := c.view
	if r != nil {
		v, stop := r.Private()
		if stop != nil {
			return nil, 1
		}
		view = v
	}
	private := func(path string) bool {
		if view != nil && view.Match(ecosystem, path).Lane != "none" {
			return true
		}
		return privtrust.MatchPrefixPatterns(c.operator.GONOSUMDB, path) ||
			c.accepted[path] && privtrust.MatchPrefixPatterns(c.env.GONOSUMDB, path)
	}
	switch name {
	case "go.sum":
		return filterGoSum(raw, private)
	case "go.mod":
		return filterGoMod(raw, private)
	}
	return raw, 0
}

func filterGoSum(raw []byte, private func(string) bool) ([]byte, int) {
	var out strings.Builder
	removed := map[string]bool{}
	for line := range strings.Lines(string(raw)) {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			out.WriteString(line)
			continue
		}
		if len(fields) != 3 {
			return nil, 1
		}
		if private(fields[0]) {
			removed[fields[0]] = true
			continue
		}
		out.WriteString(line)
	}
	if len(removed) == 0 {
		return raw, 0
	}
	return []byte(out.String()), len(removed)
}

func filterGoMod(raw []byte, private func(string) bool) ([]byte, int) {
	mod, err := readModfile(raw)
	if err != nil {
		return nil, 1
	}
	hide := map[string]bool{}
	for _, rep := range mod.replaces {
		if private(rep.old.path) || (!rep.local() && private(rep.with.path)) {
			hide[rep.old.path] = true
		}
	}
	hidden := func(path string) bool { return private(path) || hide[path] }
	var out strings.Builder
	removed := map[string]bool{}
	block := ""
	for line := range strings.Lines(string(raw)) {
		words, _, err := splitLine(line)
		if err != nil {
			return nil, 1
		}
		if len(words) == 0 {
			out.WriteString(line)
			continue
		}
		verb := block
		rest := words
		if block == "" {
			verb, rest = words[0].text, words[1:]
			if len(rest) == 1 && rest[0].is("(") {
				block = verb
				out.WriteString(line)
				continue
			}
		} else if len(words) == 1 && words[0].is(")") {
			block = ""
			out.WriteString(line)
			continue
		}
		switch verb {
		case "module":
			if len(rest) == 1 && private(rest[0].text) {
				removed[rest[0].text] = true
				out.WriteString("module safe-private-omitted\n")
				continue
			}
		case "require", "exclude", "tool":
			if len(rest) >= 1 && hidden(rest[0].text) {
				removed[rest[0].text] = true
				continue
			}
		case "replace":
			arrow := -1
			for i, w := range rest {
				if w.is("=>") {
					arrow = i
					break
				}
			}
			if arrow > 0 && arrow+1 < len(rest) {
				oldPath, withPath := rest[0].text, rest[arrow+1].text
				withLocal := len(rest)-(arrow+1) == 1
				if hidden(oldPath) || (!withLocal && private(withPath)) {
					removed[oldPath] = true
					continue
				}
			}
		}
		out.WriteString(line)
	}
	if len(removed) == 0 {
		return raw, 0
	}
	return []byte(out.String()), len(removed)
}
