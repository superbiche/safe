//go:build linux

package yarn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	goruntime "runtime"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/nodetree"
	"github.com/superbiche/safe/internal/projectlane"
)

// Three things have to be the same: the artifact that is judged, the archive
// Yarn unpacks and the folder it ends in.
//
//   - A Yarn lockfile holds, for each package, the checksum of the archive Yarn
//     makes from the registry's one. That checksum is part of what the lane
//     judges: another one is another artifact.
//   - The frozen install reads the archives from a cache that only the lane
//     writes to, and Yarn holds each to the checksum of the judged lockfile
//     (checksumBehavior is throw, whatever the project says).
//   - The tree is then walked as Node reads it, and each folder held to the
//     package that Yarn's own resolution puts there.
//
// A tree the lane installed before for the same lockfile, manifests and
// settings is not installed again (projectlane/keptree.go), and another
// installation starts from a copy of it. Its packages are then those an earlier
// install unpacked from archives held the same way.
//
// What stays unproved: the checksum says nothing of the registry's integrity
// hash. The first archive of a version is what the registry served over TLS.
// Yarn writes no checksum for a package of another platform, and none at all is
// there when the same lockfile is read on that platform.

// assumptions are what the check of the tree takes as given.
var assumptions = []string{
	"install_command_trusted: the install command is the operator's Yarn with scripts, plugins and constraints off; it runs with the installing user's filesystem access and its writes are not confined",
	"archive_rests_on_yarn: Yarn holds each archive of the lane's cache to the checksum of the judged lockfile when it opens it",
	"checksum_is_yarns_own: that checksum is of the archive Yarn made, not the registry's integrity hash; the first archive of a version is taken as the registry serves it over TLS",
}

var limits = []string{
	"attests which package Node reaches under each name, and its name and version, not the bytes of its files",
	"a package for one platform can have no checksum in the lockfile: its bytes rest on TLS and on the registry",
	"a file edited in place since the lane installed it is not seen when the tree is kept or built upon; removing node_modules has everything installed anew",
	"the commands in .bin, " + stateFile + " and " + packageMap + " are as Yarn wrote them",
}

// packageMap is the map of the tree that Yarn 4.18 and later write for Node. A
// Node that gets it (nodeExperimentalPackageMap, off by default) finds packages
// by it and not by their folders.
const packageMap = ".package-map.json"

// plan is the lockfile that is judged, with the resolution Yarn made of it.
type plan struct {
	lock *lockfile
	// needs are the packages each one of the plan gets, by locator.
	needs map[string][]need
	// dirs are the workspaces by their locator.
	dirs map[string]string
}

type need struct{ name, locator string }

// explain asks Yarn who gets which package. The lockfile alone does not say it:
// resolutions, package extensions and peer dependencies change the answer. The
// two readings have to name the same packages.
func (c *command) explain(r *lane.Run, lock *lockfile) *lane.Stop {
	out := c.told
	if out == nil {
		var code int
		if out, code = c.rt.run(c.projection, askLimit, "info", "-A", "-R", "--json"); code != 0 {
			return failed(r, "Yarn could not describe the plan", out, code, breakageAbove)
		}
	}
	p, err := readInfo(out, lock)
	if err != nil {
		return lane.Broken("Yarn's description of the plan does not go with its lockfile ("+laneredact.Text(err.Error())+")", "report it with safe doctor")
	}
	for _, dir := range append([]string{""}, c.dirs()...) {
		if !slices.ContainsFunc(sortedNames(p.dirs), func(locator string) bool { return p.dirs[locator] == dir }) {
			return lane.Broken("Yarn's plan has no workspace in "+laneredact.Text(dir), "report it with safe doctor")
		}
	}
	if len(p.dirs) != len(c.members)+1 {
		return lane.Broken("Yarn's plan has a workspace that its own list does not have", "report it with safe doctor")
	}
	c.plan = p
	c.keep(r, out)
	return nil
}

// real takes the virtual part out of a locator: name@virtual:<hash>#<ref> is
// one instance of name@<ref>, for one set of peer dependencies.
func real(locator string) string {
	d, ok := splitIdent(locator)
	if rest, virtual := strings.CutPrefix(d.rng, "virtual:"); ok && virtual {
		if _, reference, ok := strings.Cut(rest, "#"); ok {
			return d.name + "@" + reference
		}
	}
	return locator
}

func readInfo(out []byte, lock *lockfile) (*plan, error) {
	p := &plan{lock: lock, needs: map[string][]need{}, dirs: map[string]string{}}
	for line := range strings.Lines(string(out)) {
		var item struct {
			Value    string `json:"value"`
			Children struct {
				Dependencies []struct {
					Descriptor string  `json:"descriptor"`
					Locator    *string `json:"locator"`
				} `json:"Dependencies"`
			} `json:"children"`
		}
		if json.Unmarshal([]byte(line), &item) != nil || item.Value == "" {
			continue
		}
		locator := real(item.Value)
		e := lock.at[locator]
		if e == nil {
			return nil, fmt.Errorf("the lockfile has no %s", locator)
		}
		if dir, is := e.workspace(); is {
			p.dirs[locator] = dir
		}
		needs := p.needs[locator]
		for _, d := range item.Children.Dependencies {
			name, ok := splitIdent(d.Descriptor)
			if !ok || d.Locator == nil {
				continue
			}
			to := need{name.name, real(*d.Locator)}
			if lock.at[to.locator] == nil {
				return nil, fmt.Errorf("the lockfile has no %s", to.locator)
			}
			if !slices.Contains(needs, to) {
				needs = append(needs, to)
			}
		}
		p.needs[locator] = needs
	}
	for _, e := range lock.entries {
		if _, described := p.needs[e.locator]; !described {
			return nil, fmt.Errorf("Yarn does not name %s", e.locator)
		}
	}
	return p, nil
}

// roots are the packages the command names, at the versions they resolved to,
// and the workspaces that have them.
func (c *command) roots(r *lane.Run) *lane.Stop {
	named, _ := c.line.packages()
	for _, locator := range sortedNames(c.plan.dirs) {
		dir := c.plan.dirs[locator]
		if c.line.verb == "add" && dir != c.workspace() {
			continue
		}
		for _, n := range c.plan.needs[locator] {
			e := c.plan.lock.below(c.plan.lock.at[n.locator])
			if e == nil || !slices.ContainsFunc(named, func(a asked) bool { return a.is(n.name) }) {
				continue
			}
			if _, _, ok := e.registry(); !ok {
				continue
			}
			if root := (projectlane.NamedRoot{Name: e.name, Version: e.version}); !slices.Contains(r.Plan.Roots, root) {
				r.Plan.Roots = append(r.Plan.Roots, root)
			}
			if !slices.Contains(r.Plan.Targets, dir) {
				r.Plan.Targets = append(r.Plan.Targets, dir)
			}
		}
	}
	return nil
}

func (a asked) is(name string) bool {
	if a.pattern {
		fits, err := path.Match(a.name, name)
		return err == nil && fits
	}
	return a.name == name
}

// workspace is the directory of the workspace the command works on.
func (c *command) workspace() string {
	best := ""
	for _, m := range c.members {
		if c.line.member != "" && m.name == c.line.member {
			return m.dir
		}
		if c.line.member == "" && (c.within == m.dir || strings.HasPrefix(c.within, m.dir+"/")) && len(m.dir) > len(best) {
			best = m.dir
		}
	}
	return best
}

// Graph is a lockfile as the lane judges it. A package that Yarn patches is
// judged as the registry's package below the patch, which has an entry of its
// own: the patch is a file of the project, or Yarn's.
func (c *command) Graph(r *lane.Run, file string, hosts projectlane.Hosts) (projectlane.Graph, error) {
	raw, err := lane.ReadFile(file)
	if err != nil {
		return projectlane.Graph{}, err
	}
	lock, err := readLockfile(raw)
	if err != nil {
		return projectlane.Graph{}, err
	}
	var by *plan
	if file == r.Plan.Lockfile {
		by = c.plan
	}
	return projectlane.NewGraph("npm", artifacts(lock, by, c.from), hosts)
}

// unchecked stands for the checksum of a package that has none because it is
// for one platform. Another entry without one has nothing to be held to.
const unchecked = "unchecked"

func artifacts(lock *lockfile, by *plan, from projectlane.Registries) (list []projectlane.Artifact) {
	namedBy, needs := map[string][]string{}, map[string][]string{}
	if by != nil {
		for locator, list := range by.needs {
			from := lock.below(lock.at[locator])
			for _, n := range list {
				if to := lock.below(lock.at[n.locator]); from != nil && to != nil && !slices.Contains(needs[from.locator], to.locator) {
					needs[from.locator] = append(needs[from.locator], to.locator)
				}
			}
		}
		for locator, dir := range by.dirs {
			for _, n := range by.needs[locator] {
				if e := lock.below(lock.at[n.locator]); e != nil && !slices.Contains(namedBy[e.locator], dir) {
					namedBy[e.locator] = append(namedBy[e.locator], dir)
				}
			}
		}
	}
	for _, e := range lock.entries {
		version, archive, ok := e.registry()
		if !ok {
			continue
		}
		if archive == "" {
			archive = strings.TrimSuffix(from.Of(e.name), "/") + "/" + e.name + "/-/" + path.Base(e.name) + "-" + version + ".tgz"
		}
		// The digest is the archive's. What Yarn writes before it only says which
		// of its caches the archive is from.
		_, hash, _ := strings.Cut(e.checksum, "/")
		if hash == "" && e.conditions != "" {
			hash = unchecked
		}
		slices.Sort(namedBy[e.locator])
		a := projectlane.Artifact{Name: e.name, Version: version, Source: publicArchive(archive), Hash: hash, Path: e.locator, Optional: e.conditions != "", NamedBy: namedBy[e.locator], Needs: needs[e.locator]}
		list = append(list, a)
		var aliases []string
		for _, d := range e.descriptors {
			if d.name != e.name && !slices.Contains(aliases, d.name) {
				aliases = append(aliases, d.name)
				a.Alias, a.Path = d.name, e.locator+" as "+d.name
				list = append(list, a)
			}
		}
	}
	return list
}

// publicArchive gives an archive of Yarn's name for the public registry the
// registry's own: both are the same files.
func publicArchive(archive string) string {
	if at, err := url.Parse(archive); err == nil && at.Scheme == "https" && at.Host == "registry.yarnpkg.com" && at.User == nil {
		return publicServer + strings.TrimPrefix(archive, "https://registry.yarnpkg.com")
	}
	return archive
}

// --- the installed tree -----------------------------------------------------------------

// selected are the workspaces a command installs: all of them, or those that
// workspaces focus names with the ones they need.
func (c *command) selected() map[string]bool {
	chosen := map[string]bool{}
	var queue []string
	for locator, dir := range c.plan.dirs {
		wanted := c.line.verb != "focus" || c.line.all
		if !wanted && len(c.line.operands) == 0 {
			wanted = dir == c.workspace()
		} else if !wanted {
			wanted = slices.Contains(c.line.operands, c.plan.lock.at[locator].name)
		}
		if wanted {
			chosen[locator] = true
			queue = append(queue, locator)
		}
	}
	for len(queue) > 0 {
		at := queue[0]
		queue = queue[1:]
		for _, n := range c.wants(at) {
			if _, is := c.plan.dirs[n.locator]; is && !chosen[n.locator] {
				chosen[n.locator] = true
				queue = append(queue, n.locator)
			}
		}
	}
	return chosen
}

// wants are the packages a workspace gets, without the development ones when
// the command leaves them out.
func (c *command) wants(locator string) []need {
	needs := c.plan.needs[locator]
	if c.line.verb != "focus" || !c.line.production {
		return needs
	}
	var m manifest
	json.Unmarshal(c.manifest(path.Join(c.plan.dirs[locator], "package.json")), &m)
	return slices.DeleteFunc(slices.Clone(needs), func(n need) bool {
		_, dev := m.DevDependencies[n.name]
		_, also := m.Dependencies[n.name]
		_, optional := m.OptionalDependencies[n.name]
		return dev && !also && !optional
	})
}

func (c *command) manifest(name string) []byte {
	raw, _ := lane.ReadFile(c.projection + "/" + name)
	return raw
}

func (c *command) tree() nodetree.Plan {
	p := nodetree.Plan{Packages: map[string]nodetree.PlanPackage{}, Projects: map[string][]nodetree.PlanEdge{}, State: []string{stateFile, packageMap}, Hidden: true}
	edges := func(needs []need) (list []nodetree.PlanEdge) {
		for _, n := range needs {
			if dir, is := c.plan.dirs[n.locator]; is {
				list = append(list, nodetree.PlanEdge{Name: n.name, ID: dir, Workspace: true})
			} else {
				list = append(list, nodetree.PlanEdge{Name: n.name, ID: n.locator, Optional: c.skippable(n.locator)})
			}
		}
		return list
	}
	chosen := c.selected()
	for _, e := range c.plan.lock.entries {
		if dir, is := e.workspace(); is {
			p.Projects[dir] = nil
			if chosen[e.locator] {
				p.Projects[dir] = edges(c.wants(e.locator))
			}
			continue
		}
		base := c.plan.lock.below(e)
		p.Packages[e.locator] = nodetree.PlanPackage{Name: base.name, Version: base.version, Needs: edges(c.plan.needs[e.locator]), MayBeAbsent: c.skippable(e.locator)}
	}
	return p
}

// skippable: Yarn leaves out a package whose conditions this machine does not
// meet, whoever asks for it.
func (c *command) skippable(locator string) bool {
	for e := c.plan.lock.at[locator]; e != nil; {
		if e.conditions != "" {
			return true
		}
		below := c.plan.lock.below(e)
		if below == e {
			break
		}
		e = below
	}
	return false
}

// verify is the check the transaction runs on the installed trees.
func (c *command) verify(_ context.Context, trees map[string]string) (projectlane.TreeReport, error) {
	report := projectlane.TreeReport{Limits: limits}
	result, err := c.tree().Verify(trees)
	if err != nil {
		return report, err
	}
	for _, p := range result.Problems {
		report.Problems = append(report.Problems, projectlane.TreeProblem{Path: p.Path, Problem: p.Problem, Name: p.Name, Version: p.Version, FoundName: p.FoundName, FoundVersion: p.FoundVersion, Detail: p.Detail})
	}
	c.at = map[string][]string{}
	for locator, places := range result.At {
		base := c.plan.lock.below(c.plan.lock.at[locator])
		c.at[base.locator] = append(c.at[base.locator], places...)
	}
	for _, locator := range sortedNames(c.at) {
		e := c.plan.lock.at[locator]
		report.Present = append(report.Present, projectlane.TreePresent{Name: e.name, Version: e.version, Path: locator})
	}
	report.PresentAll = report.Present
	report.Checked, report.Absent = len(c.at), len(result.Absent)
	return report, nil
}

// Publication is the judged lockfile with the manifests Yarn rewrote, and the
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
	add(&request.Publish, c.projection, "yarn.lock")
	for _, name := range c.changed {
		add(&request.Publish, c.projection, name)
	}
	if c.moved != nil {
		request.Publish = append(request.Publish, projectlane.File{Rel: configFile, Content: c.moved})
	}
	request.Layout = &projectlane.TreeLayout{Root: "node_modules"}
	if r.Plan.LockOnly {
		return request, stop
	}
	for _, name := range c.files {
		if name != "yarn.lock" && !slices.Contains(c.changed, name) {
			add(&request.Copy, c.snapshot, name)
		}
	}
	// The name is one that nothing in the project has.
	config := c.project.alone()
	if c.focuser != nil {
		config.doc["plugins"] = []any{map[string]any{"path": c.focuser.path, "spec": c.focuser.spec}}
	}
	request.Copy = append(request.Copy, projectlane.File{Rel: c.rt.rc, Content: config.file()})
	request.Live[c.rt.rc] = "absent"
	request.Layout.Members, request.Layout.Check, request.Layout.Assumptions = c.dirs(), c.verify, assumptions
	request.Layout.Key, request.Layout.Mark = c.treeKey(), stateFile
	request.Layout.Repair = func() bool { return c.plan.lock.dropOthers(r.Storage.Dir("yarn") + "/cache") }
	request.Layout.Artifacts = map[string]string{}
	for _, e := range c.plan.lock.entries {
		request.Layout.Artifacts[e.locator] = e.checksum
	}
	request.Env = c.rt.environ()
	args := []string{"install", "--immutable", "--mode=skip-build"}
	if c.line.verb == "focus" {
		args, stop = c.focus(r)
	}
	request.Argv = c.rt.argv(args...)
	return request, stop
}

// treeKey names everything that decides the tree: the judged lockfile, what the
// manifests ask for, the settings of the linker, the workspaces of the command
// and the Yarn that installs. A plugin decides what it likes, so a command that
// needs one has no key.
func (c *command) treeKey() string {
	if c.focuser != nil {
		return ""
	}
	key := struct {
		Yarn, Machine, Lockfile string
		Settings                map[string]string
		Manifests               map[string]map[string]json.RawMessage
		Projects                map[string][]nodetree.PlanEdge
	}{Yarn: c.rt.version, Machine: goruntime.GOOS + "/" + goruntime.GOARCH, Lockfile: lane.Digest(c.manifest("yarn.lock")),
		Settings: map[string]string{}, Manifests: map[string]map[string]json.RawMessage{}, Projects: c.tree().Projects}
	for _, name := range words("nodeLinker nmHoistingLimits nmMode nmSelfReferences supportedArchitectures packageExtensions") {
		key.Settings[name] = c.known[name].text()
	}
	for _, dir := range append([]string{""}, c.dirs()...) {
		var all map[string]json.RawMessage
		if json.Unmarshal(c.manifest(path.Join(dir, "package.json")), &all) != nil {
			return ""
		}
		asks := map[string]json.RawMessage{}
		for _, field := range words("name bin dependencies devDependencies optionalDependencies peerDependencies dependenciesMeta peerDependenciesMeta installConfig resolutions workspaces") {
			if value, there := all[field]; there {
				asks[field] = value
			}
		}
		key.Manifests[dir] = asks
	}
	raw, err := json.Marshal(key)
	if err != nil {
		return ""
	}
	return lane.Digest(raw)
}

func (c *command) focus(r *lane.Run) (args []string, stop *lane.Stop) {
	args = []string{"workspaces", "focus"}
	if c.line.production {
		args = append(args, "--production")
	}
	if c.line.all {
		return append(args, "--all"), nil
	}
	if len(c.line.operands) > 0 {
		return append(args, c.line.operands...), nil
	}
	dir := c.workspace()
	for locator, at := range c.plan.dirs {
		if at == dir {
			return append(args, c.plan.lock.at[locator].name), nil
		}
	}
	return nil, r.Unsupported("a workspace that cannot be named").As(lane.CommandForm)
}

// --- the scripts ----------------------------------------------------------------------------

// Scripts lists what the frozen install left unrun, from the installed files: a
// Yarn lockfile does not say. A package that was carried over from the last tree
// is not listed again. The project's own scripts are read as npm's are.
func (c *command) Scripts(r *lane.Run, manifest string, request projectlane.ScriptsRequest) (projectlane.ScriptsReport, error) {
	tree := request.TreeRoot != ""
	empty := r.Scratch + "/no-packages.json"
	if err := lane.WriteFile(empty, []byte(`{"lockfileVersion":3,"packages":{"":{}}}`)); err != nil {
		return projectlane.ScriptsReport{}, err
	}
	request.Previous, request.PreviousUnreadable, request.TreeRoot = nil, false, ""
	report, err := projectlane.ReadScriptsFiles(empty, "", manifest, request)
	if err != nil {
		return report, err
	}
	// Yarn runs three of the events that npm runs on an install.
	if report.Root != nil {
		report.Root.Events = yarnEvents(report.Root.Events)
	}
	for i := range report.MemberRoots {
		report.MemberRoots[i].Events = yarnEvents(report.MemberRoots[i].Events)
	}
	if !tree {
		return report, nil
	}
	report.Source = projectlane.ScriptsSource
	for _, locator := range sortedNames(c.at) {
		e, places := c.plan.lock.at[locator], c.at[locator]
		if len(places) == 0 {
			continue
		}
		slices.Sort(places)
		if places = slices.DeleteFunc(places, r.Carried); len(places) == 0 {
			continue
		}
		item := projectlane.ScriptPackage{Name: e.name, Version: e.version, Path: places[0], RebuildPath: places[0], Events: []string{}}
		events, gyp, err := projectlane.InstallScripts(r.Project + "/" + places[0])
		switch {
		case err != nil:
			report.Unread = append(report.Unread, item)
		case len(events) > 0 || gyp:
			item.Events, item.Gyp = append(item.Events, events...), gyp
			report.Packages = append(report.Packages, item)
		}
	}
	report.Total, report.UnreadTotal = len(report.Packages), len(report.Unread)
	if len(report.Packages) > request.Limit || len(report.Unread) > request.Limit {
		return report, errors.New("more packages have scripts than a report lists")
	}
	return report, nil
}

func yarnEvents(events []string) []string {
	return slices.DeleteFunc(events, func(event string) bool { return !slices.Contains(words("preinstall install postinstall"), event) })
}
