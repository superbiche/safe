package pnpm

import (
	"errors"
	"fmt"
	"path"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/superbiche/safe/internal/nodetree"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/yamlsubset"
)

// lockfile is a pnpm-lock.yaml of version 9, the one pnpm 9 to 12 write.
//
// It names no source for a registry package: pnpm takes the archive from the
// registry its configuration gives for the name, and holds it to the hash of
// the lockfile. So the source of an artifact is read from the lockfile and
// from the registries together.
type lockfile struct {
	importers map[string]importer
	packages  map[string]entry
	snapshots map[string]snapshot
	// own is the document in which pnpm locks itself and its configuration
	// dependencies, nil without one.
	own *yamlsubset.Node
	// hooked: a pnpmfile took part in the resolution.
	hooked bool
}

// importer is the project or one of its workspaces.
type importer struct{ prod, dev, optional []edge }

// edge is a dependency by the name it is installed under. to is a key of the
// snapshots. Without one, link is the directory it leads to.
type edge struct {
	name, to, link string
	optional       bool
}

// entry is one package: what is fetched.
type entry struct {
	name, version string
	// kind is a Kind of projectlane, tarball the location the lockfile gives.
	kind, integrity, tarball string
	bundled                  []string
	allBundled               bool
	os, cpu, libc            []string
	engines                  bool
}

// snapshot is one package in one place of the graph: the same archive has
// several when its peers differ.
type snapshot struct {
	pkg      string
	needs    []edge
	optional bool
}

var errLockVersion = errors.New("it is not of version 9")

// readLockfile reads what pnpm wrote. A form it does not know is an error:
// what the plan holds cannot be told from half a lockfile.
func readLockfile(raw []byte) (*lockfile, error) {
	documents, err := yamlsubset.Parse(raw)
	if err != nil {
		return nil, err
	}
	l := &lockfile{importers: map[string]importer{}, packages: map[string]entry{}, snapshots: map[string]snapshot{}}
	var doc *yamlsubset.Node
	for _, d := range documents {
		root := d.Get("importers", ".")
		switch {
		case d.Kind == yamlsubset.Null:
		case root.Get("configDependencies") != nil || root.Get("packageManagerDependencies") != nil:
			if l.own != nil {
				return nil, errors.New("two documents lock pnpm itself")
			}
			l.own = d
		case doc != nil:
			return nil, errors.New("two documents describe the project")
		default:
			doc = d
		}
	}
	if doc == nil {
		return nil, errors.New("no document describes the project")
	}
	if version := doc.Get("lockfileVersion").String(); version != "9.0" {
		return nil, errLockVersion
	}
	l.hooked = doc.Get("pnpmfileChecksum") != nil
	if err := l.readPackages(doc.Get("packages")); err != nil {
		return nil, err
	}
	if err := l.readSnapshots(doc.Get("snapshots")); err != nil {
		return nil, err
	}
	return l, l.readImporters(doc.Get("importers"))
}

// each walks a map, or nothing when it is absent.
func each(n *yamlsubset.Node, what string, do func(key string, value *yamlsubset.Node) error) error {
	if n.Empty() {
		return nil
	}
	if n.Kind != yamlsubset.Map {
		return fmt.Errorf("line %d: %s is not a map", n.Line, what)
	}
	for _, key := range n.Keys {
		if err := do(key, n.Get(key)); err != nil {
			return err
		}
	}
	return nil
}

// cutKey splits "name@version", where the version can hold more of them.
func cutKey(key string) (name, version string, ok bool) {
	if key == "" {
		return "", "", false
	}
	at := strings.IndexByte(key[1:], '@')
	if at < 0 || at+2 == len(key) {
		return "", "", false
	}
	return key[:at+1], key[at+2:], true
}

func (l *lockfile) readPackages(n *yamlsubset.Node) error {
	return each(n, "packages", func(key string, p *yamlsubset.Node) error {
		name, version, ok := cutKey(key)
		resolution := p.Get("resolution")
		if !ok || resolution == nil || resolution.Kind != yamlsubset.Map {
			return fmt.Errorf("line %d: a package without a version or a resolution", n.Line)
		}
		e := entry{name: name, version: version, kind: projectlane.KindRegistry,
			integrity: resolution.Get("integrity").String(), tarball: resolution.Get("tarball").String(), engines: !p.Get("engines").Empty()}
		// The version is the package's own when the key holds a location.
		if own := p.Get("version").String(); own != "" {
			e.version = own
		}
		hosted, _ := resolution.Get("gitHosted").Bool()
		switch kind := resolution.Get("type").String(); {
		case kind == "git" || hosted:
			e.kind = projectlane.KindGit
		case kind == "directory" || resolution.Get("directory") != nil, strings.HasPrefix(version, "file:"):
			e.kind = projectlane.KindFile
		case kind != "":
			e.kind = projectlane.KindUnknown
		case !projectlane.ExactVersion(version):
			e.kind = projectlane.KindRemote
		}
		for _, field := range resolution.Keys {
			if !slices.Contains([]string{"integrity", "tarball", "type", "gitHosted", "directory", "commit", "repo", "path"}, field) {
				e.kind = projectlane.KindUnknown
			}
		}
		for _, list := range []struct {
			field string
			to    *[]string
		}{{"os", &e.os}, {"cpu", &e.cpu}, {"libc", &e.libc}, {"bundledDependencies", &e.bundled}} {
			value := p.Get(list.field)
			if value == nil {
				continue
			}
			if all, isBool := value.Bool(); isBool && list.field == "bundledDependencies" {
				e.allBundled = all
				continue
			}
			texts, ok := value.Strings()
			if !ok {
				return fmt.Errorf("line %d: %s is not a list of names", value.Line, list.field)
			}
			*list.to = texts
		}
		l.packages[key] = e
		return nil
	})
}

// withoutPeers is the key of the package of a snapshot: what comes before the
// first parenthesis.
func withoutPeers(key string) string {
	if at := strings.IndexByte(key, '('); at > 0 {
		return key[:at]
	}
	return key
}

// target reads the version of a dependency: "1.0.0(peer@2.0.0)", the key of
// another name for an alias, or a link. from is the directory it is in.
func (l *lockfile) target(from, name, version string) (edge, error) {
	if to, ok := strings.CutPrefix(version, "link:"); ok {
		// The project itself is "", as among the importers.
		dir := path.Join(from, to)
		if dir == "." {
			dir = ""
		}
		return edge{name: name, link: dir}, nil
	}
	for _, key := range []string{name + "@" + version, version} {
		if _, ok := l.snapshots[key]; ok {
			return edge{name: name, to: key}, nil
		}
	}
	return edge{}, fmt.Errorf("%s leads to %s, which the lockfile does not hold", name, version)
}

func (l *lockfile) readSnapshots(n *yamlsubset.Node) error {
	err := each(n, "snapshots", func(key string, s *yamlsubset.Node) error {
		pkg := withoutPeers(key)
		if _, ok := l.packages[pkg]; !ok {
			return fmt.Errorf("line %d: a snapshot of a package the lockfile does not hold", s.Line)
		}
		optional, _ := s.Get("optional").Bool()
		l.snapshots[key] = snapshot{pkg: pkg, optional: optional}
		return nil
	})
	if err != nil {
		return err
	}
	placed := map[string]bool{}
	for _, s := range l.snapshots {
		placed[s.pkg] = true
	}
	for pkg := range l.packages {
		if !placed[pkg] {
			return fmt.Errorf("the package %s has no snapshot", pkg)
		}
	}
	return each(n, "snapshots", func(key string, s *yamlsubset.Node) error {
		shot := l.snapshots[key]
		for _, field := range []string{"dependencies", "optionalDependencies"} {
			err := each(s.Get(field), field, func(name string, version *yamlsubset.Node) error {
				// A link of a package is written from the root of the project.
				to, err := l.target("", name, version.String())
				to.optional = field == "optionalDependencies"
				shot.needs = append(shot.needs, to)
				return err
			})
			if err != nil {
				return err
			}
		}
		l.snapshots[key] = shot
		return nil
	})
}

func (l *lockfile) readImporters(n *yamlsubset.Node) error {
	return each(n, "importers", func(key string, i *yamlsubset.Node) error {
		dir := path.Clean(key)
		if dir == "." {
			dir = ""
		}
		if dir != "" && !projectlane.ValidWorkspaceRel(key) {
			return fmt.Errorf("line %d: an importer outside the project", i.Line)
		}
		var read importer
		for _, group := range []struct {
			field string
			to    *[]edge
		}{{"dependencies", &read.prod}, {"devDependencies", &read.dev}, {"optionalDependencies", &read.optional}} {
			err := each(i.Get(group.field), group.field, func(name string, d *yamlsubset.Node) error {
				to, err := l.target(dir, name, d.Get("version").String())
				to.optional = group.field == "optionalDependencies"
				*group.to = append(*group.to, to)
				return err
			})
			if err != nil {
				return err
			}
		}
		l.importers[dir] = read
		return nil
	})
}

// --- the graph that is judged --------------------------------------------------------

// registries is where pnpm takes a name from.
type registries struct {
	normal string
	scopes map[string]string // "@scope" to a URL
}

func (r registries) of(name string) string {
	if scope, _, ok := strings.Cut(name, "/"); ok && r.scopes[scope] != "" {
		return r.scopes[scope]
	}
	return r.normal
}

// archive is the location pnpm asks a registry for when the lockfile names
// none.
func (r registries) archive(name, version string) string {
	return strings.TrimSuffix(r.of(name), "/") + "/" + name + "/-/" + name[strings.LastIndexByte(name, '/')+1:] + "-" + version + ".tgz"
}

// place is the key of an artifact in the graph and in the report. It has the
// form of a folder of pnpm's virtual store, whose real name can be shortened
// to a hash.
func place(pkg string) string {
	name, _, _ := cutKey(pkg)
	return "node_modules/.pnpm/" + strings.ReplaceAll(pkg, "/", "+") + "/node_modules/" + name
}

// artifacts are the packages of the plan, and the names they are mounted
// under when those are not their own: a public package under a private name is
// a finding.
func (l *lockfile) artifacts(from registries) []projectlane.Artifact {
	type mount struct{ at, name string }
	named, aliases, dev, needed := map[string][]string{}, map[string][]mount{}, l.onlyDev(), l.needed()
	note := func(at string, e edge, by *string) {
		if e.to == "" {
			return
		}
		pkg := l.snapshots[e.to].pkg
		if by != nil && !slices.Contains(named[pkg], *by) {
			named[pkg] = append(named[pkg], *by)
		}
		if e.name != l.packages[pkg].name {
			if m := (mount{at + "node_modules/" + e.name, e.name}); !slices.Contains(aliases[pkg], m) {
				aliases[pkg] = append(aliases[pkg], m)
			}
		}
	}
	var list []projectlane.Artifact
	for _, dir := range l.projects() {
		at := ""
		if dir != "" {
			at = dir + "/"
		}
		i := l.importers[dir]
		for _, e := range slices.Concat(i.prod, i.dev, i.optional) {
			note(at, e, &dir)
			if e.to == "" {
				list = append(list, projectlane.Artifact{Name: e.name, Source: e.link, Kind: projectlane.KindLink, Path: at + "node_modules/" + e.name})
			}
		}
	}
	needs := map[string][]string{}
	for key, s := range l.snapshots {
		for _, e := range s.needs {
			if to := l.snapshots[e.to].pkg; to != "" && !slices.Contains(needs[s.pkg], place(to)) {
				needs[s.pkg] = append(needs[s.pkg], place(to))
			}
			note(strings.TrimSuffix(place(s.pkg), l.packages[s.pkg].name)+"("+key+")/", e, nil)
		}
	}
	for pkg, e := range l.packages {
		a := projectlane.Artifact{Name: e.name, Version: e.version, Kind: e.kind, Hash: e.integrity, Source: e.tarball, Path: place(pkg), Dev: dev[pkg], Optional: !needed[pkg]}
		if a.Source == "" && e.kind == projectlane.KindRegistry {
			a.Source = from.archive(e.name, e.version)
		}
		a.NamedBy, a.Needs = named[pkg], needs[pkg]
		sort.Strings(a.NamedBy)
		list = append(list, a)
		for _, m := range aliases[pkg] {
			mounted := a
			mounted.Alias, mounted.Path = m.name, m.at
			list = append(list, mounted)
		}
	}
	return list
}

func (l *lockfile) projects() []string {
	var dirs []string
	for dir := range l.importers {
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)
	return dirs
}

// needed are the packages that some place of the graph does not take as
// optional.
func (l *lockfile) needed() map[string]bool {
	needed := map[string]bool{}
	for _, s := range l.snapshots {
		if !s.optional {
			needed[s.pkg] = true
		}
	}
	return needed
}

// onlyDev are the packages that nothing but development dependencies need.
func (l *lockfile) onlyDev() map[string]bool {
	needed, dev := map[string]bool{}, map[string]bool{}
	for key := range l.reached(groups{prod: true, optional: true}) {
		needed[l.snapshots[key].pkg] = true
	}
	for pkg := range l.packages {
		dev[pkg] = !needed[pkg]
	}
	return dev
}

// groups are the kinds of dependencies a command installs.
type groups struct{ prod, dev, optional bool }

func (g groups) of(i importer) (edges []edge) {
	if g.prod {
		edges = append(edges, i.prod...)
	}
	if g.dev {
		edges = append(edges, i.dev...)
	}
	if g.optional {
		edges = append(edges, i.optional...)
	}
	return edges
}

// installed reports whether a lockfile pnpm keeps of an installed tree is this
// one, less what a command for these groups leaves out. It says nothing of a
// package that is missing from it.
func (l *lockfile) installed(tree *lockfile, g groups) bool {
	all := groups{prod: true, dev: true, optional: true}
	for dir := range tree.importers {
		if _, known := l.importers[dir]; !known {
			return false
		}
	}
	for dir, i := range l.importers {
		if !slices.EqualFunc(g.of(i), all.of(tree.importers[dir]), func(a, b edge) bool { return a == b }) {
			return false
		}
	}
	for key, s := range tree.snapshots {
		if !reflect.DeepEqual(l.snapshots[key], s) || !reflect.DeepEqual(l.packages[s.pkg], tree.packages[s.pkg]) {
			return false
		}
	}
	return true
}

func (l *lockfile) reached(g groups) map[string]bool {
	seen := map[string]bool{}
	var queue []edge
	for _, i := range l.importers {
		queue = append(queue, g.of(i)...)
	}
	for len(queue) > 0 {
		e := queue[0]
		queue = queue[1:]
		if e.to == "" || seen[e.to] || e.optional && !g.optional {
			continue
		}
		seen[e.to] = true
		queue = append(queue, l.snapshots[e.to].needs...)
	}
	return seen
}

// --- the tree that is installed --------------------------------------------------------

// platform is the machine the tree is for, as npm and pnpm name it.
type platform struct{ os, cpu, libc string }

// excludes reports whether pnpm leaves an optional package out here.
// What is not known of the machine excuses the packages that depend on it.
func (p platform) excludes(e entry) bool {
	return p.unlike(e.os, p.os) || p.unlike(e.cpu, p.cpu) || p.unlike(e.libc, p.libc)
}

func (platform) unlike(list []string, value string) bool {
	return len(list) > 0 && (value == "" || !allows(list, value))
}

func allows(list []string, value string) bool {
	positive := false
	for _, item := range list {
		if refused, ok := strings.CutPrefix(item, "!"); ok {
			if refused == value {
				return false
			}
			continue
		}
		if positive = true; item == value || item == "any" {
			return true
		}
	}
	return !positive
}

// stateFiles are what pnpm keeps for itself at the top of node_modules.
var stateFiles = []string{".modules.yaml", ".pnpm-workspace-state-v1.json", ".pnpm-workspace-state.json", ".package-map.json"}

// plan is what a frozen install of the groups puts in the trees.
func (l *lockfile) plan(g groups, on platform) nodetree.Plan {
	p := nodetree.Plan{Packages: map[string]nodetree.PlanPackage{}, Projects: map[string][]nodetree.PlanEdge{}, Store: ".pnpm", State: stateFiles}
	edges := func(from []edge) (to []nodetree.PlanEdge) {
		for _, e := range from {
			switch {
			case e.to == "":
				to = append(to, nodetree.PlanEdge{Name: e.name, ID: e.link, Workspace: true})
			case !e.optional || g.optional:
				to = append(to, nodetree.PlanEdge{Name: e.name, ID: e.to, Optional: e.optional || l.snapshots[e.to].optional})
			}
		}
		return to
	}
	for dir, i := range l.importers {
		p.Projects[dir] = edges(g.of(i))
	}
	for key, s := range l.snapshots {
		e := l.packages[s.pkg]
		p.Packages[key] = nodetree.PlanPackage{Name: e.name, Version: e.version, Needs: edges(s.needs), Bundled: e.bundled, AllBundled: e.allBundled,
			// pnpm also leaves out an optional package whose engines this
			// machine does not have.
			MayBeAbsent: s.optional && (on.excludes(e) || e.engines)}
	}
	return p
}

// bundlers are the packages with others in their archive, which the lockfile
// does not name.
func (l *lockfile) bundlers() (names []string) {
	for _, e := range l.packages {
		if e.allBundled || len(e.bundled) > 0 {
			names = append(names, e.name+"@"+e.version)
		}
	}
	sort.Strings(names)
	return names
}

// doubts are the entries the lane does not follow.
func (l *lockfile) doubts() (list []string) {
	if l.hooked {
		list = append(list, "the mark of a pnpmfile")
	}
	kinds := map[string]string{projectlane.KindGit: "a git repository", projectlane.KindFile: "a file or a directory", projectlane.KindRemote: "an archive outside a registry",
		projectlane.KindUnknown: "a source safe does not know"}
	first := map[string]string{}
	for pkg, e := range l.packages {
		if e.kind != projectlane.KindRegistry && (first[e.kind] == "" || pkg < first[e.kind]) {
			first[e.kind] = pkg
		}
	}
	for kind, pkg := range first {
		list = append(list, kinds[kind]+" ("+pkg+")")
	}
	for _, dir := range l.projects() {
		i := l.importers[dir]
		for _, e := range slices.Concat(i.prod, i.dev, i.optional) {
			if _, known := l.importers[e.link]; e.to == "" && !known {
				list = append(list, "a link to a directory that is no workspace ("+e.link+")")
			}
		}
	}
	if pkg := l.unheld(); pkg != "" {
		list = append(list, "no strong hash for "+pkg)
	}
	sort.Strings(list)
	return list
}

// names are the registry packages of the lockfile, with the names they are
// installed under.
func (l *lockfile) names() (names []string) {
	for _, a := range l.artifacts(registries{}) {
		if a.Kind == projectlane.KindRegistry {
			names = append(names, a.Name)
			if a.Alias != "" {
				names = append(names, a.Alias)
			}
		}
	}
	return names
}

var plainIntegrity = regexp.MustCompile(`\Asha(256|384|512)-[A-Za-z0-9+/]+={0,2}\z`)

// unheld is a registry package whose archive pnpm holds to no strong hash.
func (l *lockfile) unheld() string {
	var found []string
	for pkg, e := range l.packages {
		if e.kind == projectlane.KindRegistry && !plainIntegrity.MatchString(e.integrity) {
			found = append(found, pkg)
		}
	}
	if len(found) == 0 {
		return ""
	}
	return slices.Min(found)
}
