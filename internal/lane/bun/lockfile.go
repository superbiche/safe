package bun

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/superbiche/safe/internal/nodetree"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/strictjson"
)

// lockfile is a bun.lock: JSON with a comma after the last member of a list.
// The key of a package is its place: "a/b" is the b that a gets when the one at
// the top is another. A name is looked for from the place of the package that
// asks for it upwards, as Node does.
type lockfile struct {
	workspaces map[string]workspace // by directory, "" for the project
	packages   map[string]entry     // by key
	trusted    []string
	// defaults: the lockfile has no list of trusted packages, and Bun's own
	// list holds.
	defaults bool
	patches  map[string]string
	unknown  []string
}

type workspace struct {
	name               string
	prod, dev, opt     map[string]string
	peers              map[string]string
	optionalPeers      []string
	version, directory string
}

type entry struct {
	key, name, version string
	kind               string // a Kind of projectlane, or workspaceKind
	// source is the location or the registry the lockfile writes, empty for
	// the registry in effect.
	source, integrity string
	directory         string // of a workspace
	needs, optional   map[string]string
	peers             map[string]string
	optionalPeers     []string
	os, cpu, libc     []string
	bundled           bool
}

const workspaceKind = "workspace"

var errLockVersion = errors.New("a lockfile of a format safe does not know")

// members are what a bun.lock holds.
var members = []string{"lockfileVersion", "configVersion", "workspaces", "trustedDependencies", "patchedDependencies", "overrides", "catalog", "catalogs", "packages"}

func readLockfile(raw []byte) (*lockfile, error) {
	plain, err := withoutTrailingCommas(raw)
	if err != nil {
		return nil, err
	}
	if err := strictjson.RejectRepeatedMembersBy(plain, func(name string) string { return name }); err != nil {
		return nil, err
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(plain, &all); err != nil {
		return nil, err
	}
	type group struct {
		Name          string            `json:"name"`
		Version       string            `json:"version"`
		Dependencies  map[string]string `json:"dependencies"`
		Dev           map[string]string `json:"devDependencies"`
		Optional      map[string]string `json:"optionalDependencies"`
		Peers         map[string]string `json:"peerDependencies"`
		OptionalPeers []string          `json:"optionalPeers"`
	}
	var doc struct {
		Version    *int                         `json:"lockfileVersion"`
		Workspaces map[string]group             `json:"workspaces"`
		Trusted    *[]string                    `json:"trustedDependencies"`
		Patches    map[string]string            `json:"patchedDependencies"`
		Packages   map[string][]json.RawMessage `json:"packages"`
	}
	if err := json.Unmarshal(plain, &doc); err != nil {
		return nil, err
	}
	if doc.Version == nil || *doc.Version < 0 || *doc.Version > 2 {
		return nil, errLockVersion
	}
	l := &lockfile{workspaces: map[string]workspace{}, packages: map[string]entry{}, patches: doc.Patches, defaults: doc.Trusted == nil}
	for name := range all {
		if !slices.Contains(members, name) {
			l.unknown = append(l.unknown, name)
		}
	}
	sort.Strings(l.unknown)
	if doc.Trusted != nil {
		l.trusted = *doc.Trusted
	}
	for dir, g := range doc.Workspaces {
		if dir != "" && !projectlane.ValidWorkspaceRel(dir) {
			return nil, fmt.Errorf("a workspace at %q", dir)
		}
		l.workspaces[dir] = workspace{name: g.Name, version: g.Version, directory: dir, prod: g.Dependencies, dev: g.Dev, opt: g.Optional, peers: g.Peers, optionalPeers: g.OptionalPeers}
	}
	if _, ok := l.workspaces[""]; !ok {
		return nil, errors.New("no entry describes the project")
	}
	for key, tuple := range doc.Packages {
		e, err := readEntry(key, tuple)
		if err != nil {
			return nil, fmt.Errorf("the package %q: %w", key, err)
		}
		l.packages[key] = e
	}
	return l, nil
}

// withoutTrailingCommas makes plain JSON of what Bun writes. A comment is not
// something Bun writes, and is no JSON either.
func withoutTrailingCommas(raw []byte) ([]byte, error) {
	out := make([]byte, 0, len(raw))
	comma := -1 // where the last comma went, while only space followed it
	for i := 0; i < len(raw); i++ {
		switch b := raw[i]; b {
		case ' ', '\t', '\n', '\r':
			out = append(out, b)
			continue
		case '"':
			end := i + 1
			for end < len(raw) && raw[end] != '"' {
				if raw[end] == '\\' {
					end++
				}
				end++
			}
			if end >= len(raw) {
				return nil, errors.New("a text that does not end")
			}
			out = append(out, raw[i:end+1]...)
			i, comma = end, -1
			continue
		case '}', ']':
			if comma >= 0 {
				out[comma] = ' '
			}
			out, comma = append(out, b), -1
			continue
		case ',':
			if comma >= 0 {
				return nil, errors.New("two commas in a row")
			}
			comma = len(out)
			out = append(out, b)
			continue
		default:
			out, comma = append(out, b), -1
		}
	}
	return out, nil
}

// readEntry reads a tuple. A registry package has four: what it is, where from,
// what it needs and its hash. The others have fewer.
func readEntry(key string, tuple []json.RawMessage) (e entry, err error) {
	e.key = key
	var texts []string
	var info map[string]json.RawMessage
	for i, member := range tuple {
		var text string
		switch {
		case json.Unmarshal(member, &text) == nil && !(i > 0 && string(member) == "null"):
			texts = append(texts, text)
		case info == nil && json.Unmarshal(member, &info) == nil && info != nil:
		default:
			return e, errors.New("a member that is neither a text nor a map")
		}
	}
	if len(texts) == 0 {
		return e, errors.New("nothing says what it is")
	}
	at := 0
	if texts[0] != "" {
		at = strings.IndexByte(texts[0][1:], '@') + 1
	}
	if at == 0 || at == len(texts[0])-1 {
		return e, fmt.Errorf("%q names no version", texts[0])
	}
	e.name, e.version = texts[0][:at], texts[0][at+1:]
	switch {
	case strings.HasPrefix(e.version, "workspace:"):
		e.kind, e.directory = workspaceKind, path.Clean(strings.TrimPrefix(e.version, "workspace:"))
		if e.directory == "." {
			e.directory = ""
		}
	case projectlane.ExactVersion(e.version) && len(texts) == 3:
		e.kind, e.source, e.integrity = projectlane.KindRegistry, texts[1], texts[2]
	case strings.HasPrefix(e.version, "file:"), strings.HasPrefix(e.version, "link:"), strings.HasPrefix(e.version, "root:"):
		e.kind = projectlane.KindFile
	case strings.HasPrefix(e.version, "git"):
		e.kind = projectlane.KindGit
	case strings.HasPrefix(e.version, "http:"), strings.HasPrefix(e.version, "https:"):
		e.kind = projectlane.KindRemote
	default:
		e.kind = projectlane.KindUnknown
	}
	for field, to := range map[string]any{"dependencies": &e.needs, "optionalDependencies": &e.optional, "peerDependencies": &e.peers, "optionalPeers": &e.optionalPeers, "bundled": &e.bundled} {
		if value := info[field]; value != nil && json.Unmarshal(value, to) != nil {
			return e, fmt.Errorf("its %s cannot be read", field)
		}
	}
	for field, to := range map[string]*[]string{"os": &e.os, "cpu": &e.cpu, "libc": &e.libc} {
		if info[field] == nil {
			continue
		}
		var one string
		if json.Unmarshal(info[field], &one) == nil {
			*to = []string{one}
		} else if json.Unmarshal(info[field], to) != nil {
			return e, fmt.Errorf("its %s cannot be read", field)
		}
	}
	return e, nil
}

// split cuts a key into the names it is made of. A scope belongs to its name.
func split(key string) (names []string) {
	parts := strings.Split(key, "/")
	for i := 0; i < len(parts); i++ {
		if strings.HasPrefix(parts[i], "@") && i+1 < len(parts) {
			names = append(names, parts[i]+"/"+parts[i+1])
			i++
		} else {
			names = append(names, parts[i])
		}
	}
	return names
}

// find is the key of the package that a name leads to from a place.
func (l *lockfile) find(from, name string) (key string, ok bool) {
	for names := split(from); ; names = names[:len(names)-1] {
		key = strings.Join(append(slices.Clone(names), name), "/")
		if from == "" {
			key = name
		}
		if _, ok := l.packages[key]; ok {
			return key, true
		}
		if from == "" || len(names) == 0 {
			return "", false
		}
	}
}

// place is where the hoisted linker puts a package.
func place(key string) string { return "node_modules/" + strings.Join(split(key), "/node_modules/") }

// mounted is the name a package is reached under.
func (e entry) mounted() string {
	names := split(e.key)
	return names[len(names)-1]
}

// from is the place from which a workspace looks for its dependencies.
func (l *lockfile) from(dir string) string {
	if dir == "" {
		return ""
	}
	for key, e := range l.packages {
		if e.kind == workspaceKind && e.directory == dir && len(split(key)) == 1 {
			return key
		}
	}
	return l.workspaces[dir].name
}

// dirs are the workspaces, without the project.
func (l *lockfile) dirs() (dirs []string) {
	for dir := range l.workspaces {
		if dir != "" {
			dirs = append(dirs, dir)
		}
	}
	sort.Strings(dirs)
	return dirs
}

// names are the registry packages it holds.
func (l *lockfile) names() (names []string) {
	for _, e := range l.packages {
		if e.kind == projectlane.KindRegistry {
			names = append(names, e.name)
		}
	}
	sort.Strings(names)
	return slices.Compact(names)
}

// doubts are what keeps the lane from judging the plan.
func (l *lockfile) doubts() (doubts []string) {
	for _, name := range l.unknown {
		doubts = append(doubts, "the member "+name)
	}
	for _, key := range sortedKeys(l.packages) {
		switch e := l.packages[key]; {
		case e.kind == projectlane.KindRegistry:
			if e.integrity == "" && !e.bundled {
				// Bun installs such a package without a word.
				doubts = append(doubts, "a package that has no integrity hash ("+e.name+"@"+e.version+")")
			}
		case e.kind == workspaceKind:
			if _, ok := l.workspaces[e.directory]; !ok {
				doubts = append(doubts, "a workspace it does not describe ("+e.directory+")")
			}
		default:
			doubts = append(doubts, "an entry that comes from no registry ("+e.name+"@"+e.version+")")
		}
	}
	return doubts
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// groups are the dependencies a command installs.
type groups struct{ dev, optional, peer bool }

var everything = groups{true, true, true}

// edge is one dependency: the name, and the key it leads to.
type edge struct {
	name, key      string
	optional, peer bool
}

// edges are what the project or one workspace needs. missing is a dependency
// that the lockfile does not hold.
func (l *lockfile) edges(dir string, g groups) (list []edge, missing string) {
	w, from := l.workspaces[dir], l.from(dir)
	add := func(needs map[string]string, optional, peer bool) {
		for _, name := range sortedKeys(needs) {
			key, ok := l.find(from, name)
			switch {
			case ok:
				list = append(list, edge{name, key, optional, peer})
			case !peer && !optional:
				missing = name
			}
		}
	}
	add(w.prod, false, false)
	if g.dev {
		add(w.dev, false, false)
	}
	if g.optional {
		add(w.opt, true, false)
	}
	if g.peer {
		add(w.peers, false, true)
	}
	return list, missing
}

func (l *lockfile) needs(key string, g groups) (list []edge, missing string) {
	e := l.packages[key]
	for _, name := range sortedKeys(e.needs) {
		if to, ok := l.find(key, name); ok {
			list = append(list, edge{name, to, false, false})
		} else {
			missing = name
		}
	}
	for _, name := range sortedKeys(e.optional) {
		if to, ok := l.find(key, name); ok && g.optional {
			list = append(list, edge{name, to, true, false})
		}
	}
	for _, name := range sortedKeys(e.peers) {
		if to, ok := l.find(key, name); ok && g.peer && !slices.Contains(e.optionalPeers, name) {
			list = append(list, edge{name, to, false, true})
		}
	}
	return list, missing
}

// reached are the packages that a walk from the workspaces finds, and whether
// each is there for an optional dependency alone.
func (l *lockfile) reached(g groups) (optional map[string]bool) {
	optional = map[string]bool{}
	type visit struct {
		key      string
		optional bool
	}
	var queue []visit
	push := func(edges []edge, below bool) {
		for _, e := range edges {
			soft := below || e.optional
			if was, seen := optional[e.key]; !seen || was && !soft {
				optional[e.key] = soft
				queue = append(queue, visit{e.key, soft})
			}
		}
	}
	for dir := range l.workspaces {
		edges, _ := l.edges(dir, g)
		push(edges, false)
	}
	for len(queue) > 0 {
		at := queue[0]
		queue = queue[1:]
		if l.packages[at.key].kind != workspaceKind {
			edges, _ := l.needs(at.key, g)
			push(edges, at.optional)
		}
	}
	return optional
}

// bundlers are the packages that have others in their own archive.
func (l *lockfile) bundlers() (names []string) {
	for key, e := range l.packages {
		if parts := split(key); e.bundled && len(parts) > 1 {
			if parent, ok := l.packages[strings.Join(parts[:len(parts)-1], "/")]; ok && !parent.bundled {
				names = append(names, parent.name)
			}
		}
	}
	sort.Strings(names)
	return slices.Compact(names)
}

// gap is a dependency that nothing in the lockfile answers.
func (l *lockfile) gap() string {
	for _, dir := range append([]string{""}, l.dirs()...) {
		if _, missing := l.edges(dir, everything); missing != "" {
			return missing
		}
	}
	for _, key := range sortedKeys(l.packages) {
		if e := l.packages[key]; e.kind == projectlane.KindRegistry && !e.bundled {
			if _, missing := l.needs(key, everything); missing != "" {
				return e.name + " > " + missing
			}
		}
	}
	return ""
}

// artifacts is the lockfile as the lane judges it.
func (l *lockfile) artifacts(from projectlane.Registries) (list []projectlane.Artifact) {
	optional, production := l.reached(everything), l.reached(groups{optional: true, peer: true})
	named := map[string][]string{}
	for _, dir := range append([]string{""}, l.dirs()...) {
		edges, _ := l.edges(dir, everything)
		for _, e := range edges {
			if !slices.Contains(named[e.key], dir) {
				named[e.key] = append(named[e.key], dir)
			}
		}
	}
	for _, key := range sortedKeys(l.packages) {
		e := l.packages[key]
		if e.kind == workspaceKind {
			list = append(list, projectlane.Artifact{Name: e.name, Source: e.directory, Kind: projectlane.KindLink, Path: place(key)})
			continue
		}
		_, prod := production[key]
		a := projectlane.Artifact{Name: e.name, Version: e.version, Kind: e.kind, Hash: e.integrity, Source: e.archive(from), Path: place(key), NamedBy: named[key], Dev: !prod, Optional: optional[key]}
		if mounted := e.mounted(); mounted != e.name {
			a.Alias = mounted
		}
		list = append(list, a)
	}
	return list
}

// archive is where the bytes of a registry package come from. Bun writes no
// location for the registry in effect, and a registry alone for an older
// lockfile.
func (e entry) archive(from projectlane.Registries) string {
	registry := e.source
	if strings.HasSuffix(registry, ".tgz") || strings.Contains(registry, "/-/") {
		return registry
	}
	if registry == "" {
		registry = from.Of(e.name)
	}
	return strings.TrimSuffix(registry, "/") + "/" + e.name + "/-/" + path.Base(e.name) + "-" + e.version + ".tgz"
}

// plan is what an install of the groups must put in node_modules. foreign: the
// packages of other machines are asked for.
func (l *lockfile) plan(g groups, foreign bool) nodetree.Plan {
	p := nodetree.Plan{Packages: map[string]nodetree.PlanPackage{}, Projects: map[string][]nodetree.PlanEdge{}, Hidden: true, Store: ".bun"}
	reached := l.reached(g)
	left := func(e entry) bool {
		return !(nodetree.PlatformAllows("os", e.os) && nodetree.PlatformAllows("cpu", e.cpu) && nodetree.PlatformAllows("libc", e.libc))
	}
	bundles := map[string][]string{}
	for key, e := range l.packages {
		if names := split(key); e.bundled && len(names) > 1 {
			parent := strings.Join(names[:len(names)-1], "/")
			bundles[parent] = append(bundles[parent], names[len(names)-1])
		}
	}
	byName := map[string][]string{}
	for _, key := range sortedKeys(l.packages) {
		byName[l.packages[key].mounted()] = append(byName[l.packages[key].mounted()], key)
	}
	convert := func(edges []edge) (list []nodetree.PlanEdge) {
		for _, e := range edges {
			to := l.packages[e.key]
			next := nodetree.PlanEdge{Name: e.name, ID: e.key, Optional: e.optional || left(to)}
			if to.kind == workspaceKind {
				next.ID, next.Workspace = to.directory, true
			}
			if e.peer {
				// The isolated linker gives a package the one its importer has.
				next.Any = byName[e.name]
			}
			list = append(list, next)
		}
		return list
	}
	for dir := range l.workspaces {
		edges, _ := l.edges(dir, g)
		p.Projects[dir] = convert(edges)
	}
	for key, e := range l.packages {
		if _, in := reached[key]; !in || e.kind == workspaceKind {
			continue
		}
		edges, _ := l.needs(key, g)
		p.Packages[key] = nodetree.PlanPackage{Name: e.name, Version: e.version, Needs: convert(edges), MayBeAbsent: foreign && reached[key] || left(e), Bundled: bundles[key]}
	}
	return p
}
