package nodetree

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
)

// Caches are the directories that tools keep in node_modules and can always
// make again: a copy of a tree leaves them out.
var Caches = []string{".cache", ".vite", ".vite-temp"}

// Plan is what a frozen install must put in the node_modules of a project,
// whatever the manager and its layout: each package, and which one Node must
// reach from each package under each name.
//
// Verify walks the installed trees as Node resolves a name: from the
// dependencies of the project and of its workspaces to theirs. A package
// folder the walk does not reach is one the plan does not hold. How a manager
// names its folders plays no part, so a layout with links into a virtual store
// and a flat one are held to the same plan by the same rule.
type Plan struct {
	// Packages by an id of the caller's choice.
	Packages map[string]PlanPackage
	// Projects are the dependencies of the project ("") and of each workspace,
	// by its directory.
	Projects map[string][]PlanEdge
	// State are the names, besides .bin, that the manager keeps in the
	// project's own node_modules for itself.
	State []string
	// Hidden: a tool may have a directory of its own, whose name starts with a
	// dot, in the node_modules of a project. No package has such a name. A tree
	// that is being used has them.
	Hidden bool
	// Store is the name of the virtual store in that directory, empty without
	// one.
	Store string
}

// PlanPackage is one package of a plan.
type PlanPackage struct {
	Name, Version string
	Needs         []PlanEdge
	// MayBeAbsent: the manager leaves the package out of a complete install
	// (an optional one for another platform).
	MayBeAbsent bool
	// Bundled are the names of the packages in its own archive, and AllBundled
	// says that all its dependencies are.
	Bundled    []string
	AllBundled bool
}

// PlanEdge says which package a name must reach: one of the plan, by its id,
// or a workspace, by its directory.
type PlanEdge struct {
	Name, ID string
	// Workspace: ID is a directory of the project.
	Workspace bool
	// Optional: the edge needs nothing when the package is left out.
	Optional bool
	// Any are the packages, by their ids, of which the name may reach whichever
	// the layout gives it, or none: a peer dependency, that a virtual store
	// takes from the package's importer.
	Any []string
}

// PlanProblem is one difference between a tree and its plan.
type PlanProblem struct {
	Path, Problem, Detail string
	// Name and Version are what the plan says, the others what is there.
	Name, Version, FoundName, FoundVersion string
}

// PlanResult is what a walk found.
type PlanResult struct {
	Problems []PlanProblem
	// At are the folders of each package, by its id.
	At map[string][]string
	// Absent are the packages that were left out, each allowed to be.
	Absent []string
}

// The problems.
const (
	PlanMissing    = "missing"
	PlanMismatch   = "identity_mismatch"
	PlanExtra      = "extra"
	PlanBadLink    = "link_invalid"
	PlanUnreadable = "unreadable"
)

const maxManifest = 16 << 20

type planWalk struct {
	plan  Plan
	trees map[string]string
	// members are the directories that a link may end in.
	members map[string]bool
	stats   map[string]fs.FileMode
	links   map[string]string
	result  PlanResult
	// names are the names a folder may be linked under, and owner the package
	// a folder holds.
	names  map[string]map[string]bool
	owner  map[string]string
	absent map[string]bool
}

var errGone = errors.New("nothing is there")

// Verify compares the trees with the plan. trees has the path of each
// node_modules directory by the workspace it is in, "" for the project's own.
// Only relative links are followed, by their text, in the project as it will
// be: a tree in a staging directory is checked for the place it goes to. An
// error means the check could not run.
func (p Plan) Verify(trees map[string]string) (PlanResult, error) {
	w := &planWalk{plan: p, trees: trees, members: map[string]bool{"": true}, stats: map[string]fs.FileMode{}, links: map[string]string{},
		result: PlanResult{At: map[string][]string{}}, names: map[string]map[string]bool{}, owner: map[string]string{}, absent: map[string]bool{}}
	for dir := range p.Projects {
		w.members[dir] = true
	}
	for dir := range trees {
		if !w.members[dir] {
			return w.result, fmt.Errorf("a tree in %q, which is no workspace of the plan", dir)
		}
	}
	type visit struct{ dir, id string }
	seen := map[visit]bool{}
	var queue []visit
	follow := func(from string, edges []PlanEdge) error {
		for _, edge := range edges {
			if len(edge.Any) > 0 {
				id, found := w.choose(from, edge)
				if !found {
					continue
				}
				edge = PlanEdge{Name: edge.Name, ID: id}
			}
			dir, err := w.reach(from, edge)
			if err != nil {
				return err
			}
			if next := (visit{dir, edge.ID}); dir != "" && !edge.Workspace && !seen[next] {
				seen[next] = true
				queue = append(queue, next)
			}
		}
		return nil
	}
	for _, dir := range sortedKeys(p.Projects) {
		if err := follow(dir, p.Projects[dir]); err != nil {
			return w.result, err
		}
	}
	for len(queue) > 0 {
		at := queue[0]
		queue = queue[1:]
		if err := follow(at.dir, p.Packages[at.id].Needs); err != nil {
			return w.result, err
		}
	}
	for _, member := range sortedKeys(trees) {
		if err := w.sweep(path.Join(member, "node_modules"), true); err != nil {
			return w.result, err
		}
	}
	for id := range w.absent {
		if len(w.result.At[id]) == 0 {
			w.result.Absent = append(w.result.Absent, id)
		}
	}
	sort.Strings(w.result.Absent)
	sort.SliceStable(w.result.Problems, func(i, j int) bool { return w.result.Problems[i].Path < w.result.Problems[j].Path })
	return w.result, nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func (w *planWalk) problem(p PlanProblem) { w.result.Problems = append(w.result.Problems, p) }

// physical is where a path of the project is on the disk: only what is in a
// tree has a place.
func (w *planWalk) physical(logical string) (string, bool) {
	at := strings.Index("/"+logical+"/", "/node_modules/")
	if at < 0 {
		return "", false
	}
	member := strings.TrimSuffix(logical[:at], "/")
	tree, ok := w.trees[member]
	if !ok {
		return "", false
	}
	return filepath.Join(tree, strings.TrimPrefix(logical[at:], "node_modules")), true
}

// lstat reads one entry whose parent is known to be a real directory.
func (w *planWalk) lstat(logical string) (fs.FileMode, error) {
	if mode, ok := w.stats[logical]; ok {
		if mode == fs.ModeIrregular {
			return 0, errGone
		}
		return mode, nil
	}
	file, ok := w.physical(logical)
	if !ok {
		return 0, errGone
	}
	if strings.HasSuffix(logical, "node_modules") {
		if member := strings.TrimSuffix(strings.TrimSuffix(logical, "node_modules"), "/"); w.members[member] {
			// The caller holds the root of a tree: its path may be a link of
			// the caller's own (/proc/self/fd).
			w.stats[logical] = fs.ModeDir
			return fs.ModeDir, nil
		}
	}
	info, err := os.Lstat(file)
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
		w.stats[logical] = fs.ModeIrregular
		return 0, errGone
	case err != nil:
		return 0, err
	}
	w.stats[logical] = info.Mode().Type()
	return info.Mode().Type(), nil
}

// real follows the links of a path by their text. The result is a path with no
// link in it, in a tree, or the directory of a workspace. A link that is
// absolute, leaves the project or ends nowhere is an error with its reason.
func (w *planWalk) real(logical string) (string, error) {
	done, rest := "", logical
	for hops := 0; rest != ""; {
		var part string
		part, rest, _ = strings.Cut(rest, "/")
		next := path.Join(done, part)
		if part == ".." {
			if done == "" {
				return "", errors.New("it leaves the project")
			}
			if done = path.Dir(done); done == "." {
				done = ""
			}
			continue
		}
		if part == "." || part == "" {
			continue
		}
		if !strings.Contains("/"+next+"/", "/node_modules/") {
			// A directory of the project's own: the caller vouches for the
			// workspaces, and nothing else can be the end.
			done = next
			continue
		}
		mode, err := w.lstat(next)
		if err != nil {
			return "", err
		}
		if mode&fs.ModeSymlink == 0 {
			if rest != "" && !mode.IsDir() {
				return "", errGone
			}
			done = next
			continue
		}
		if hops++; hops > 40 {
			return "", errors.New("its links go round")
		}
		text, ok := w.links[next]
		if !ok {
			file, _ := w.physical(next)
			if text, err = os.Readlink(file); err != nil {
				return "", err
			}
			w.links[next] = text
		}
		if path.IsAbs(text) || text == "" {
			return "", errors.New("it is a link to an absolute path")
		}
		rest = strings.TrimSuffix(text+"/"+rest, "/")
	}
	if !strings.Contains("/"+done+"/", "/node_modules/") && !w.members[done] {
		return "", errors.New("it ends outside the installed trees and the workspaces")
	}
	return done, nil
}

// lookup finds a name from a directory as Node does.
func (w *planWalk) lookup(from, name string) (string, error) {
	for dir := from; ; dir = path.Dir(dir) {
		if dir == "." {
			dir = ""
		}
		if path.Base(dir) != "node_modules" {
			at := path.Join(dir, "node_modules", name)
			found, err := w.entry(at)
			if err == nil {
				return found, nil
			}
			if !errors.Is(err, errGone) {
				return at, err
			}
		}
		if dir == "" {
			return "", errGone
		}
	}
}

// entry is real for a name in a node_modules directory. A link there that ends
// nowhere is a bad link, not an absent name.
func (w *planWalk) entry(at string) (string, error) {
	parent, err := w.real(path.Dir(at))
	if err != nil {
		return "", err
	}
	at = path.Join(parent, path.Base(at))
	mode, err := w.lstat(at)
	if err != nil {
		return "", err
	}
	found, err := w.real(at)
	if errors.Is(err, errGone) && mode&fs.ModeSymlink != 0 {
		return "", errors.New("it is a link to nothing")
	}
	return found, err
}

// reach follows one edge and returns the folder of its package, empty when
// there is nothing to go on from.
func (w *planWalk) reach(from string, edge PlanEdge) (string, error) {
	at := path.Join(from, "node_modules", edge.Name)
	found, err := w.lookup(from, edge.Name)
	if edge.Workspace {
		if err != nil || found != edge.ID {
			w.problem(PlanProblem{Path: at, Problem: PlanBadLink, Name: edge.Name, Detail: "it does not lead to the workspace " + edge.ID})
		}
		return "", nil
	}
	pkg, ok := w.plan.Packages[edge.ID]
	if !ok {
		return "", fmt.Errorf("the plan has no package %q, which %q needs", edge.ID, from)
	}
	missing := func() string {
		if pkg.MayBeAbsent && edge.Optional {
			w.absent[edge.ID] = true
			return ""
		}
		w.problem(PlanProblem{Path: at, Problem: PlanMissing, Name: pkg.Name, Version: pkg.Version})
		return ""
	}
	switch {
	case errors.Is(err, errGone):
		return missing(), nil
	case err != nil:
		w.problem(PlanProblem{Path: found, Problem: PlanBadLink, Name: pkg.Name, Version: pkg.Version, Detail: err.Error()})
		return "", nil
	case !strings.Contains("/"+found, "/node_modules/"):
		w.problem(PlanProblem{Path: at, Problem: PlanMismatch, Name: pkg.Name, Version: pkg.Version, Detail: "it leads to the workspace " + found})
		return "", nil
	}
	if owner, known := w.owner[found]; !known || owner != edge.ID {
		name, version, err := w.identity(found)
		if err != nil {
			w.problem(PlanProblem{Path: found, Problem: PlanUnreadable, Name: pkg.Name, Version: pkg.Version, Detail: err.Error()})
			return "", nil
		}
		if name != pkg.Name || version != pkg.Version {
			if pkg.MayBeAbsent && edge.Optional {
				// Node goes on to the directories above, where another package
				// of the plan can have that name.
				return missing(), nil
			}
			w.problem(PlanProblem{Path: found, Problem: PlanMismatch, Name: pkg.Name, Version: pkg.Version, FoundName: name, FoundVersion: version})
			return "", nil
		}
		w.owner[found] = edge.ID
	}
	if !slices.Contains(w.result.At[edge.ID], found) {
		w.result.At[edge.ID] = append(w.result.At[edge.ID], found)
	}
	if w.names[found] == nil {
		w.names[found] = map[string]bool{pkg.Name: true}
	}
	w.names[found][edge.Name] = true
	return found, nil
}

// choose is the package of edge.Any that the name reaches: the edge's own when
// it reaches another one, which is then said. found is false when there is
// nothing to hold: the name reaches nothing, or a workspace.
func (w *planWalk) choose(from string, edge PlanEdge) (id string, found bool) {
	at, err := w.lookup(from, edge.Name)
	if errors.Is(err, errGone) || err == nil && w.members[at] {
		return "", false
	}
	if err == nil {
		if name, version, err := w.identity(at); err == nil {
			for _, id := range edge.Any {
				if pkg := w.plan.Packages[id]; pkg.Name == name && pkg.Version == version {
					return id, true
				}
			}
		}
	}
	return edge.ID, true
}

// identity reads the name and the version a folder says it holds.
func (w *planWalk) identity(dir string) (name, version string, err error) {
	at := path.Join(dir, "package.json")
	if mode, err := w.lstat(at); err != nil || !mode.IsRegular() {
		return "", "", errors.New("it has no package.json that is a regular file")
	}
	file, _ := w.physical(at)
	handle, err := os.OpenFile(file, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", "", errors.New("its package.json cannot be opened")
	}
	defer handle.Close()
	raw, err := io.ReadAll(io.LimitReader(handle, maxManifest+1))
	if err != nil || len(raw) > maxManifest {
		return "", "", errors.New("its package.json cannot be read")
	}
	var manifest struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if json.Unmarshal(raw, &manifest) != nil {
		return "", "", errors.New("its package.json is not JSON")
	}
	// Some old releases write their version with a "v" or a "=".
	return manifest.Name, strings.TrimLeft(strings.TrimSpace(manifest.Version), "v="), nil
}

// sweep reads one node_modules directory for what the walk did not reach.
func (w *planWalk) sweep(dir string, top bool) error {
	entries, err := w.list(dir)
	if err != nil {
		return err
	}
	for _, name := range entries {
		at := path.Join(dir, name)
		mode, err := w.lstat(at)
		switch {
		case err != nil:
			return fmt.Errorf("%s: %w", at, err)
		case name == ".bin" && mode.IsDir():
		case top && dir == "node_modules" && name == w.plan.Store && mode.IsDir():
			err = w.sweepStore(at)
		case top && slices.Contains(w.plan.State, name):
		case top && w.plan.Hidden && strings.HasPrefix(name, ".") && mode.IsDir():
		case strings.HasPrefix(name, "@") && mode.IsDir():
			err = w.sweepScope(at)
		default:
			err = w.sweepPackage(at, name, mode)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (w *planWalk) list(dir string) (names []string, err error) {
	file, ok := w.physical(dir)
	if !ok {
		return nil, nil
	}
	entries, err := os.ReadDir(file)
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names, err
}

func (w *planWalk) sweepScope(dir string) error {
	names, err := w.list(dir)
	if err != nil {
		return err
	}
	for _, name := range names {
		at := path.Join(dir, name)
		mode, err := w.lstat(at)
		if err == nil {
			err = w.sweepPackage(at, path.Base(dir)+"/"+name, mode)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// sweepStore reads the virtual store: a folder for each package, which holds
// one node_modules, and the names every package of the store can reach.
func (w *planWalk) sweepStore(dir string) error {
	names, err := w.list(dir)
	if err != nil {
		return err
	}
	for _, name := range names {
		at := path.Join(dir, name)
		mode, err := w.lstat(at)
		switch {
		case err != nil:
			return err
		case name == "node_modules" && mode.IsDir():
			err = w.sweep(at, false)
		case name == "lock.yaml" && mode.IsRegular():
		case !mode.IsDir():
			w.problem(PlanProblem{Path: at, Problem: PlanExtra, Detail: "it is not a folder of the store"})
		default:
			var inside []string
			if inside, err = w.list(at); err == nil && !slices.Equal(inside, []string{"node_modules"}) {
				w.problem(PlanProblem{Path: at, Problem: PlanExtra, Detail: "a folder of the store holds more than its node_modules"})
			} else if err == nil {
				if mode, _ := w.lstat(path.Join(at, "node_modules")); !mode.IsDir() {
					w.problem(PlanProblem{Path: at, Problem: PlanExtra, Detail: "its node_modules is not a directory"})
				} else {
					err = w.sweep(path.Join(at, "node_modules"), false)
				}
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// sweepPackage judges one entry at the place of a package.
func (w *planWalk) sweepPackage(at, name string, mode fs.FileMode) error {
	if mode&fs.ModeSymlink != 0 {
		target, err := w.real(at)
		switch {
		case err != nil:
			w.problem(PlanProblem{Path: at, Problem: PlanBadLink, Detail: err.Error()})
		case w.members[target]:
		case !w.names[target][name]:
			w.problem(PlanProblem{Path: at, Problem: PlanExtra, Detail: "a link the plan does not hold, to " + target})
		}
		return nil
	}
	id, reached := w.owner[at]
	if !mode.IsDir() || !reached {
		extra := PlanProblem{Path: at, Problem: PlanExtra}
		if mode.IsDir() {
			extra.FoundName, extra.FoundVersion, _ = w.identity(at)
		}
		w.problem(extra)
		return nil
	}
	nested := path.Join(at, "node_modules")
	if inside, err := w.lstat(nested); errors.Is(err, errGone) {
		return nil
	} else if err != nil {
		return err
	} else if !inside.IsDir() {
		w.problem(PlanProblem{Path: nested, Problem: PlanExtra, Detail: "it is not a directory"})
		return nil
	}
	pkg := w.plan.Packages[id]
	if pkg.AllBundled || len(pkg.Bundled) > 0 {
		// The archive of the package holds these: its hash stands for them.
		return nil
	}
	return w.sweep(nested, false)
}
