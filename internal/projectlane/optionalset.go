package projectlane

import (
	"sort"
	"strings"

	"github.com/superbiche/safe/internal/lockdiff"
)

// The optional set (ticket 2296).
//
// npm does not install an optional package its platform excludes, NOR what only that package needed (arborist's
// optional-set.js and gather-dep-set.js, applied by #checkEngineAndPlatform in build-ideal-tree.js). The lockfile
// still names those packages, with optional: true and no platform field of their own: an ordinary front-end project
// has `@rolldown/binding-wasm32-wasi` (cpu wasm32) and, hoisted beside it, `@emnapi/core`, `tslib`, ... The verifier
// proves their absence from the judged lockfile alone, the way npm decides it:
//
//  1. Seeds: the entries the verifier already accepts as excluded by the platform (platformExcluded: optional, and an
//     os, cpu or libc constraint that excludes a platform that was STATED). Not the --omit clauses: an omitted kind
//     deselects each entry by its own flag.
//  2. Upward part of a seed: the seed and, transitively, every node with a non-optional edge (prod, dev, peer: not
//     optional, not peerOptional) to a member. When it reaches a project node (the root or a workspace member) the
//     seed proves nothing beyond itself: no npm tree is built so, and the verifier builds no proof on such a lockfile.
//  3. The set: the union U of the upward parts, plus the greatest set of nodes reachable from U in which every node
//     outside U has all its incoming edges from inside the set (everything reachable, then remove what has a dependent
//     outside, until stable; a cycle inside a set stays in it).
//
// An absent entry is excused by the set only when it is in it AND carries optional: true. A member that is present is
// verified like any entry. The set is a function of the lockfile and the stated platform; nothing is read from the
// environment and nothing from the tree decides membership.
//
// Stated limit, kept as a refusal: npm also drops an optional package whose `engines` reject the running Node or npm,
// with its set. The verifier does not read `engines`; such an entry stays missing.

// edgeKind is what the verifier needs of arborist's type of an edge: optional is edge.optional (types optional and
// peerOptional), peerOptional is that last type alone (a peer that peerDependenciesMeta marks optional).
type edgeKind struct {
	optional     bool
	peerOptional bool
}

// setEdge is one edge of the lockfile's dependency graph: to is an entry key, with the kind of the edge.
type setEdge struct {
	to string
	edgeKind
}

// lockEdges returns the edges of an entry in arborist's order, a later type replacing an earlier one of the same
// name: peer or peerOptional, prod, optional, and for a project node dev.
func lockEdges(e *lockEntry, project bool) map[string]edgeKind {
	edges := map[string]edgeKind{}
	for name := range e.peerDependencies {
		optional := e.peerOptional[name]
		edges[name] = edgeKind{optional: optional, peerOptional: optional}
	}
	for name := range e.dependencies {
		edges[name] = edgeKind{}
	}
	for name := range e.optionalDependencies {
		edges[name] = edgeKind{optional: true}
	}
	if project {
		for name := range e.devDependencies {
			edges[name] = edgeKind{}
		}
	}
	return edges
}

// dropPeers reads the lockfile as an npm with legacy-peer-deps does.
func (lock *judgedLock) dropPeers() {
	lock.root.peerDependencies = nil
	for _, entries := range []map[string]*lockEntry{lock.entries, lock.members} {
		for _, entry := range entries {
			if entry != nil {
				entry.peerDependencies = nil
			}
		}
	}
}

// The directories of a lockfile: the root, the workspace members, the entries, and the directories that are only on
// the way to one of them. A directory's parent is what parentEntry cuts it down to.
type dirKind uint8

const (
	dirOnTheWay dirKind = iota
	dirRoot
	dirMember
	dirEntry
)

type dirNode struct {
	parent      int
	firstChild  int    // 0: none (the root, 0, is nobody's child)
	nextSibling int    // 0: none
	component   string // what parentEntry cut off below the parent: a package name, or the whole path below the root
	key         string // the lockfile key or member path of this very directory ("" for the root or a directory on the way)
	kind        dirKind
}

type dirChild struct {
	parent    int
	component string
}

type dirTree struct {
	nodes   []dirNode
	index   map[dirChild]int
	members map[string]int // member path -> its directory
}

// child returns the directory of that component below parent, created when it is new.
func (t *dirTree) child(parent int, component string) int {
	at := dirChild{parent: parent, component: component}
	child, known := t.index[at]
	if !known {
		child = len(t.nodes)
		t.nodes = append(t.nodes, dirNode{parent: parent, component: component, nextSibling: t.nodes[parent].firstChild})
		t.nodes[parent].firstChild = child
		t.index[at] = child
	}
	return child
}

// addMember records a workspace member below the nearest member that encloses it, or below the root: where npm looks
// next when the member's own node_modules does not hold a name. The enclosing member is recorded first.
func (t *dirTree) addMember(path, enclosing string) {
	parent := 0
	if enclosing != "" {
		parent = t.members[enclosing]
	}
	node := t.child(parent, path)
	t.nodes[node].key = path
	t.nodes[node].kind = dirMember
	t.members[path] = node
}

// addEntry records an entry's key, cutting it from its last component to its first exactly as parentEntry does: one
// pass over the key's bytes, however deep it is. A key under a member's node_modules starts at that member.
func (t *dirTree) addEntry(key string) {
	const marker = "/node_modules/"
	var components []string
	for cur := key; ; {
		i := strings.LastIndex(cur, marker)
		if i < 0 {
			components = append(components, cur)
			break
		}
		components = append(components, cur[i+len(marker):])
		cur = cur[:i]
	}
	node, i := 0, len(components)-1
	if member, isMember := t.members[components[i]]; isMember {
		node, i = member, i-1
	}
	for ; i >= 0; i-- {
		node = t.child(node, components[i])
	}
	t.nodes[node].key = key
	t.nodes[node].kind = dirEntry
}

// membersOuterFirst returns the member paths with a member right before the members inside it, and for each its
// nearest enclosing member ("" when none). The order compares bytes with "/" before every other one, so that
// everything under a/ follows a at once, before a-b.
func membersOuterFirst(paths []string) (ordered []string, enclosing map[string]string) {
	ordered = append([]string(nil), paths...)
	sort.Slice(ordered, func(i, j int) bool {
		a, b := ordered[i], ordered[j]
		for k := 0; k < len(a) && k < len(b); k++ {
			if a[k] != b[k] {
				if a[k] == '/' || b[k] == '/' {
					return a[k] == '/'
				}
				return a[k] < b[k]
			}
		}
		return len(a) < len(b)
	})
	enclosing = map[string]string{}
	var open []string // the members the current path is inside, outermost first
	for _, path := range ordered {
		for len(open) > 0 {
			outer := open[len(open)-1]
			if len(path) > len(outer) && path[len(outer)] == '/' && strings.HasPrefix(path, outer) {
				break
			}
			open = open[:len(open)-1]
		}
		if len(open) > 0 {
			enclosing[path] = open[len(open)-1]
		}
		open = append(open, path)
	}
	return ordered, enclosing
}

// heldName is the package name under which the parent's node_modules holds this directory, when it is an entry:
// its component, or below the root what follows "node_modules/".
func (t *dirTree) heldName(id int) (string, bool) {
	node := &t.nodes[id]
	if node.kind != dirEntry {
		return "", false
	}
	if node.parent != 0 {
		return node.component, true
	}
	return strings.CutPrefix(node.component, "node_modules/")
}

// walkLockEdges resolves the dependency names of every node of a lockfile to the entries they reach, and calls edge
// for each one that reaches an entry. members are the workspace members' paths and keys the keys of the entries (each
// a chain of node_modules/<package> segments, below the root or below a member); names is asked once for each node
// (the root as "", a member by its path, an entry by its key) and answers the names to look up, in the order to
// report them.
//
// The edges are npm's: Arborist looks a name up among the children of the node (the entries its own node_modules
// holds), then of the node's resolve parent, to the root (node.js, resolve); and the resolve parent of a node is the
// nearest directory above it that is itself a node (node.js, the root setter): the entry whose node_modules holds it,
// the workspace member it lives under, the member that ENCLOSES a member, or the root. A directory that is no node (a
// key's parent that the lockfile does not list) holds nothing a name can reach.
//
// Every edge is resolved in ONE walk of the directories, from the top: on the way down each package name has the
// stack of the entries of that name the nodes above hold, and the nearest is the top of the stack. The work is
// bounded by the lockfile's bytes: each key is cut once, each entry is pushed and popped once, each edge is one
// lookup. (Building each candidate key in turn costs the depth of the key times its length for EVERY edge: one deeply
// nested key with a few thousand dependency names made that half a minute for a lockfile of 90 KB.)
//
// It has three callers, which must not answer differently for one lockfile: the tree verifier's optional set
// (lockGraph), its workspace selection (computeReachable) and the admission of an alias dependency (admit.go, which
// has to know which entry an alias reaches).
func walkLockEdges(memberPaths, keys []string, names func(key string, kind dirKind) []string, edge func(from, name, to string)) {
	tree := &dirTree{nodes: []dirNode{{kind: dirRoot}}, index: map[dirChild]int{}, members: map[string]int{}}
	members, enclosing := membersOuterFirst(memberPaths)
	for _, path := range members {
		tree.addMember(path, enclosing[path])
	}
	for _, key := range keys {
		tree.addEntry(key)
	}
	held := map[string][]int{} // package name -> the entries of that name above, nearest last
	type step struct {
		node  int
		leave bool
	}
	walk := []step{{node: 0}}
	for len(walk) > 0 {
		cur := walk[len(walk)-1]
		walk = walk[:len(walk)-1]
		// only a node holds names: a directory that is merely on the way to an entry is nobody's parent
		holds := tree.nodes[cur.node].kind != dirOnTheWay
		if cur.leave {
			for child := tree.nodes[cur.node].firstChild; holds && child != 0; child = tree.nodes[child].nextSibling {
				if name, ok := tree.heldName(child); ok {
					held[name] = held[name][:len(held[name])-1]
				}
			}
			continue
		}
		// what this node's own node_modules holds is nearer than anything above, for itself and for all below
		walk = append(walk, step{node: cur.node, leave: true})
		for child := tree.nodes[cur.node].firstChild; child != 0; child = tree.nodes[child].nextSibling {
			if name, ok := tree.heldName(child); holds && ok {
				held[name] = append(held[name], child)
			}
			walk = append(walk, step{node: child})
		}
		if !holds {
			continue
		}
		from := tree.nodes[cur.node].key
		for _, name := range names(from, tree.nodes[cur.node].kind) {
			above := held[name]
			if len(above) == 0 {
				continue
			}
			edge(from, name, tree.nodes[above[len(above)-1]].key)
		}
	}
}

// lockGraph returns the edges of the lockfile's dependency graph, from each node to the entries it names (out) and
// back (in, where to holds the source), resolved by walkLockEdges. As in npm:
//   - a name that is not one package name (it holds "/node_modules/") names nothing;
//   - a member inside another member looks in the enclosing member's node_modules before the root's;
//   - an entry whose parent directory is not an entry is held by nobody.
//
// Workspace links are not in the walk. A link is a key at the top of the tree and nowhere else (the parser refuses any
// other), so it is the last candidate for its name: a name that reaches it names no entry, with the link or without.
// A project node is never a member of a set either way.
func lockGraph(lock *judgedLock) (out, in map[string][]setEdge) {
	out = map[string][]setEdge{}
	in = map[string][]setEdge{}
	var kinds map[string]edgeKind // of the node whose names were asked last: its edges follow at once
	walkLockEdges(lock.memberPaths, lock.paths, func(key string, kind dirKind) []string {
		var entry *lockEntry
		isProject := false
		switch kind {
		case dirRoot:
			root := lock.root
			entry, isProject = &root, true
		case dirMember:
			entry, isProject = lock.members[key], true
		default:
			entry = lock.entries[key]
		}
		kinds = lockEdges(entry, isProject)
		sorted := make([]string, 0, len(kinds))
		for name := range kinds {
			sorted = append(sorted, name)
		}
		sort.Strings(sorted)
		return sorted
	}, func(from, name, to string) {
		out[from] = append(out[from], setEdge{to: to, edgeKind: kinds[name]})
		in[to] = append(in[to], setEdge{to: from, edgeKind: kinds[name]})
	})
	return out, in
}

// The extraneous entries (ticket 2339).
//
// npm does not install an entry of the lockfile that nothing needs. A frozen installation loads the lockfile with a
// root (build-ideal-tree.js, loadVirtual({ root })), which makes every flag suspect (load-virtual.js): the flags are
// reset and computed again from the lockfile's edges (calc-dep-flags.js), and every node left extraneous is pruned
// (#fixDepFlags, #idealTreePrune). The flag written in the lockfile is not what decides. The computation: a node is
// extraneous unless a node that is not extraneous reaches it through an edge that is not an optional peer ("only
// optional peer dependencies should stay extraneous").
//
// npm itself writes such entries: when an optional peer conflicts with a version the graph already holds, Arborist
// resolves the peer and places it where only that optional peer edge reaches it; a fresh ideal tree is not pruned, so
// `npm install --package-lock-only` (the lane's projection) writes the node, and what only it needs, with
// extraneous: true. An ordinary project that holds jest 30 and webpack-cli has two (js-yaml 5 and argparse 3).
//
// The verifier proves their absence from the judged lockfile alone: the set is every entry that no project node (the
// root, a workspace member) reaches through edges that are not optional peers, the edges being the ones the optional
// set uses (lockGraph). An absent entry is excused by the set only when it is in it AND carries extraneous: true: an
// unreachable entry without the flag is a stale lockfile, which keeps its refusal and its advice. A member that is
// present is verified like any entry.
//
// (calc-dep-flags.js also clears the flag of every directory above a node that is not extraneous. That adds nothing
// here: a name is looked up from a node upward, so an entry below a directory is reached only from that directory or
// from below it, and none of those is reached before the directory itself is.)
//
// It is nil, and nothing is computed, when no entry carries the flag.
func computeExtraneousSet(lock *judgedLock) map[string]bool {
	for _, key := range lock.paths {
		if lock.entries[key].Extraneous {
			return unneededEntries(lock)
		}
	}
	return nil
}

// excusedAsExtraneous is the rule on one entry: it is in the set and it says so itself (extraneous: true).
func excusedAsExtraneous(set map[string]bool, key string, entry *lockEntry) bool {
	return set[key] && entry.Extraneous
}

// MarkExtraneous marks the occurrences of a graph the verifier would excuse as extraneous, from the lockfile the graph was
// read from (ticket 2755). The decision judges every entry of that lockfile, these included, and says when what it found is
// on nothing else. The workspace members are the directories the lockfile's links point at, as the lane admits them. A
// lockfile this reading cannot prove anything on marks nothing: the verifier has the last word on the tree either way.
//
// The same reading gives each occurrence what it needs and who names it, for the refusals that say where a package comes from.
func (g Graph) MarkExtraneous(lockfile []byte, legacyPeers bool) {
	locals, err := lockdiff.ParseLocalPackages(lockfile, "lockfile")
	if err != nil {
		return
	}
	var members map[string]bool
	for _, local := range locals {
		if members == nil {
			members = map[string]bool{}
		}
		members[local.Path] = true
	}
	lock, err := parseJudgedLockfileWithMembers(lockfile, false, members)
	if err != nil {
		return
	}
	if legacyPeers {
		lock.dropPeers()
	}
	set := computeExtraneousSet(lock)
	at := make(map[string]*Occurrence, len(g.Occurrences))
	for i := range g.Occurrences {
		occurrence := &g.Occurrences[i]
		if entry := lock.entries[occurrence.Path]; entry != nil {
			occurrence.extraneous = excusedAsExtraneous(set, occurrence.Path, entry)
			at[occurrence.Path] = occurrence
		}
	}
	out, _ := lockGraph(lock)
	for from, edges := range out {
		for _, edge := range edges {
			switch by, to := at[from], at[edge.to]; {
			case to == nil || edge.peerOptional:
			case by != nil:
				by.needs = append(by.needs, edge.to)
			default:
				to.namedAt = append(to.namedAt, from)
			}
		}
	}
	for _, occurrence := range at {
		sort.Strings(occurrence.namedAt)
	}
}

// extraneousOnly lists the artifacts, under each name a finding can give them (the package's, the directory's, a private
// one), that the graph holds in extraneous occurrences and in no other.
func extraneousOnly(graph Graph) []Identity {
	only, elsewhere := map[Identity]struct{}{}, map[Identity]struct{}{}
	for _, occurrence := range graph.Occurrences {
		into := elsewhere
		if occurrence.extraneous {
			into = only
		}
		for _, name := range []string{occurrence.Name, occurrence.Alias, occurrence.privateIdentityName()} {
			if name != "" {
				into[Identity{Name: name, Version: occurrence.Version}] = struct{}{}
			}
		}
	}
	for identity := range elsewhere {
		delete(only, identity)
	}
	return sortedIdentities(only)
}

// unneededEntries is the computation itself: the entries no project node reaches through edges that are not optional
// peers, whatever their flags say.
func unneededEntries(lock *judgedLock) map[string]bool {
	out, _ := lockGraph(lock)
	needed := map[string]bool{}
	queue := []string{""}
	for key := range lock.members {
		queue = append(queue, key)
	}
	for len(queue) > 0 {
		cur := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		for _, edge := range out[cur] {
			if edge.peerOptional || needed[edge.to] {
				continue
			}
			needed[edge.to] = true
			queue = append(queue, edge.to)
		}
	}
	set := map[string]bool{}
	for _, key := range lock.paths {
		if !needed[key] {
			set[key] = true
		}
	}
	return set
}

// computeOptionalSet returns the keys of the optional set of the lockfile for the stated platform (nil when empty).
func computeOptionalSet(lock *judgedLock, sel Selection) map[string]bool {
	var seeds []string
	for _, key := range lock.paths {
		if lock.entries[key].platformExcluded(sel) {
			seeds = append(seeds, key)
		}
	}
	if len(seeds) == 0 {
		return nil
	}
	// the graph: project nodes (the root and the workspace members) are sources only
	project := map[string]bool{"": true}
	for key := range lock.members {
		project[key] = true
	}
	out, in := lockGraph(lock)

	// A seed proves nothing when a project node needs it through non-optional edges only. "Its upward part reaches a
	// project node" and "a project node reaches it along non-optional edges" are the same statement, so one forward
	// pass from the project nodes marks every such node (held), whatever the number of seeds.
	held := map[string]bool{}
	var queue []string
	for key := range project {
		queue = append(queue, key)
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, edge := range out[cur] {
			if edge.optional || held[edge.to] {
				continue
			}
			held[edge.to] = true
			queue = append(queue, edge.to)
		}
	}
	// U: the seeds that are not held and, transitively, every node with a non-optional edge to a member. One backward
	// pass from all of them: none of these nodes is held or a project node, or the seed below it would be held.
	upper := map[string]bool{}
	for _, seed := range seeds {
		if !held[seed] {
			upper[seed] = true
			queue = append(queue, seed)
		}
	}
	if len(upper) == 0 {
		return nil
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, edge := range in[cur] {
			if edge.optional || upper[edge.to] {
				continue
			}
			upper[edge.to] = true
			queue = append(queue, edge.to)
		}
	}

	// everything reachable from U ...
	deps := map[string]bool{}
	for key := range upper {
		deps[key] = true
		queue = append(queue, key)
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, edge := range out[cur] {
			if !deps[edge.to] {
				deps[edge.to] = true
				queue = append(queue, edge.to)
			}
		}
	}
	// ... then remove what has a dependent outside, until nothing changes. A worklist: every node outside U is looked
	// at once, and again only when a node that points to it has just left the set, so the whole computation is linear
	// in the size of the lockfile's graph (a lockfile is input: its shape must not decide how long the verifier runs).
	// The set is the same in any order; the order is the lockfile's sorted keys so that a run repeats exactly.
	var work []string
	for _, key := range lock.paths {
		if deps[key] && !upper[key] {
			work = append(work, key)
		}
	}
	for len(work) > 0 {
		key := work[len(work)-1]
		work = work[:len(work)-1]
		if !deps[key] {
			continue
		}
		outside := false
		for _, edge := range in[key] {
			if !deps[edge.to] {
				outside = true
				break
			}
		}
		if !outside {
			continue
		}
		delete(deps, key)
		for _, edge := range out[key] {
			if deps[edge.to] && !upper[edge.to] {
				work = append(work, edge.to)
			}
		}
	}
	return deps
}
