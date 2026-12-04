package projectlane

import (
	"sort"
	"strings"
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

// setEdge is one edge of the lockfile's dependency graph: to is an entry key, optional is arborist's edge.optional
// (types optional and peerOptional).
type setEdge struct {
	to       string
	optional bool
}

// lockEdges returns the edges of an entry in arborist's order, a later type replacing an earlier one of the same
// name: peer or peerOptional, prod, optional, and for a project node dev.
func lockEdges(e *lockEntry, project bool) map[string]bool {
	edges := map[string]bool{} // name -> optional
	for name := range e.peerDependencies {
		edges[name] = e.peerOptional[name]
	}
	for name := range e.dependencies {
		edges[name] = false
	}
	for name := range e.optionalDependencies {
		edges[name] = true
	}
	if project {
		for name := range e.devDependencies {
			edges[name] = false
		}
	}
	return edges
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
	nodes []dirNode
	index map[dirChild]int
}

// add records a key, cutting it from its last component to its first exactly as parentEntry does: one pass over the
// key's bytes, however deep it is.
func (t *dirTree) add(key string, kind dirKind) {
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
	node := 0
	for i := len(components) - 1; i >= 0; i-- {
		at := dirChild{parent: node, component: components[i]}
		child, known := t.index[at]
		if !known {
			child = len(t.nodes)
			t.nodes = append(t.nodes, dirNode{parent: node, component: components[i], nextSibling: t.nodes[node].firstChild})
			t.nodes[node].firstChild = child
			t.index[at] = child
		}
		node = child
	}
	t.nodes[node].key = key
	t.nodes[node].kind = kind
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

// lockGraph returns the edges of the lockfile's dependency graph, from each node to the entries it names (out) and
// back (in, where to holds the source).
//
// Node finds a dependency by its name in the package's own node_modules, then its parent's, to the top, and the
// nearest wins: resolveLockDep answers that for one name by building each candidate key in turn, which costs the
// depth of the key times its length for EVERY edge. A lockfile is input: one deeply nested key with a few thousand
// dependency names made that minutes for a lockfile of 90 KB. Here every edge is resolved in ONE walk of the
// directories, from the top: on the way down each package name has the stack of the entries of that name the
// directories above hold, and the nearest is the top of the stack. The work is bounded by the lockfile's bytes: each
// key is cut once, each entry is pushed and popped once, each edge is one lookup.
//
// Same answers as resolveLockDep for every dependency name that is one package name. A name that is not (it holds
// "/node_modules/", or starts with "node_modules/") names nothing here, as in npm, whose children are looked up by
// package name; resolveLockDep can join such a name across two levels.
//
// Workspace links are not in the walk. A link is a key at the top of the tree and nowhere else (the parser refuses any
// other), so it is the last candidate for its name: a name that reaches it names no entry, with the link or without.
// A project node is never a member of a set either way.
func lockGraph(lock *judgedLock) (out, in map[string][]setEdge) {
	tree := &dirTree{nodes: []dirNode{{kind: dirRoot}}, index: map[dirChild]int{}}
	for _, key := range lock.paths {
		tree.add(key, dirEntry)
	}
	for _, key := range lock.memberPaths {
		tree.add(key, dirMember)
	}
	out = map[string][]setEdge{}
	in = map[string][]setEdge{}
	held := map[string][]int{} // package name -> the entries of that name above, nearest last
	type step struct {
		node  int
		leave bool
	}
	walk := []step{{node: 0}}
	for len(walk) > 0 {
		cur := walk[len(walk)-1]
		walk = walk[:len(walk)-1]
		if cur.leave {
			for child := tree.nodes[cur.node].firstChild; child != 0; child = tree.nodes[child].nextSibling {
				if name, ok := tree.heldName(child); ok {
					held[name] = held[name][:len(held[name])-1]
				}
			}
			continue
		}
		// what this directory's own node_modules holds is nearer than anything above, for itself and for all below
		walk = append(walk, step{node: cur.node, leave: true})
		for child := tree.nodes[cur.node].firstChild; child != 0; child = tree.nodes[child].nextSibling {
			if name, ok := tree.heldName(child); ok {
				held[name] = append(held[name], child)
			}
			walk = append(walk, step{node: child})
		}
		var entry *lockEntry
		isProject := false
		from := tree.nodes[cur.node].key
		switch tree.nodes[cur.node].kind {
		case dirRoot:
			root := lock.root
			entry, isProject = &root, true
		case dirMember:
			entry, isProject = lock.members[from], true
		case dirEntry:
			entry = lock.entries[from]
		default:
			continue
		}
		names := lockEdges(entry, isProject)
		sorted := make([]string, 0, len(names))
		for name := range names {
			sorted = append(sorted, name)
		}
		sort.Strings(sorted)
		for _, name := range sorted {
			above := held[name]
			if len(above) == 0 {
				continue
			}
			hit := &tree.nodes[above[len(above)-1]]
			out[from] = append(out[from], setEdge{to: hit.key, optional: names[name]})
			in[hit.key] = append(in[hit.key], setEdge{to: from, optional: names[name]})
		}
	}
	return out, in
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
