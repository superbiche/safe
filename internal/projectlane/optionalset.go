package projectlane

import "sort"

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
	out := map[string][]setEdge{} // from -> edges to entries
	in := map[string][]setEdge{}  // to -> edges (to holds the source)
	addNode := func(from string, e *lockEntry, isProject bool) {
		names := lockEdges(e, isProject)
		sorted := make([]string, 0, len(names))
		for name := range names {
			sorted = append(sorted, name)
		}
		sort.Strings(sorted)
		for _, name := range sorted {
			hit := resolveLockDep(lock, from, name)
			if _, isEntry := lock.entries[hit]; !isEntry {
				continue // nothing, or a workspace link: a project node is never a member
			}
			out[from] = append(out[from], setEdge{to: hit, optional: names[name]})
			in[hit] = append(in[hit], setEdge{to: from, optional: names[name]})
		}
	}
	rootCopy := lock.root
	addNode("", &rootCopy, true)
	for _, key := range lock.memberPaths {
		addNode(key, lock.members[key], true)
	}
	for _, key := range lock.paths {
		addNode(key, lock.entries[key], false)
	}

	upper := map[string]bool{}
	for _, seed := range seeds {
		part := map[string]bool{seed: true}
		queue := []string{seed}
		reachesProject := false
		for len(queue) > 0 && !reachesProject {
			cur := queue[0]
			queue = queue[1:]
			for _, edge := range in[cur] {
				if edge.optional {
					continue
				}
				if project[edge.to] {
					reachesProject = true
					break
				}
				if !part[edge.to] {
					part[edge.to] = true
					queue = append(queue, edge.to)
				}
			}
		}
		if reachesProject {
			continue
		}
		for key := range part {
			upper[key] = true
		}
	}
	if len(upper) == 0 {
		return nil
	}

	// everything reachable from U, then remove what has a dependent outside, until nothing changes
	deps := map[string]bool{}
	var queue []string
	for key := range upper {
		deps[key] = true
		queue = append(queue, key)
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, edge := range out[cur] {
			if !upper[edge.to] && !deps[edge.to] {
				deps[edge.to] = true
				queue = append(queue, edge.to)
			}
		}
	}
	for changed := true; changed; {
		changed = false
		for key := range deps {
			if upper[key] {
				continue
			}
			for _, edge := range in[key] {
				if !deps[edge.to] {
					delete(deps, key)
					changed = true
					break
				}
			}
		}
	}
	return deps
}
