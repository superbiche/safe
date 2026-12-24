package projectlane

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
)

// The graph of the optional set resolves every edge in one walk of the lockfile's directories (lockGraph). These tests
// hold it, and the workspace selection that uses the same walk, to Arborist's own rule, transcribed below to answer one
// name at a time.

// arboristParent is the resolve parent of a node as Arborist's root setter finds it (node.js): the nearest directory
// above the node's path that is itself a node: an entry, a member, or the root.
func arboristParent(lock *judgedLock, key string) string {
	for cur := key; ; {
		i := strings.LastIndex(cur, "/")
		if i < 0 {
			return ""
		}
		cur = cur[:i]
		if _, isEntry := lock.entries[cur]; isEntry {
			return cur
		}
		if _, isMember := lock.members[cur]; isMember {
			return cur
		}
	}
}

// arboristResolve is Node.resolve (node.js) on the lockfile's nodes: the child of that name the node holds, or its
// resolve parent's, to the root. "" when the name reaches nothing, or a workspace link (a project node, not an entry).
func arboristResolve(lock *judgedLock, from, name string) string {
	hit := arboristNode(lock, from, name)
	if _, isLink := lock.links[hit]; isLink {
		return ""
	}
	return hit
}

// arboristNode is the same with the workspace links.
func arboristNode(lock *judgedLock, from, name string) string {
	if !validPackageName(name) {
		return "" // children are looked up by package name
	}
	for cur := from; ; cur = arboristParent(lock, cur) {
		candidate := "node_modules/" + name
		if cur != "" {
			candidate = cur + "/node_modules/" + name
		}
		if _, isEntry := lock.entries[candidate]; isEntry {
			return candidate
		}
		if _, isLink := lock.links[candidate]; isLink {
			return candidate
		}
		if cur == "" {
			return ""
		}
	}
}

// slowReachable is what a selection needs, one name at a time.
func slowReachable(lock *judgedLock, sel Selection) map[string]bool {
	reachable := map[string]bool{}
	var visit func(key string)
	member := func(path string) {
		for key, link := range lock.links {
			if link.Resolved == path {
				reachable[key] = true
			}
		}
		visit(path)
	}
	visit = func(key string) {
		if reachable[key] {
			return
		}
		reachable[key] = true
		entry, project := lock.entries[key], false
		if key == "" {
			entry, project = &lock.root, true
		} else if m, isMember := lock.members[key]; isMember {
			entry, project = m, true
		}
		fields := []map[string]string{entry.dependencies}
		if project && !sel.omits("dev") {
			fields = append(fields, entry.devDependencies)
		}
		if !sel.omits("optional") {
			fields = append(fields, entry.optionalDependencies)
		}
		if !sel.omits("peer") {
			fields = append(fields, entry.peerDependencies)
		}
		for _, names := range fields {
			for name := range names {
				hit := arboristNode(lock, key, name)
				if link, isLink := lock.links[hit]; isLink {
					member(link.Resolved)
				} else if hit != "" {
					visit(hit)
					for _, below := range lock.paths {
						if strings.HasPrefix(below, hit+"/node_modules/") && lock.entries[below].InBundle {
							visit(below)
						}
					}
				}
			}
		}
	}
	for _, root := range sel.SelectedRoots {
		if root == "" {
			visit("")
		} else {
			member(root)
		}
	}
	return reachable
}

// expectSelections holds the selection of the root, of each member and of all
// of them to the reference, and returns how many keys were left out.
func expectSelections(t *testing.T, what string, lock *judgedLock) (left int) {
	t.Helper()
	selected := [][]string{{""}, append([]string{""}, lock.memberPaths...)}
	for _, member := range lock.memberPaths {
		selected = append(selected, []string{member})
	}
	for _, roots := range selected {
		for _, omit := range [][]string{nil, {"dev"}, {"optional", "peer"}} {
			sel := Selection{SelectedRoots: roots, Omit: omit}
			got, want := computeReachable(lock, sel), slowReachable(lock, sel)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("%s: selection %q without %q reaches %v, Arborist's rule gives %v", what, roots, omit, got, want)
			}
			left += len(lock.paths) - len(got)
		}
	}
	return left
}

// slowGraph builds the graph one edge at a time.
func slowGraph(lock *judgedLock) (out, in map[string][]setEdge) {
	out, in = map[string][]setEdge{}, map[string][]setEdge{}
	add := func(from string, e *lockEntry, project bool) {
		names := lockEdges(e, project)
		sorted := make([]string, 0, len(names))
		for name := range names {
			sorted = append(sorted, name)
		}
		sort.Strings(sorted)
		for _, name := range sorted {
			hit := arboristResolve(lock, from, name)
			if _, isEntry := lock.entries[hit]; !isEntry {
				continue
			}
			out[from] = append(out[from], setEdge{to: hit, edgeKind: names[name]})
			in[hit] = append(in[hit], setEdge{to: from, edgeKind: names[name]})
		}
	}
	root := lock.root
	add("", &root, true)
	for _, key := range lock.memberPaths {
		add(key, lock.members[key], true)
	}
	for _, key := range lock.paths {
		add(key, lock.entries[key], false)
	}
	return out, in
}

func sortedEdges(edges map[string][]setEdge) map[string][]setEdge {
	sorted := map[string][]setEdge{}
	for key, list := range edges {
		list = append([]setEdge(nil), list...)
		sort.Slice(list, func(i, j int) bool {
			if list[i].to != list[j].to {
				return list[i].to < list[j].to
			}
			return !list[i].optional && list[j].optional
		})
		sorted[key] = list
	}
	return sorted
}

// expectGraph holds lockGraph to Arborist's rule and returns the number of edges.
func expectGraph(t *testing.T, what string, lock *judgedLock) int {
	t.Helper()
	const reference = "Arborist's rule"
	out, in := lockGraph(lock)
	wantOut, wantIn := slowGraph(lock)
	if !reflect.DeepEqual(out, wantOut) {
		for from, want := range wantOut {
			if !reflect.DeepEqual(out[from], want) {
				t.Fatalf("%s: edges of %q = %v, %s gives %v", what, from, out[from], reference, want)
			}
		}
		for from, got := range out {
			if _, known := wantOut[from]; !known {
				t.Fatalf("%s: edges of %q = %v, %s gives none", what, from, got, reference)
			}
		}
	}
	if !reflect.DeepEqual(sortedEdges(in), sortedEdges(wantIn)) {
		t.Fatalf("%s: the edges read backwards differ from what %s gives", what, reference)
	}
	edges := 0
	for _, list := range out {
		edges += len(list)
	}
	return edges
}

func TestLockGraphOnTheRealLockfiles(t *testing.T) {
	for _, size := range []string{"medium", "large"} {
		lock, err := parseJudgedLockfile(buildRealTree(t, size).lock, false)
		if err != nil {
			t.Fatal(err)
		}
		if edges := expectGraph(t, size, lock); edges < len(lock.paths) {
			t.Fatalf("%s: %d edges for %d entries: the graph is not what the lockfile says", size, edges, len(lock.paths))
		}
	}
}

func TestLockGraphOnAWorkspace(t *testing.T) {
	f, sel := makeWorkspaceTreeFx(t, true)
	// a name held by the member's own node_modules, by the top, and by a link at the top
	f.lock["packages/beta"]["optionalDependencies"] = map[string]string{"@ws/alpha": "1.0.0", "root-only": "1.0.0", "deep": "1.0.0"}
	members := map[string]bool{}
	for _, member := range sel.Members {
		members[member] = true
	}
	lock, err := parseJudgedLockfileWithMembers(f.lockBytes(), false, members)
	if err != nil {
		t.Fatal(err)
	}
	if len(lock.members) != 2 || len(lock.links) != 2 {
		t.Fatalf("members = %d, links = %d: the fixture is not a workspace", len(lock.members), len(lock.links))
	}
	expectGraph(t, "workspace", lock)
	expectSelections(t, "workspace", lock)
	out, _ := lockGraph(lock)
	want := []setEdge{
		{to: "node_modules/root-only", edgeKind: edgeKind{optional: true}},
		{to: "packages/beta/node_modules/shared"},
	}
	if !reflect.DeepEqual(out["packages/beta"], want) {
		t.Fatalf("edges of the member = %v, want %v: its own node_modules first, then the top, and no edge for a name a link holds", out["packages/beta"], want)
	}
}

// Lockfiles drawn at random from few names, so that the same name is held at several depths, by a member, by the
// member that encloses it, at the top, by a link, or nowhere; some keys have a parent the lockfile does not list. The
// walk gives Arborist's edges on every one, and the selection of any member reaches what Arborist's rule gives.
func TestLockGraphOnRandomLockfiles(t *testing.T) {
	names := []string{"a", "b", "c", "@s/a", "@s/b", "node_modules", "@s/node_modules"}
	for _, name := range names {
		if !validPackageName(name) {
			t.Fatalf("%q is not a package name here: the draw would be narrower than it says", name)
		}
	}
	rng := rand.New(rand.NewSource(2296))
	pick := func() string { return names[rng.Intn(len(names))] }
	deps := func() map[string]string {
		out := map[string]string{}
		for n := rng.Intn(4); n > 0; n-- {
			out[pick()] = "1.0.0"
		}
		if rng.Intn(5) == 0 {
			out["nowhere"] = "1.0.0"
		}
		return out
	}
	entry := func(name string) map[string]any {
		e := map[string]any{"name": name, "version": "1.0.0"}
		for _, kind := range []string{"dependencies", "optionalDependencies", "peerDependencies", "devDependencies"} {
			if rng.Intn(2) == 0 {
				e[kind] = deps()
			}
		}
		return e
	}
	edges, nested, linked, enclosed, orphans, left := 0, 0, 0, 0, 0, 0
	for round := 0; round < 600; round++ {
		packages := map[string]any{"": entry("root")}
		members := map[string]bool{}
		bases := []string{""}
		member := func(path string) {
			members[path] = true
			packages[path] = entry(strings.ReplaceAll(path, "/", "-"))
			bases = append(bases, path+"/")
			if rng.Intn(2) == 0 {
				// the member is linked at the top under its own name, one of the drawn names
				name := pick()
				if _, taken := packages["node_modules/"+name]; !taken {
					packages[path] = entry(name)
					packages["node_modules/"+name] = map[string]any{"resolved": path, "link": true}
					linked++
				}
			}
		}
		if rng.Intn(2) == 0 {
			member("packages/alpha")
			if rng.Intn(2) == 0 {
				member("packages/alpha-b") // sorts between alpha and what alpha encloses
			}
			if rng.Intn(2) == 0 {
				member("packages/alpha/sub")
				enclosed++
				if rng.Intn(2) == 0 {
					member("packages/alpha/sub/inner")
				}
			}
		}
		complete := rng.Intn(2) == 0 // every key's parent directory is an entry too
		for n := 3 + rng.Intn(25); n > 0; n-- {
			key := bases[rng.Intn(len(bases))] + "node_modules/" + pick()
			for depth := rng.Intn(4); depth > 0; depth-- {
				if _, taken := packages[key]; !taken && complete {
					packages[key] = entry(packageNameOfPath(key))
				}
				key += "/node_modules/" + pick()
				nested++
			}
			if _, taken := packages[key]; !taken {
				packages[key] = entry(packageNameOfPath(key))
			}
		}
		raw, err := json.Marshal(map[string]any{"lockfileVersion": 3, "packages": packages})
		if err != nil {
			t.Fatal(err)
		}
		lock, err := parseJudgedLockfileWithMembers(raw, false, members)
		if err != nil {
			t.Fatalf("round %d: %v\n%s", round, err, raw)
		}
		if len(lock.outside) != 0 {
			t.Fatalf("round %d: keys outside the tree %v: the draw is not what it says", round, lock.outside)
		}
		what := fmt.Sprintf("round %d: %s", round, raw)
		edges += expectGraph(t, what, lock)
		left += expectSelections(t, what, lock)
		orphan := false
		for _, key := range lock.paths {
			parent := parentEntry(key)
			if _, isEntry := lock.entries[parent]; parent != "" && !isEntry && !members[parent] {
				orphan = true
			}
		}
		if orphan {
			orphans++
		}
	}
	if edges < 3000 || nested < 3000 || linked < 50 || enclosed < 50 || orphans < 50 || left < 1000 {
		t.Fatalf("%d edges, %d nested components, %d links, %d workspaces with an enclosed member, %d lockfiles with an unlisted parent, %d keys left out by a selection: the draw does not exercise the walk",
			edges, nested, linked, enclosed, orphans, left)
	}
}

// The walk leaves workspace links out because a link is a key at the top of the tree and nowhere else: a name that
// reaches a link names no entry either way. That holds while the parser refuses every other link.
func TestLockGraphRestsOnLinksAtTheTopOnly(t *testing.T) {
	for _, key := range []string{"node_modules/a/node_modules/alpha", "packages/alpha/node_modules/alpha"} {
		raw, err := json.Marshal(map[string]any{"lockfileVersion": 3, "packages": map[string]any{
			"":               map[string]any{"name": "root", "version": "1.0.0"},
			"packages/alpha": map[string]any{"name": "alpha", "version": "1.0.0"},
			"node_modules/a": map[string]any{"version": "1.0.0"},
			key:              map[string]any{"resolved": "packages/alpha", "link": true},
		}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseJudgedLockfileWithMembers(raw, false, map[string]bool{"packages/alpha": true}); !errors.Is(err, ErrLinkEntries) {
			t.Fatalf("a link at %s: error = %v, want ErrLinkEntries: the walk of lockGraph must then hold links too", key, err)
		}
	}
}

// Three places where a resolver that builds each candidate key in turn is easily wrong. The set and the selection
// both answer as npm does.
func TestTheSetAndTheSelectionLookANameUpAsNpmDoes(t *testing.T) {
	parse := func(t *testing.T, members map[string]bool, packages map[string]any) *judgedLock {
		t.Helper()
		if packages[""] == nil {
			packages[""] = map[string]any{"name": "root", "version": "1.0.0"}
		}
		raw, err := json.Marshal(map[string]any{"lockfileVersion": 3, "packages": packages})
		if err != nil {
			t.Fatal(err)
		}
		lock, err := parseJudgedLockfileWithMembers(raw, false, members)
		if err != nil {
			t.Fatal(err)
		}
		return lock
	}
	expectReached := func(t *testing.T, lock *judgedLock, root string, want ...string) {
		t.Helper()
		reached := slices.Sorted(maps.Keys(computeReachable(lock, Selection{SelectedRoots: []string{root}})))
		if slices.Sort(want); !slices.Equal(reached, want) {
			t.Fatalf("the selection of %q reaches %q, want %q", root, reached, want)
		}
	}
	t.Run("a name that is not one package name names nothing", func(t *testing.T) {
		lock := parse(t, nil, map[string]any{
			"":                              map[string]any{"dependencies": map[string]string{"x": "1.0.0"}},
			"node_modules/x":                map[string]any{"version": "1.0.0", "dependencies": map[string]string{"a/node_modules/b": "1.0.0", "a": "1.0.0"}},
			"node_modules/a":                map[string]any{"version": "1.0.0"},
			"node_modules/a/node_modules/b": map[string]any{"version": "1.0.0"},
		})
		out, _ := lockGraph(lock)
		if want := []setEdge{{to: "node_modules/a"}}; !reflect.DeepEqual(out["node_modules/x"], want) {
			t.Fatalf("edges = %v, want %v", out["node_modules/x"], want)
		}
		expectReached(t, lock, "", "", "node_modules/x", "node_modules/a")
	})
	t.Run("a member inside another member looks in the enclosing member's node_modules before the root's", func(t *testing.T) {
		lock := parse(t, map[string]bool{"packages/a": true, "packages/a-b": true, "packages/a/sub": true}, map[string]any{
			"packages/a":                map[string]any{"name": "a", "version": "1.0.0"},
			"packages/a-b":              map[string]any{"name": "a-b", "version": "1.0.0", "dependencies": map[string]string{"x": "1.0.0"}},
			"packages/a/sub":            map[string]any{"name": "sub", "version": "1.0.0", "dependencies": map[string]string{"x": "1.0.0"}},
			"node_modules/x":            map[string]any{"version": "1.0.0"},
			"packages/a/node_modules/x": map[string]any{"version": "2.0.0"},
			// what lives in the inner member's own node_modules goes through the inner member, then the enclosing one
			"packages/a/sub/node_modules/y": map[string]any{"version": "1.0.0", "dependencies": map[string]string{"x": "1.0.0"}},
		})
		out, _ := lockGraph(lock)
		for from, want := range map[string]string{
			"packages/a/sub":                "packages/a/node_modules/x",
			"packages/a/sub/node_modules/y": "packages/a/node_modules/x",
			"packages/a-b":                  "node_modules/x", // beside a, not inside it
		} {
			if got := out[from]; !reflect.DeepEqual(got, []setEdge{{to: want}}) {
				t.Fatalf("edges of %s = %v, want one to %s", from, got, want)
			}
		}
		expectReached(t, lock, "packages/a/sub", "packages/a/sub", "packages/a/node_modules/x")
		expectReached(t, lock, "packages/a-b", "packages/a-b", "node_modules/x")
	})
	t.Run("an entry whose parent directory is not an entry is held by nobody", func(t *testing.T) {
		lock := parse(t, nil, map[string]any{
			// node_modules/gone is not listed: Arborist makes its two children top nodes, which no name reaches
			"node_modules/gone/node_modules/x": map[string]any{"version": "1.0.0", "dependencies": map[string]string{"y": "1.0.0"}},
			"node_modules/gone/node_modules/y": map[string]any{"version": "1.0.0"},
			"node_modules/y":                   map[string]any{"version": "2.0.0"},
		})
		out, _ := lockGraph(lock)
		if want := []setEdge{{to: "node_modules/y"}}; !reflect.DeepEqual(out["node_modules/gone/node_modules/x"], want) {
			t.Fatalf("edges = %v, want %v", out["node_modules/gone/node_modules/x"], want)
		}
		expectReached(t, lock, "", "") // the root names neither
	})
}
