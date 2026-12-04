package projectlane

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"reflect"
	"sort"
	"testing"
)

// The graph of the optional set resolves every edge in one walk of the lockfile's directories (lockGraph). These tests
// hold it to the resolver that answers one name at a time by walking up from the key (resolveLockDep), which the
// workspace selection uses: same edges on the real lockfiles, on a workspace, and on lockfiles drawn at random.

// referenceGraph builds the graph the slow way: one resolveLockDep per edge.
func referenceGraph(lock *judgedLock) (out, in map[string][]setEdge) {
	out, in = map[string][]setEdge{}, map[string][]setEdge{}
	add := func(from string, e *lockEntry, project bool) {
		names := lockEdges(e, project)
		sorted := make([]string, 0, len(names))
		for name := range names {
			sorted = append(sorted, name)
		}
		sort.Strings(sorted)
		for _, name := range sorted {
			hit := resolveLockDep(lock, from, name)
			if _, isEntry := lock.entries[hit]; !isEntry {
				continue
			}
			out[from] = append(out[from], setEdge{to: hit, optional: names[name]})
			in[hit] = append(in[hit], setEdge{to: from, optional: names[name]})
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

func expectSameGraph(t *testing.T, what string, lock *judgedLock) int {
	t.Helper()
	out, in := lockGraph(lock)
	wantOut, wantIn := referenceGraph(lock)
	if !reflect.DeepEqual(out, wantOut) {
		for from, want := range wantOut {
			if !reflect.DeepEqual(out[from], want) {
				t.Fatalf("%s: edges of %q = %v, want %v", what, from, out[from], want)
			}
		}
		for from, got := range out {
			if _, known := wantOut[from]; !known {
				t.Fatalf("%s: edges of %q = %v, want none", what, from, got)
			}
		}
	}
	if !reflect.DeepEqual(sortedEdges(in), sortedEdges(wantIn)) {
		t.Fatalf("%s: the edges read backwards differ", what)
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
		if edges := expectSameGraph(t, size, lock); edges < len(lock.paths) {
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
	expectSameGraph(t, "workspace", lock)
	out, _ := lockGraph(lock)
	want := []setEdge{
		{to: "node_modules/root-only", optional: true},
		{to: "packages/beta/node_modules/shared"},
	}
	if !reflect.DeepEqual(out["packages/beta"], want) {
		t.Fatalf("edges of the member = %v, want %v: its own node_modules first, then the top, and no edge for a name a link holds", out["packages/beta"], want)
	}
}

// Lockfiles drawn at random from few names, so that the same name is held at several depths, by a member, at the top,
// by a link, or nowhere: the nearest holder wins, whatever the order of the keys.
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
	edges, nested, linked := 0, 0, 0
	for round := 0; round < 400; round++ {
		packages := map[string]any{"": entry("root")}
		members := map[string]bool{}
		bases := []string{""}
		if rng.Intn(2) == 0 {
			members["packages/alpha"] = true
			packages["packages/alpha"] = entry("alpha")
			bases = append(bases, "packages/alpha/")
			if rng.Intn(2) == 0 {
				// the member is linked at the top under its own name, one of the drawn names
				name := pick()
				packages["packages/alpha"] = entry(name)
				packages["node_modules/"+name] = map[string]any{"resolved": "packages/alpha", "link": true}
				linked++
			}
		}
		for n := 3 + rng.Intn(25); n > 0; n-- {
			key := bases[rng.Intn(len(bases))] + "node_modules/" + pick()
			for depth := rng.Intn(4); depth > 0; depth-- {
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
		edges += expectSameGraph(t, fmt.Sprintf("round %d: %s", round, raw), lock)
	}
	if edges < 2000 || nested < 2000 || linked < 50 {
		t.Fatalf("%d edges, %d nested components, %d links: the draw does not exercise the walk", edges, nested, linked)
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

// A dependency name that is not one package name names nothing, as in npm; the one-name resolver joins it across two
// levels of the tree. This is the one stated difference between the two.
func TestLockGraphLooksANameUpAsOnePackageName(t *testing.T) {
	raw, err := json.Marshal(map[string]any{"lockfileVersion": 3, "packages": map[string]any{
		"":                              map[string]any{"name": "root", "version": "1.0.0"},
		"node_modules/x":                map[string]any{"version": "1.0.0", "dependencies": map[string]string{"a/node_modules/b": "1.0.0", "a": "1.0.0"}},
		"node_modules/a":                map[string]any{"version": "1.0.0"},
		"node_modules/a/node_modules/b": map[string]any{"version": "1.0.0"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	lock, err := parseJudgedLockfile(raw, false)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := lockGraph(lock)
	if want := []setEdge{{to: "node_modules/a"}}; !reflect.DeepEqual(out["node_modules/x"], want) {
		t.Fatalf("edges = %v, want %v", out["node_modules/x"], want)
	}
	if got := resolveLockDep(lock, "node_modules/x", "a/node_modules/b"); got != "node_modules/a/node_modules/b" {
		t.Fatalf("the one-name resolver gives %q: the stated difference is gone, say so in lockGraph's comment", got)
	}
}
