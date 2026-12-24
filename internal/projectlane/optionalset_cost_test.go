package projectlane

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// A lockfile is input: its shape must not decide how long the verifier runs. The first two shapes below have 100 000
// entries and take a number of steps quadratic in that count when the optional set is computed one seed at a time, or
// by whole passes until nothing leaves: minutes, against a fraction of a second. The third is small (300 KB) and takes
// minutes when each edge is resolved by walking up the key that names it. The deadline is far from both sides, so a
// loaded machine does not fail it and such a computation does. The sets are asserted too: the rule, on large shapes.

const (
	costEntries  = 100000
	costDeadline = 30 * time.Second
)

func costSet(t *testing.T, root map[string]any, packages map[string]any) map[string]bool {
	t.Helper()
	return costSetOf(t, costEntries, root, packages)
}

func costSetOf(t *testing.T, entries int, root map[string]any, packages map[string]any) map[string]bool {
	t.Helper()
	packages[""] = with(map[string]any{"name": "root", "version": "1.0.0"}, root)
	raw, err := json.Marshal(map[string]any{"lockfileVersion": 3, "packages": packages})
	if err != nil {
		t.Fatal(err)
	}
	lock, err := parseJudgedLockfile(raw, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(lock.entries) != entries {
		t.Fatalf("the shape has %d entries, want %d", len(lock.entries), entries)
	}
	done := make(chan map[string]bool, 1)
	go func() { done <- computeOptionalSet(lock, linuxX64Glibc) }()
	select {
	case set := <-done:
		return set
	case <-time.After(costDeadline):
		t.Fatalf("the optional set of %d entries was not computed in %s", entries, costDeadline)
		return nil
	}
}

func costEntry(name string, members map[string]any) map[string]any {
	return with(map[string]any{"name": name, "version": "1.0.0", "optional": true}, members)
}

// Half the entries are seeds under one chain of the other half: the upward part of every seed is the whole chain.
func TestOptionalSetCostManySeedsUnderOneChain(t *testing.T) {
	half := costEntries / 2
	packages := map[string]any{}
	seeds := map[string]any{}
	for i := 0; i < half; i++ {
		name := fmt.Sprintf("seed%05d", i)
		seeds[name] = "1.0.0"
		packages["node_modules/"+name] = costEntry(name, map[string]any{"cpu": []string{"wasm32"}})
	}
	for i := 0; i < half; i++ {
		name := fmt.Sprintf("link%05d", i)
		needs := map[string]any{fmt.Sprintf("link%05d", i+1): "1.0.0"}
		if i == half-1 {
			needs = seeds
		}
		packages["node_modules/"+name] = costEntry(name, map[string]any{"dependencies": needs})
	}
	// the root reaches the chain through an optional edge only: no project node needs a seed
	set := costSet(t, map[string]any{"optionalDependencies": map[string]any{"link00000": "1.0.0"}}, packages)
	if len(set) != costEntries {
		t.Fatalf("the set has %d members, want every one of the %d entries", len(set), costEntries)
	}

	// the same shape with a plain edge from the root: every seed is needed by the project, and the set is empty
	set = costSet(t, map[string]any{"dependencies": map[string]any{"link00000": "1.0.0"}}, packages)
	if len(set) != 0 {
		t.Fatalf("the set has %d members, want none: the root needs every seed", len(set))
	}
}

// One seed above a chain of every other entry, whose head the root needs too: the head leaves the set, then the next
// entry, to the end. The entries are named so that a pass in the order of the keys meets the head last.
func TestOptionalSetCostAChainLeavesOneEntryAtATime(t *testing.T) {
	chain := costEntries - 1
	name := func(i int) string { return fmt.Sprintf("link%05d", chain-1-i) }
	packages := map[string]any{
		"node_modules/bind": costEntry("bind", map[string]any{"cpu": []string{"wasm32"}, "dependencies": map[string]any{name(0): "1.0.0"}}),
	}
	for i := 0; i < chain; i++ {
		var members map[string]any
		if i < chain-1 {
			members = map[string]any{"dependencies": map[string]any{name(i + 1): "1.0.0"}}
		}
		packages["node_modules/"+name(i)] = costEntry(name(i), members)
	}
	root := map[string]any{"optionalDependencies": map[string]any{"bind": "1.0.0"}, "dependencies": map[string]any{name(0): "1.0.0"}}
	set := costSet(t, root, packages)
	if len(set) != 1 || !set["node_modules/bind"] {
		t.Fatalf("the set has %d members, want the seed alone: the root needs the head of the chain, and each entry the next", len(set))
	}

	// without the root's own need of the head, the whole chain is what only the seed needed
	delete(root, "dependencies")
	set = costSet(t, root, packages)
	if len(set) != costEntries {
		t.Fatalf("the set has %d members, want every one of the %d entries", len(set), costEntries)
	}
}

// One key nested 5 000 levels deep whose entry names 20 000 dependencies: half are held at the top, half nowhere. A
// resolver that walks up from the key for each name builds 5 000 candidate keys of up to 75 KB for every one of them.
func TestOptionalSetCostOneDeepKeyWithManyNames(t *testing.T) {
	const depth, names = 5000, 20000
	deep := strings.TrimSuffix(strings.Repeat("node_modules/a/", depth), "/")
	needs := map[string]any{}
	packages := map[string]any{}
	for i := 0; i < names; i++ {
		name := fmt.Sprintf("held%05d", i)
		if i%2 == 1 {
			name = fmt.Sprintf("lost%05d", i)
		} else {
			packages["node_modules/"+name] = costEntry(name, nil)
		}
		needs[name] = "1.0.0"
	}
	// the deep entry is the seed: nothing needs it, and it is the only one to need the entries held at the top
	packages[deep] = costEntry("a", map[string]any{"cpu": []string{"wasm32"}, "dependencies": needs})
	set := costSetOf(t, names/2+1, nil, packages)
	if len(set) != names/2+1 || !set[deep] || !set["node_modules/held00000"] {
		t.Fatalf("the set has %d members, want the seed and the %d entries only it needs", len(set), names/2)
	}

	// the root needs one of them: that one is required, the others are still what only the seed needed
	set = costSetOf(t, names/2+1, map[string]any{"dependencies": map[string]any{"held00000": "1.0.0"}}, packages)
	if len(set) != names/2 || set["node_modules/held00000"] {
		t.Fatalf("the set has %d members, want %d: the root needs one", len(set), names/2)
	}
}

// The same for a workspace selection, which follows only what the selected
// root reaches: an entry at each of 1 000 levels, and the deepest names 40 000
// packages that are nowhere.
func TestSelectionCostOneDeepChainWithManyNames(t *testing.T) {
	const depth, names = 1000, 40000
	packages := map[string]any{"": map[string]any{"name": "root", "version": "1.0.0", "dependencies": map[string]any{"a": "1.0.0"}}}
	key := "node_modules/a"
	for level := 1; level < depth; level++ {
		packages[key] = map[string]any{"version": "1.0.0", "dependencies": map[string]any{"a": "1.0.0"}}
		key += "/node_modules/a"
	}
	needs := map[string]any{}
	for i := 0; i < names; i++ {
		needs[fmt.Sprintf("lost%05d", i)] = "1.0.0"
	}
	packages[key] = map[string]any{"version": "1.0.0", "dependencies": needs}
	raw, err := json.Marshal(map[string]any{"lockfileVersion": 3, "packages": packages})
	if err != nil {
		t.Fatal(err)
	}
	lock, err := parseJudgedLockfile(raw, false)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan map[string]bool, 1)
	go func() { done <- computeReachable(lock, Selection{SelectedRoots: []string{""}}) }()
	select {
	case reached := <-done:
		if len(reached) != depth+1 || !reached[key] {
			t.Fatalf("the selection reaches %d keys, want the root and the %d entries of the chain", len(reached), depth)
		}
	case <-time.After(costDeadline):
		t.Fatalf("the selection was not computed in %s", costDeadline)
	}
}
