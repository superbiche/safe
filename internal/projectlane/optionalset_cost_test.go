package projectlane

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

// A lockfile is input: its shape must not decide how long the verifier runs. Each shape below has 100 000 entries and
// takes a number of steps quadratic in that count when the optional set is computed one seed at a time, or by whole
// passes until nothing leaves: minutes, against a fraction of a second. The deadline is far from both, so a loaded
// machine does not fail it and a quadratic computation does. The sets are asserted too: the rule, on large shapes.

const (
	costEntries  = 100000
	costDeadline = 30 * time.Second
)

func costSet(t *testing.T, root map[string]any, packages map[string]any) map[string]bool {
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
	if len(lock.entries) != costEntries {
		t.Fatalf("the shape has %d entries, want %d", len(lock.entries), costEntries)
	}
	done := make(chan map[string]bool, 1)
	go func() { done <- computeOptionalSet(lock, linuxX64Glibc) }()
	select {
	case set := <-done:
		return set
	case <-time.After(costDeadline):
		t.Fatalf("the optional set of %d entries was not computed in %s", costEntries, costDeadline)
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
