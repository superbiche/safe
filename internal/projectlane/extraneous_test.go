package projectlane

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Ticket 2339: the entries of the judged lockfile that nothing needs. npm's projection writes them with
// extraneous: true and a frozen installation prunes them; the verifier proves their absence from the lockfile alone.

// flaggedExtraneous reads npm's own flags from a lockfile, with no reader of the package under test.
func flaggedExtraneous(t *testing.T, raw []byte) map[string]bool {
	t.Helper()
	var doc struct {
		Packages map[string]struct {
			Extraneous bool `json:"extraneous"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for key, entry := range doc.Packages {
		if entry.Extraneous {
			out[key] = true
		}
	}
	return out
}

// The oracle: the lockfiles npm 12.2.3 wrote. The large one is an ordinary project (jest 30 beside webpack-cli) and
// holds two entries npm flagged extraneous, js-yaml 5 and what only it needs: the set the verifier computes is exactly
// npm's, on a graph of 948 entries, and it is empty where npm flagged nothing.
func TestExtraneousOracle(t *testing.T) {
	want := map[string][]string{"medium": nil, "large": {"node_modules/argparse", "node_modules/js-yaml"}}
	for _, size := range []string{"medium", "large"} {
		t.Run(size, func(t *testing.T) {
			rt := buildRealTree(t, size)
			lock, err := parseJudgedLockfile(rt.lock, false)
			if err != nil {
				t.Fatal(err)
			}
			flagged := flaggedExtraneous(t, rt.lock)
			wanted := strings.Join(want[size], " ")
			if got := keysOf(flagged); got != wanted {
				t.Fatalf("npm flagged %q, the fixture is known for %q", got, wanted)
			}
			// the computation, whatever the flags say, against npm's own marking
			if got := keysOf(unneededEntries(lock)); got != wanted {
				t.Fatalf("entries nothing needs = %q, npm flagged %q", got, wanted)
			}
			if got := keysOf(computeExtraneousSet(lock)); got != wanted {
				t.Fatalf("the verifier's set = %q, want %q", got, wanted)
			}
			if size != "large" {
				return
			}
			// the fixture's tree is a first `npm install`: npm installed both, and they are verified like any entry
			report := rt.verify(t, linuxX64Glibc)
			expectProblems(t, report, nil)
			base := report.Absent
			manifest := filepath.Join(rt.root, "node_modules", "js-yaml", "package.json")
			if err := os.WriteFile(manifest, []byte(`{"name":"js-yaml","version":"3.15.2"}`), 0o644); err != nil {
				t.Fatal(err)
			}
			expectProblems(t, rt.verify(t, linuxX64Glibc), map[string]string{"node_modules/js-yaml": TreeWrongVersion})
			// a frozen installation leaves out those two and the optional set, and nothing else: the list is npm 12.2.3's
			// own plan of it (npm ci --dry-run --json), whose lockfile keys that it does not add are the fixture
			left := readLines(t, "optionalset-large.frozen-absent.txt")
			for key := range left {
				if rt.absent[key] {
					continue
				}
				if !flagged[key] {
					t.Fatalf("npm's frozen plan leaves out %s, which it neither flagged nor left out of a first installation", key)
				}
				if err := os.RemoveAll(filepath.Join(rt.root, filepath.FromSlash(key))); err != nil {
					t.Fatal(err)
				}
			}
			frozen := rt.verify(t, linuxX64Glibc)
			expectProblems(t, frozen, nil)
			if len(left) != base+2 || frozen.Absent != len(left) || frozen.Checked != report.Checked-2 {
				t.Fatalf("absent=%d checked=%d, npm leaves out %d; want %d and %d", frozen.Absent, frozen.Checked, len(left), base+2, report.Checked-2)
			}
			// the flag is half of the proof: the same lockfile with the flag of one entry taken away requires it
			for _, key := range want[size] {
				var doc map[string]any
				if err := json.Unmarshal(rt.lock, &doc); err != nil {
					t.Fatal(err)
				}
				delete(doc["packages"].(map[string]any)[key].(map[string]any), "extraneous")
				stripped, err := json.Marshal(doc)
				if err != nil {
					t.Fatal(err)
				}
				got, err := VerifyTree(stripped, rt.root, linuxX64Glibc)
				if err != nil {
					t.Fatal(err)
				}
				expectProblems(t, got, map[string]string{key: "missing"})
			}
			// and the set is the other half: a package the graph needs, flagged by hand, is still required
			var doc map[string]any
			if err := json.Unmarshal(rt.lock, &doc); err != nil {
				t.Fatal(err)
			}
			const needed = "node_modules/sprintf-js"
			doc["packages"].(map[string]any)[needed].(map[string]any)["extraneous"] = true
			forged, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.RemoveAll(filepath.Join(rt.root, filepath.FromSlash(needed))); err != nil {
				t.Fatal(err)
			}
			got, err := VerifyTree(forged, rt.root, linuxX64Glibc)
			if err != nil {
				t.Fatal(err)
			}
			expectProblems(t, got, map[string]string{needed: "missing"})
		})
	}
}

func keysOf(set map[string]bool) string { return strings.Join(sortedStringKeys(set), " ") }

func extraEntry(extra map[string]any) map[string]any {
	return with(map[string]any{"extraneous": true}, extra)
}

func optionalPeer(name, spec string) map[string]any {
	return map[string]any{"peerDependencies": map[string]any{name: spec}, "peerDependenciesMeta": map[string]any{name: map[string]any{"optional": true}}}
}

// peerFx is the shape of the real graph. The root needs "cli" and "old". cli has an optional peer on yaml 5; old needs
// yaml 3, which npm nested under it; to settle the conflict npm placed yaml 5 at the top, where only the optional peer
// reaches it, with what only yaml 5 needs (arg). Neither is installed.
func peerFx(t *testing.T) *treeFx {
	f := newTreeFx(t)
	f.rootNeeds(map[string]any{"dependencies": map[string]any{"cli": "1.0.0", "old": "1.0.0"}})
	f.pkg("node_modules/cli", "cli", "1.0.0", optionalPeer("yaml", "^5.0.0"))
	f.pkg("node_modules/old", "old", "1.0.0", map[string]any{"dependencies": map[string]any{"yaml": "^3.0.0"}})
	f.pkg("node_modules/old/node_modules/yaml", "yaml", "3.0.0")
	f.entry("node_modules/yaml", "yaml", "5.0.0", extraEntry(map[string]any{"dependencies": map[string]any{"arg": "^3.0.0"}}))
	f.entry("node_modules/arg", "arg", "3.0.0", extraEntry(nil))
	return f
}

var bothMissing = map[string]string{"node_modules/yaml": "missing", "node_modules/arg": "missing"}

func TestExtraneousEntriesNpmDoesNotInstallAreExcused(t *testing.T) {
	f := peerFx(t)
	report := f.verify(linuxX64)
	expectProblems(t, report, nil)
	if report.Absent != 2 {
		t.Fatalf("absent = %d, want 2", report.Absent)
	}
	// the rule reads no platform and no omission: it is the lockfile's graph
	expectProblems(t, f.verify(Selection{}), nil)
}

func TestExtraneousObligations(t *testing.T) {
	t.Run("an unreachable entry that does not carry the flag is required (a stale lockfile keeps its refusal)", func(t *testing.T) {
		f := peerFx(t)
		delete(f.lock["node_modules/arg"], "extraneous")
		expectProblems(t, f.verify(linuxX64), map[string]string{"node_modules/arg": "missing"})
		g := peerFx(t)
		delete(g.lock["node_modules/yaml"], "extraneous")
		expectProblems(t, g.verify(linuxX64), map[string]string{"node_modules/yaml": "missing"})
		h := peerFx(t)
		h.lock["node_modules/yaml"]["extraneous"] = false
		expectProblems(t, h.verify(linuxX64), map[string]string{"node_modules/yaml": "missing"})
	})
	t.Run("the flag alone proves nothing: a flagged entry the project needs is required", func(t *testing.T) {
		f := peerFx(t)
		f.entry("node_modules/needed", "needed", "1.0.0", extraEntry(nil))
		f.rootMembers["dependencies"].(map[string]any)["needed"] = "1.0.0"
		expectProblems(t, f.verify(linuxX64), map[string]string{"node_modules/needed": "missing"})
	})
	for name, members := range map[string]map[string]any{
		"a plain edge":                          {"dependencies": map[string]any{"yaml": "^5.0.0"}},
		"an optional edge":                      {"optionalDependencies": map[string]any{"yaml": "^5.0.0"}},
		"a peer edge that is not optional":      {"peerDependencies": map[string]any{"yaml": "^5.0.0"}},
		"a peer whose meta says optional false": {"peerDependencies": map[string]any{"yaml": "^5.0.0"}, "peerDependenciesMeta": map[string]any{"yaml": map[string]any{"optional": false}}},
		"an optional peer that is a plain dependency too (npm reads the plain one)": with(optionalPeer("yaml", "^5.0.0"), map[string]any{"dependencies": map[string]any{"yaml": "^5.0.0"}}),
		"an optional peer that is an optional dependency too (npm reads that one)":  with(optionalPeer("yaml", "^5.0.0"), map[string]any{"optionalDependencies": map[string]any{"yaml": "^5.0.0"}}),
	} {
		t.Run("needed by a present package through "+name, func(t *testing.T) {
			f := peerFx(t)
			f.pkg("node_modules/other", "other", "1.0.0", members)
			f.rootMembers["dependencies"].(map[string]any)["other"] = "1.0.0"
			// yaml 5 is needed, and so is what it needs
			expectProblems(t, f.verify(linuxX64), bothMissing)
		})
	}
	t.Run("an optional peer of a second package changes nothing", func(t *testing.T) {
		f := peerFx(t)
		f.pkg("node_modules/other", "other", "1.0.0", optionalPeer("yaml", "^5.0.0"))
		f.rootMembers["dependencies"].(map[string]any)["other"] = "1.0.0"
		expectProblems(t, f.verify(linuxX64), nil)
	})
	for section, want := range map[string]map[string]string{
		"dependencies":         bothMissing,
		"devDependencies":      bothMissing,
		"optionalDependencies": bothMissing,
		"peerDependencies":     bothMissing,
	} {
		t.Run("needed by the root through its "+section, func(t *testing.T) {
			f := peerFx(t)
			f.rootMembers[section] = map[string]any{"yaml": "^5.0.0"}
			if section == "dependencies" {
				f.rootMembers[section] = map[string]any{"cli": "1.0.0", "old": "1.0.0", "yaml": "^5.0.0"}
			}
			expectProblems(t, f.verify(linuxX64), want)
		})
	}
	t.Run("an optional peer of the root itself is no need", func(t *testing.T) {
		f := peerFx(t)
		f.rootMembers["peerDependencies"] = map[string]any{"yaml": "^5.0.0"}
		f.rootMembers["peerDependenciesMeta"] = map[string]any{"yaml": map[string]any{"optional": true}}
		expectProblems(t, f.verify(linuxX64), nil)
	})
	t.Run("a devDependency of an installed package is no edge: only a project node has them", func(t *testing.T) {
		f := peerFx(t)
		f.lock["node_modules/cli"]["devDependencies"] = map[string]any{"yaml": "^5.0.0"}
		expectProblems(t, f.verify(linuxX64), nil)
	})
	t.Run("what an extraneous entry needs is needed when a present package needs it too", func(t *testing.T) {
		f := peerFx(t)
		f.lock["node_modules/old"]["dependencies"] = map[string]any{"yaml": "^3.0.0", "arg": "^3.0.0"}
		expectProblems(t, f.verify(linuxX64), map[string]string{"node_modules/arg": "missing"})
	})
	t.Run("an extraneous entry does not make what it names needed, however long the chain, and a cycle stays out", func(t *testing.T) {
		f := peerFx(t)
		f.lock["node_modules/arg"]["dependencies"] = map[string]any{"deep": "1.0.0", "yaml": "^5.0.0"}
		f.entry("node_modules/deep", "deep", "1.0.0", extraEntry(optionalPeer("cli", "1.0.0")))
		report := f.verify(linuxX64)
		expectProblems(t, report, nil)
		if report.Absent != 3 {
			t.Fatalf("absent = %d, want 3", report.Absent)
		}
	})
	t.Run("a package reached only through an extraneous entry is unreachable: with the flag absent, without it required", func(t *testing.T) {
		f := peerFx(t)
		f.lock["node_modules/yaml"]["dependencies"] = map[string]any{"arg": "^3.0.0", "plain": "1.0.0"}
		f.entry("node_modules/plain", "plain", "1.0.0")
		expectProblems(t, f.verify(linuxX64), map[string]string{"node_modules/plain": "missing"})
	})
	t.Run("an entry below an extraneous one that is absent goes with it", func(t *testing.T) {
		f := peerFx(t)
		f.lock["node_modules/yaml"]["dependencies"] = map[string]any{"arg": "^3.0.0", "inner": "1.0.0"}
		f.entry("node_modules/yaml/node_modules/inner", "inner", "1.0.0", extraEntry(nil))
		report := f.verify(linuxX64)
		expectProblems(t, report, nil)
		if report.Absent != 3 {
			t.Fatalf("absent = %d, want 3", report.Absent)
		}
	})
	t.Run("an extraneous entry that is present is verified like any entry", func(t *testing.T) {
		f := peerFx(t)
		f.install("node_modules/yaml", "yaml", "5.0.0")
		report := f.verify(linuxX64)
		expectProblems(t, report, nil)
		if report.Absent != 1 {
			t.Fatalf("absent = %d, want 1 (arg)", report.Absent)
		}
		g := peerFx(t)
		g.install("node_modules/yaml", "yaml", "5.0.1")
		expectProblems(t, g.verify(linuxX64), map[string]string{"node_modules/yaml": TreeWrongVersion})
		h := peerFx(t)
		h.install("node_modules/yaml", "other", "5.0.0")
		expectProblems(t, h.verify(linuxX64), map[string]string{"node_modules/yaml": TreeWrongName})
	})
	t.Run("a directory the lockfile does not name is still unexpected", func(t *testing.T) {
		f := peerFx(t)
		f.install("node_modules/stray", "stray", "1.0.0")
		if got := problemsOf(f.verify(linuxX64)); len(got) != 1 || got["node_modules/stray"] == "" {
			t.Fatalf("problems = %v, want the stray directory alone", got)
		}
	})
	t.Run("the optional set and the extraneous entries are two proofs: each excuses its own", func(t *testing.T) {
		f := peerFx(t)
		f.lock["node_modules/cli"]["optionalDependencies"] = map[string]any{"bind": "1.0.0"}
		f.entry("node_modules/bind", "bind", "1.0.0", optEntry(map[string]any{"cpu": []string{"wasm32"}, "dependencies": map[string]any{"runtime": "1.0.0"}}))
		f.entry("node_modules/runtime", "runtime", "1.0.0", optEntry(nil))
		report := f.verify(linuxX64)
		expectProblems(t, report, nil)
		if report.Absent != 4 {
			t.Fatalf("absent = %d, want 4", report.Absent)
		}
		// with no platform stated the optional set proves nothing, and the extraneous entries are still excused
		expectProblems(t, f.verify(Selection{}), map[string]string{"node_modules/bind": "missing", "node_modules/runtime": "missing"})
	})
}

func TestExtraneousInAWorkspace(t *testing.T) {
	workspace := func(t *testing.T, memberNeeds map[string]any) (*treeFx, Selection) {
		f := newTreeFx(t)
		f.lock[""] = map[string]any{"name": "root", "version": "1.0.0", "workspaces": []string{"packages/a"}}
		f.write("package.json", `{"name":"root","version":"1.0.0","workspaces":["packages/a"]}`)
		manifest, _ := json.Marshal(with(map[string]any{"name": "a", "version": "1.0.0"}, memberNeeds))
		f.lock["packages/a"] = with(map[string]any{"name": "a", "version": "1.0.0"}, memberNeeds)
		f.write("packages/a/package.json", string(manifest))
		f.lock["node_modules/a"] = map[string]any{"resolved": "packages/a", "link": true}
		f.symlink("../packages/a", "node_modules/a")
		f.entry("node_modules/yaml", "yaml", "5.0.0", extraEntry(nil))
		return f, Selection{OS: "linux", CPU: "x64", Members: []string{"packages/a"}}
	}
	t.Run("an optional peer of a member is no need", func(t *testing.T) {
		f, sel := workspace(t, optionalPeer("yaml", "^5.0.0"))
		expectProblems(t, f.verify(sel), nil)
	})
	for _, section := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"} {
		t.Run("a member is a project node: what it needs through its "+section+" is required", func(t *testing.T) {
			f, sel := workspace(t, map[string]any{section: map[string]any{"yaml": "^5.0.0"}})
			expectProblems(t, f.verify(sel), map[string]string{"node_modules/yaml": "missing"})
		})
	}
	t.Run("a workspace link is never excused by the flag: only the selection excuses a link", func(t *testing.T) {
		f, sel := workspace(t, optionalPeer("yaml", "^5.0.0"))
		f.lock["node_modules/a"]["extraneous"] = true
		expectProblems(t, f.verify(sel), nil)
		if err := os.Remove(filepath.Join(f.root, "node_modules", "a")); err != nil {
			t.Fatal(err)
		}
		expectProblems(t, f.verify(sel), map[string]string{"node_modules/a": "missing"})
	})
	t.Run("an extraneous entry under a member's own node_modules", func(t *testing.T) {
		f, sel := workspace(t, optionalPeer("yaml", "^5.0.0"))
		f.entry("packages/a/node_modules/yaml", "yaml", "5.0.0", extraEntry(nil))
		report := f.verify(sel)
		expectProblems(t, report, nil)
		if report.Absent != 2 {
			t.Fatalf("absent = %d, want 2", report.Absent)
		}
		delete(f.lock["packages/a/node_modules/yaml"], "extraneous")
		expectProblems(t, f.verify(sel), map[string]string{"packages/a/node_modules/yaml": "missing"})
	})
}

func TestExtraneousHiddenLockfile(t *testing.T) {
	// npm kept no record of what it did not install (the real hidden lockfile)
	f := peerFx(t)
	f.hiddenLockfile(nil)
	expectProblems(t, f.verify(linuxX64), nil)
	// a record of an absent entry is consistent while the set proves the absence
	g := peerFx(t)
	g.hiddenLockfile(func(p map[string]any) { p["node_modules/yaml"] = g.lock["node_modules/yaml"] })
	expectProblems(t, g.verify(linuxX64), nil)
	// and is npm recording an entry the tree does not hold when it does not
	h := peerFx(t)
	delete(h.lock["node_modules/yaml"], "extraneous")
	h.hiddenLockfile(func(p map[string]any) { p["node_modules/yaml"] = h.lock["node_modules/yaml"] })
	expectProblems(t, h.verify(linuxX64), map[string]string{"node_modules/yaml": "hidden_lockfile_inconsistent+missing"})
}

func TestExtraneousFlagIsReadAsWritten(t *testing.T) {
	for name, value := range map[string]string{
		"a null":            `"extraneous":null`,
		"a string":          `"extraneous":"true"`,
		"a number":          `"extraneous":1`,
		"a second spelling": `"Extraneous":true`,
	} {
		raw := []byte(`{"lockfileVersion":3,"packages":{"":{"name":"root","version":"1.0.0"},"node_modules/x":{"version":"1.0.0",` + value + `}}}`)
		if _, err := parseJudgedLockfile(raw, false); err == nil {
			t.Fatalf("%s: the lockfile was read", name)
		}
		if _, err := VerifyTree(raw, t.TempDir(), linuxX64); err == nil {
			t.Fatalf("%s: the tree was verified", name)
		}
	}
}

func TestExtraneousSetIsComputedOnlyForALockfileThatCarriesTheFlag(t *testing.T) {
	f := peerFx(t)
	lock, err := parseJudgedLockfile(f.lockBytes(), false)
	if err != nil {
		t.Fatal(err)
	}
	set := computeExtraneousSet(lock)
	if len(set) != 2 || !set["node_modules/yaml"] || !set["node_modules/arg"] {
		t.Fatalf("set = %v, want the two entries nothing needs", set)
	}
	delete(f.lock["node_modules/yaml"], "extraneous")
	delete(f.lock["node_modules/arg"], "extraneous")
	lock, err = parseJudgedLockfile(f.lockBytes(), false)
	if err != nil {
		t.Fatal(err)
	}
	if set := computeExtraneousSet(lock); set != nil {
		t.Fatalf("set = %v, want none computed: no entry carries the flag", set)
	}
}

// A lockfile is input: 100 000 entries in one chain, every one flagged, cost one walk of the graph.
func TestExtraneousCostAChainOfFlaggedEntries(t *testing.T) {
	packages := map[string]any{}
	name := func(i int) string { return fmt.Sprintf("link%05d", i) }
	for i := 0; i < costEntries; i++ {
		var members map[string]any
		if i < costEntries-1 {
			members = map[string]any{"dependencies": map[string]any{name(i + 1): "1.0.0"}}
		}
		packages["node_modules/"+name(i)] = with(map[string]any{"name": name(i), "version": "1.0.0", "extraneous": true}, members)
	}
	set := func(root map[string]any) map[string]bool {
		packages[""] = with(map[string]any{"name": "root", "version": "1.0.0"}, root)
		raw, err := json.Marshal(map[string]any{"lockfileVersion": 3, "packages": packages})
		if err != nil {
			t.Fatal(err)
		}
		lock, err := parseJudgedLockfile(raw, false)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan map[string]bool, 1)
		go func() { done <- computeExtraneousSet(lock) }()
		select {
		case got := <-done:
			return got
		case <-time.After(costDeadline):
			t.Fatalf("the extraneous entries of %d were not computed in %s", costEntries, costDeadline)
			return nil
		}
	}
	// only an optional peer of the root reaches the head: nothing is needed
	if got := set(optionalPeer(name(0), "1.0.0")); len(got) != costEntries {
		t.Fatalf("the set has %d members, want every one of the %d entries", len(got), costEntries)
	}
	// the root needs the head: the whole chain is needed, whatever its flags say
	if got := set(map[string]any{"dependencies": map[string]any{name(0): "1.0.0"}}); len(got) != 0 {
		t.Fatalf("the set has %d members, want none", len(got))
	}
	// the root needs the middle: the first half is still what nothing needs
	if got := set(map[string]any{"dependencies": map[string]any{name(costEntries / 2): "1.0.0"}}); len(got) != costEntries/2 || !got["node_modules/"+name(0)] || got["node_modules/"+name(costEntries/2)] {
		t.Fatalf("the set has %d members, want the %d entries above the one the root needs", len(got), costEntries/2)
	}
}
