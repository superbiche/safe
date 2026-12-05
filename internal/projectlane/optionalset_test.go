package projectlane

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

var linuxX64Glibc = Selection{OS: "linux", CPU: "x64", Libc: "glibc"}

func readGz(t *testing.T, name string) []byte {
	t.Helper()
	file, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	zr, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func readLines(t *testing.T, name string) map[string]bool {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line != "" {
			out[line] = true
		}
	}
	return out
}

// realTree is the tree npm built for a real lockfile: every key but the absent ones is a directory with a manifest.
type realTree struct {
	root      string
	lock      []byte
	keys      []string // every installed key, sorted
	absent    map[string]bool
	hidden    []byte
	allKeys   []string
	versionOf map[string]string
}

func buildRealTree(t *testing.T, size string) *realTree {
	t.Helper()
	rt := &realTree{root: t.TempDir(), lock: readGz(t, "optionalset-"+size+".package-lock.json.gz"), absent: readLines(t, "optionalset-"+size+".absent.txt"), hidden: readGz(t, "optionalset-"+size+".hidden-lockfile.json.gz"), versionOf: map[string]string{}}
	var doc struct {
		Packages map[string]struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(rt.lock, &doc); err != nil {
		t.Fatal(err)
	}
	for key, e := range doc.Packages {
		if key == "" {
			continue
		}
		rt.allKeys = append(rt.allKeys, key)
		if rt.absent[key] {
			continue
		}
		name := e.Name
		if name == "" {
			name = packageNameOfPath(key)
		}
		dir := filepath.Join(rt.root, filepath.FromSlash(key))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		manifest, _ := json.Marshal(map[string]string{"name": name, "version": e.Version})
		if err := os.WriteFile(filepath.Join(dir, "package.json"), manifest, 0o644); err != nil {
			t.Fatal(err)
		}
		rt.keys = append(rt.keys, key)
	}
	sort.Strings(rt.keys)
	sort.Strings(rt.allKeys)
	for key := range rt.absent {
		if _, ok := doc.Packages[key]; !ok {
			t.Fatalf("absent list names %q, which the lockfile lacks", key)
		}
	}
	return rt
}

func (rt *realTree) writeHidden(t *testing.T) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(rt.root, "node_modules", ".package-lock.json"), rt.hidden, 0o644); err != nil {
		t.Fatal(err)
	}
}

func (rt *realTree) verify(t *testing.T, sel Selection) TreeReport {
	t.Helper()
	report, err := VerifyTree(rt.lock, rt.root, sel)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

// The oracle: the two lockfiles npm 12.2.3 wrote on linux x64 glibc and the keys npm left out of the tree.
func TestVerifyTreeOptionalSetOracle(t *testing.T) {
	for _, size := range []string{"medium", "large"} {
		t.Run(size, func(t *testing.T) {
			rt := buildRealTree(t, size)
			// the converse is run without npm's record: a removed directory is then only the tree's own absence
			report := rt.verify(t, linuxX64Glibc)
			expectProblems(t, report, nil)
			if report.Absent != len(rt.absent) || report.Checked != len(rt.keys) {
				t.Fatalf("absent=%d (want %d) checked=%d (want %d)", report.Absent, len(rt.absent), report.Checked, len(rt.keys))
			}
			t.Logf("%s: %d lockfile keys, %d absent excused, %d checked", size, len(rt.allKeys), report.Absent, report.Checked)

			// npm's own hidden lockfile of that tree: it holds none of the absent entries (the second kind of the hidden path)
			rt.writeHidden(t)
			withHidden := rt.verify(t, linuxX64Glibc)
			expectProblems(t, withHidden, nil)
			if err := os.Remove(filepath.Join(rt.root, "node_modules", ".package-lock.json")); err != nil {
				t.Fatal(err)
			}

			// the converse: every directory npm installed, removed alone, is missing. All but the entries npm itself flags
			// extraneous (ticket 2339): this tree holds them because it is a first `npm install`, and a frozen installation
			// of the same lockfile does not install them, so their absence is no difference (TestExtraneousOracle).
			flagged := flaggedExtraneous(t, rt.lock)
			held := t.TempDir()
			excused := 0
			for _, key := range rt.keys {
				from := filepath.Join(rt.root, filepath.FromSlash(key))
				to := filepath.Join(held, "held")
				if err := os.Rename(from, to); err != nil {
					t.Fatal(err)
				}
				got := problemsOf(rt.verify(t, linuxX64Glibc))
				if err := os.Rename(to, from); err != nil {
					t.Fatal(err)
				}
				if flagged[key] {
					excused++
					if len(got) != 0 {
						t.Fatalf("removing %s, which npm flags extraneous: problems = %v, want none", key, got)
					}
					continue
				}
				if got[key] != "missing" {
					t.Fatalf("removing %s: problems = %v, want %s missing", key, got, key)
				}
			}
			if excused != len(flagged) {
				t.Fatalf("%d flagged entries were in the tree, the lockfile flags %d", excused, len(flagged))
			}
			t.Logf("%s: converse over %d installed keys, %d of them extraneous", size, len(rt.keys), excused)

			// the platform unstated: with no cpu the wasm32 bindings are no seed, so the family is missing again. With no os
			// the cpu constraint (wasm32) alone still excludes them, so the set stands (the brief's "no os" does not hold).
			noCPUSel := Selection{OS: "linux", Libc: "glibc"}
			noCPU := problemsOf(rt.verify(t, noCPUSel))
			lock, err := parseJudgedLockfile(rt.lock, false)
			if err != nil {
				t.Fatal(err)
			}
			proofOnlyBySet := 0
			for key := range rt.absent {
				if lock.entries[key].deselected(noCPUSel) {
					continue
				}
				proofOnlyBySet++
				if noCPU[key] != "missing" {
					t.Fatalf("no cpu: %s = %q, want missing", key, noCPU[key])
				}
			}
			if proofOnlyBySet < 6 || len(noCPU) != proofOnlyBySet {
				t.Fatalf("no cpu: %d entries rest on the set, %d problems", proofOnlyBySet, len(noCPU))
			}
			t.Logf("%s: with no cpu stated, %d members are missing again", size, proofOnlyBySet)
			noOS := problemsOf(rt.verify(t, Selection{CPU: "x64", Libc: "glibc"}))
			// (in the large tree @emnapi/runtime is also needed by the sharp webcontainers seed, so it is no case for this check)
			for _, key := range []string{"node_modules/@rolldown/binding-wasm32-wasi"} {
				if noOS[key] != "" {
					t.Fatalf("no os: %s = %q, the cpu clause alone proves the seed", key, noOS[key])
				}
			}
			if size == "medium" && noOS["node_modules/@emnapi/runtime"] != "" {
				t.Fatalf("no os: the medium family rests on the cpu clause: %v", noOS)
			}
			// a seed that rests on its os (the sharp webcontainers binding) is none with no os: what only it needed is missing
			for key := range noOS {
				if !rt.absent[key] {
					t.Fatalf("no os: %s is a problem and npm installed it", key)
				}
			}
			// every key is judged exactly: with no platform at all, the family is the only thing the tree lacks beyond the
			// entries npm's own fields excuse
			if got := problemsOf(rt.verify(t, Selection{})); got["node_modules/@emnapi/core"] != "missing" {
				t.Fatalf("no platform stated: %v", got)
			}
		})
	}
}

// A seed's set on the real lockfiles, with the member list as npm's own seed-by-seed marking left it.
func TestOptionalSetOfTheRealLockfilesIsWhatNpmLeftOut(t *testing.T) {
	for _, size := range []string{"medium", "large"} {
		rt := buildRealTree(t, size)
		lock, err := parseJudgedLockfile(rt.lock, false)
		if err != nil {
			t.Fatal(err)
		}
		set := computeOptionalSet(lock, linuxX64Glibc)
		for key := range set {
			if !rt.absent[key] {
				t.Fatalf("%s: %s is in the set and npm installed it", size, key)
			}
		}
		for key := range rt.absent {
			if !lock.entries[key].deselected(linuxX64Glibc) && !set[key] {
				t.Fatalf("%s: %s is absent, not deselected by itself, and not in the set", size, key)
			}
		}
	}
}

func optEntry(extra map[string]any) map[string]any {
	return with(map[string]any{"optional": true}, extra)
}

// wasmFx is the small family: root needs "host"; host has the optional binding "bind" (cpu wasm32, excluded);
// "bind" needs "runtime" (no platform field, optional: true).
func wasmFx(t *testing.T) *treeFx {
	f := newTreeFx(t)
	f.pkg("node_modules/host", "host", "1.0.0", map[string]any{"optionalDependencies": map[string]any{"bind": "1.0.0"}})
	f.entry("node_modules/bind", "bind", "1.0.0", optEntry(map[string]any{"cpu": []string{"wasm32"}, "dependencies": map[string]any{"runtime": "1.0.0"}}))
	f.entry("node_modules/runtime", "runtime", "1.0.0", optEntry(nil))
	return f
}

func (f *treeFx) rootNeeds(deps map[string]any) {
	f.rootMembers = deps
}

func TestOptionalSetExcusesWhatOnlyTheSeedNeeded(t *testing.T) {
	f := wasmFx(t)
	report := f.verify(linuxX64)
	expectProblems(t, report, nil)
	if report.Absent != 2 {
		t.Fatalf("absent = %d, want 2", report.Absent)
	}
	// the platform unstated: no seed
	expectProblems(t, f.verify(Selection{}), map[string]string{"node_modules/bind": "missing", "node_modules/runtime": "missing"})
	// a platform that does not exclude: the binding is required, and so is what it needs
	expectProblems(t, f.verify(Selection{OS: "linux", CPU: "wasm32"}), map[string]string{"node_modules/bind": "missing", "node_modules/runtime": "missing"})
}

func TestOptionalSetObligations(t *testing.T) {
	linux := linuxX64
	t.Run("a member not flagged optional is required", func(t *testing.T) {
		f := wasmFx(t)
		delete(f.lock["node_modules/runtime"], "optional")
		expectProblems(t, f.verify(linux), map[string]string{"node_modules/runtime": "missing"})
	})
	t.Run("a member needed by a package outside the set, through a plain edge", func(t *testing.T) {
		f := wasmFx(t)
		f.pkg("node_modules/other", "other", "1.0.0", map[string]any{"dependencies": map[string]any{"runtime": "1.0.0"}})
		expectProblems(t, f.verify(linux), map[string]string{"node_modules/runtime": "missing"})
	})
	t.Run("a member needed by a package outside the set, through an optional edge", func(t *testing.T) {
		f := wasmFx(t)
		f.pkg("node_modules/other", "other", "1.0.0", map[string]any{"optionalDependencies": map[string]any{"runtime": "1.0.0"}})
		expectProblems(t, f.verify(linux), map[string]string{"node_modules/runtime": "missing"})
	})
	t.Run("a member needed by a package outside the set, through a peer edge", func(t *testing.T) {
		f := wasmFx(t)
		f.pkg("node_modules/other", "other", "1.0.0", map[string]any{"peerDependencies": map[string]any{"runtime": "1.0.0"}})
		expectProblems(t, f.verify(linux), map[string]string{"node_modules/runtime": "missing"})
	})
	t.Run("a member needed by an optional peer outside the set", func(t *testing.T) {
		f := wasmFx(t)
		f.pkg("node_modules/other", "other", "1.0.0", map[string]any{"peerDependencies": map[string]any{"runtime": "1.0.0"}, "peerDependenciesMeta": map[string]any{"runtime": map[string]any{"optional": true}}})
		expectProblems(t, f.verify(linux), map[string]string{"node_modules/runtime": "missing"})
	})
	t.Run("a member needed by the project root", func(t *testing.T) {
		f := wasmFx(t)
		f.rootNeeds(map[string]any{"dependencies": map[string]any{"runtime": "1.0.0"}})
		expectProblems(t, f.verify(linux), map[string]string{"node_modules/runtime": "missing"})
	})
	t.Run("a member needed by a root devDependency", func(t *testing.T) {
		f := wasmFx(t)
		f.rootNeeds(map[string]any{"devDependencies": map[string]any{"runtime": "1.0.0"}})
		expectProblems(t, f.verify(linux), map[string]string{"node_modules/runtime": "missing"})
	})
	t.Run("a seed whose upward part reaches the root proves nothing beyond itself", func(t *testing.T) {
		f := wasmFx(t)
		f.rootNeeds(map[string]any{"dependencies": map[string]any{"bind": "1.0.0"}})
		report := f.verify(linux)
		expectProblems(t, report, map[string]string{"node_modules/runtime": "missing"})
		if report.Absent != 1 { // the seed itself, by its own fields
			t.Fatalf("absent = %d, want 1", report.Absent)
		}
	})
	t.Run("a seed the root needs through other packages proves nothing beyond itself", func(t *testing.T) {
		f := newTreeFx(t)
		f.rootNeeds(map[string]any{"dependencies": map[string]any{"host": "1.0.0"}})
		f.pkg("node_modules/host", "host", "1.0.0", map[string]any{"dependencies": map[string]any{"mid": "1.0.0"}})
		f.pkg("node_modules/mid", "mid", "1.0.0", map[string]any{"dependencies": map[string]any{"bind": "1.0.0"}})
		f.entry("node_modules/bind", "bind", "1.0.0", optEntry(map[string]any{"cpu": []string{"wasm32"}, "dependencies": map[string]any{"runtime": "1.0.0"}}))
		f.entry("node_modules/runtime", "runtime", "1.0.0", optEntry(nil))
		report := f.verify(linux)
		expectProblems(t, report, map[string]string{"node_modules/runtime": "missing"})
		if report.Absent != 1 { // the seed itself, by its own fields
			t.Fatalf("absent = %d, want 1", report.Absent)
		}
	})
	t.Run("what a member that leaves the set needed leaves with it, in both orders of the keys", func(t *testing.T) {
		for _, names := range [][2]string{{"first", "second"}, {"second", "first"}} {
			head, tail := names[0], names[1]
			f := newTreeFx(t)
			f.pkg("node_modules/host", "host", "1.0.0", map[string]any{"optionalDependencies": map[string]any{"bind": "1.0.0"}})
			f.entry("node_modules/bind", "bind", "1.0.0", optEntry(map[string]any{"cpu": []string{"wasm32"}, "dependencies": map[string]any{head: "1.0.0"}}))
			f.entry("node_modules/"+head, head, "1.0.0", optEntry(map[string]any{"dependencies": map[string]any{tail: "1.0.0"}}))
			f.entry("node_modules/"+tail, tail, "1.0.0", optEntry(nil))
			// a present package outside the set needs the head: the head is required, and so is what the head needs
			f.pkg("node_modules/other", "other", "1.0.0", map[string]any{"dependencies": map[string]any{head: "1.0.0"}})
			expectProblems(t, f.verify(linux), map[string]string{"node_modules/" + head: "missing", "node_modules/" + tail: "missing"})
		}
	})
	t.Run("a non-optional dependent above the seed joins the set", func(t *testing.T) {
		f := newTreeFx(t)
		f.pkg("node_modules/host", "host", "1.0.0", map[string]any{"optionalDependencies": map[string]any{"mid": "1.0.0"}})
		f.entry("node_modules/mid", "mid", "1.0.0", optEntry(map[string]any{"dependencies": map[string]any{"bind": "1.0.0"}}))
		f.entry("node_modules/bind", "bind", "1.0.0", optEntry(map[string]any{"cpu": []string{"wasm32"}}))
		expectProblems(t, f.verify(linux), nil)
		if got := f.verify(linux).Absent; got != 2 {
			t.Fatalf("absent = %d, want 2", got)
		}
	})
	t.Run("an optional edge above the seed does not", func(t *testing.T) {
		f := newTreeFx(t)
		f.pkg("node_modules/host", "host", "1.0.0", map[string]any{"optionalDependencies": map[string]any{"mid": "1.0.0"}})
		f.entry("node_modules/mid", "mid", "1.0.0", optEntry(map[string]any{"optionalDependencies": map[string]any{"bind": "1.0.0"}}))
		f.entry("node_modules/bind", "bind", "1.0.0", optEntry(map[string]any{"cpu": []string{"wasm32"}}))
		expectProblems(t, f.verify(linux), map[string]string{"node_modules/mid": "missing"})
	})
	t.Run("a cycle inside a set stays in it", func(t *testing.T) {
		f := wasmFx(t)
		f.entry("node_modules/runtime", "runtime", "1.0.0", optEntry(map[string]any{"dependencies": map[string]any{"loop": "1.0.0"}}))
		f.entry("node_modules/loop", "loop", "1.0.0", optEntry(map[string]any{"dependencies": map[string]any{"runtime": "1.0.0"}}))
		report := f.verify(linux)
		expectProblems(t, report, nil)
		if report.Absent != 3 {
			t.Fatalf("absent = %d, want 3", report.Absent)
		}
	})
	t.Run("a cycle reached from outside the set is not in it", func(t *testing.T) {
		f := wasmFx(t)
		f.entry("node_modules/runtime", "runtime", "1.0.0", optEntry(map[string]any{"dependencies": map[string]any{"loop": "1.0.0"}}))
		f.entry("node_modules/loop", "loop", "1.0.0", optEntry(map[string]any{"dependencies": map[string]any{"runtime": "1.0.0"}}))
		f.pkg("node_modules/other", "other", "1.0.0", map[string]any{"dependencies": map[string]any{"loop": "1.0.0"}})
		expectProblems(t, f.verify(linux), map[string]string{"node_modules/runtime": "missing", "node_modules/loop": "missing"})
	})
	t.Run("two seeds sharing a dependency, in both orders", func(t *testing.T) {
		for _, names := range [][2]string{{"a-bind", "z-bind"}, {"z-bind", "a-bind"}} {
			f := newTreeFx(t)
			f.pkg("node_modules/host", "host", "1.0.0", map[string]any{"optionalDependencies": map[string]any{names[0]: "1.0.0", names[1]: "1.0.0"}})
			for _, n := range names {
				f.entry("node_modules/"+n, n, "1.0.0", optEntry(map[string]any{"cpu": []string{"wasm32"}, "dependencies": map[string]any{"shared": "1.0.0"}}))
			}
			f.entry("node_modules/shared", "shared", "1.0.0", optEntry(nil))
			report := f.verify(linux)
			expectProblems(t, report, nil)
			if report.Absent != 3 {
				t.Fatalf("absent = %d, want 3", report.Absent)
			}
			// one seed present for this platform (not excluded) keeps the shared dependency required
			g := newTreeFx(t)
			g.pkg("node_modules/host", "host", "1.0.0", map[string]any{"optionalDependencies": map[string]any{names[0]: "1.0.0", names[1]: "1.0.0"}})
			g.entry("node_modules/"+names[0], names[0], "1.0.0", optEntry(map[string]any{"cpu": []string{"wasm32"}, "dependencies": map[string]any{"shared": "1.0.0"}}))
			g.pkg("node_modules/"+names[1], names[1], "1.0.0", optEntry(map[string]any{"dependencies": map[string]any{"shared": "1.0.0"}}))
			g.entry("node_modules/shared", "shared", "1.0.0", optEntry(nil))
			expectProblems(t, g.verify(linux), map[string]string{"node_modules/shared": "missing"})
		}
	})
	t.Run("a member nested under a present package", func(t *testing.T) {
		f := wasmFx(t)
		delete(f.lock, "node_modules/runtime")
		f.entry("node_modules/bind/node_modules/runtime", "runtime", "1.0.0", optEntry(nil))
		// bind is absent: the nested entry is excused by the absent deselected ancestor and by the set
		expectProblems(t, f.verify(linux), nil)
		// nested under a package that is present and a member of nothing: missing
		g := newTreeFx(t)
		g.pkg("node_modules/host", "host", "1.0.0", map[string]any{"optionalDependencies": map[string]any{"bind": "1.0.0"}, "dependencies": map[string]any{"runtime": "1.0.0"}})
		g.entry("node_modules/bind", "bind", "1.0.0", optEntry(map[string]any{"cpu": []string{"wasm32"}}))
		g.entry("node_modules/host/node_modules/runtime", "runtime", "1.0.0", optEntry(nil))
		expectProblems(t, g.verify(linux), map[string]string{"node_modules/host/node_modules/runtime": "missing"})
		// the same, with the nested package a member of the set (only the seed needs it)
		h := newTreeFx(t)
		h.pkg("node_modules/host", "host", "1.0.0")
		h.entry("node_modules/host/node_modules/bind", "bind", "1.0.0", optEntry(map[string]any{"cpu": []string{"wasm32"}, "dependencies": map[string]any{"runtime": "1.0.0"}}))
		h.entry("node_modules/host/node_modules/runtime", "runtime", "1.0.0", optEntry(nil))
		expectProblems(t, h.verify(linux), nil)
	})
	t.Run("a present member is verified like any entry", func(t *testing.T) {
		f := wasmFx(t)
		f.install("node_modules/runtime", "runtime", "9.9.9")
		expectProblems(t, f.verify(linux), map[string]string{"node_modules/runtime": "wrong_version"})
		g := wasmFx(t)
		g.install("node_modules/runtime", "other-name", "1.0.0")
		expectProblems(t, g.verify(linux), map[string]string{"node_modules/runtime": "wrong_name"})
		h := wasmFx(t)
		h.install("node_modules/runtime", "runtime", "1.0.0")
		expectProblems(t, h.verify(linux), nil)
	})
	t.Run("the same package in dependencies and optionalDependencies: the optional type wins", func(t *testing.T) {
		f := newTreeFx(t)
		f.pkg("node_modules/host", "host", "1.0.0", map[string]any{"optionalDependencies": map[string]any{"mid": "1.0.0"}})
		f.entry("node_modules/mid", "mid", "1.0.0", optEntry(map[string]any{"cpu": []string{"wasm32"}}))
		f.pkg("node_modules/both", "both", "1.0.0", map[string]any{"dependencies": map[string]any{"runtime": "1.0.0"}, "optionalDependencies": map[string]any{"runtime": "1.0.0"}})
		f.entry("node_modules/runtime", "runtime", "1.0.0", optEntry(nil))
		// "both" reaches runtime by an optional edge only, and "mid" does not need it: runtime is no member
		expectProblems(t, f.verify(linux), map[string]string{"node_modules/runtime": "missing"})
		// the seed's own dependency, also optional for the seed: the seed's edge is then not a path upward
		g := newTreeFx(t)
		g.pkg("node_modules/host", "host", "1.0.0", map[string]any{"optionalDependencies": map[string]any{"bind": "1.0.0"}})
		g.entry("node_modules/bind", "bind", "1.0.0", optEntry(map[string]any{"cpu": []string{"wasm32"}, "dependencies": map[string]any{"runtime": "1.0.0"}, "optionalDependencies": map[string]any{"runtime": "1.0.0"}}))
		g.entry("node_modules/runtime", "runtime", "1.0.0", optEntry(nil))
		expectProblems(t, g.verify(linux), nil)
	})
	t.Run("optional beats prod above a seed: the dependent does not join the set", func(t *testing.T) {
		f := newTreeFx(t)
		f.pkg("node_modules/host", "host", "1.0.0", map[string]any{"optionalDependencies": map[string]any{"mid": "1.0.0"}})
		f.entry("node_modules/mid", "mid", "1.0.0", optEntry(map[string]any{"dependencies": map[string]any{"bind": "1.0.0"}, "optionalDependencies": map[string]any{"bind": "1.0.0"}}))
		f.entry("node_modules/bind", "bind", "1.0.0", optEntry(map[string]any{"cpu": []string{"wasm32"}}))
		expectProblems(t, f.verify(linux), map[string]string{"node_modules/mid": "missing"})
	})
	t.Run("what lives under an absent member is excused with it, optional flag or not", func(t *testing.T) {
		f := wasmFx(t)
		f.entry("node_modules/runtime/node_modules/inner", "inner", "1.0.0", nil)
		expectProblems(t, f.verify(linux), nil)
	})
	t.Run("no node_modules directory at all", func(t *testing.T) {
		f := wasmFx(t)
		if err := os.RemoveAll(filepath.Join(f.root, "node_modules")); err != nil {
			t.Fatal(err)
		}
		report := f.verify(linux)
		expectProblems(t, report, map[string]string{"node_modules/host": "missing"})
		if report.Absent != 2 {
			t.Fatalf("absent = %d, want 2", report.Absent)
		}
	})
	t.Run("an optional peer of a member keeps the target required only through a non-member", func(t *testing.T) {
		f := wasmFx(t)
		f.entry("node_modules/runtime", "runtime", "1.0.0", optEntry(map[string]any{"peerDependencies": map[string]any{"tail": "1.0.0"}, "peerDependenciesMeta": map[string]any{"tail": map[string]any{"optional": true}}}))
		f.entry("node_modules/tail", "tail", "1.0.0", optEntry(nil))
		expectProblems(t, f.verify(linux), nil) // reachable from the set through the peer edge, no dependent outside
		// the optional peer edge from outside is optional, but it is still an incoming edge from outside the set
		f.pkg("node_modules/other", "other", "1.0.0", map[string]any{"peerDependencies": map[string]any{"tail": "1.0.0"}, "peerDependenciesMeta": map[string]any{"tail": map[string]any{"optional": true}}})
		expectProblems(t, f.verify(linux), map[string]string{"node_modules/tail": "missing"})
	})
	t.Run("an upward optional peer does not pull the dependent in", func(t *testing.T) {
		f := newTreeFx(t)
		f.pkg("node_modules/host", "host", "1.0.0", map[string]any{"optionalDependencies": map[string]any{"mid": "1.0.0"}})
		f.entry("node_modules/mid", "mid", "1.0.0", optEntry(map[string]any{"peerDependencies": map[string]any{"bind": "1.0.0"}, "peerDependenciesMeta": map[string]any{"bind": map[string]any{"optional": true}}}))
		f.entry("node_modules/bind", "bind", "1.0.0", optEntry(map[string]any{"cpu": []string{"wasm32"}}))
		expectProblems(t, f.verify(linux), map[string]string{"node_modules/mid": "missing"})
	})
	t.Run("a non-optional peer above the seed joins the set", func(t *testing.T) {
		f := newTreeFx(t)
		f.pkg("node_modules/host", "host", "1.0.0", map[string]any{"optionalDependencies": map[string]any{"mid": "1.0.0"}})
		f.entry("node_modules/mid", "mid", "1.0.0", optEntry(map[string]any{"peerDependencies": map[string]any{"bind": "1.0.0"}}))
		f.entry("node_modules/bind", "bind", "1.0.0", optEntry(map[string]any{"cpu": []string{"wasm32"}}))
		expectProblems(t, f.verify(linux), nil)
	})
	t.Run("omit=optional with a set", func(t *testing.T) {
		f := wasmFx(t)
		// the platform is unstated: only the omit deselects, and the omit deselects each entry by its own flag
		expectProblems(t, f.verify(Selection{Omit: []string{"optional"}}), nil)
		g := newTreeFx(t)
		g.pkg("node_modules/host", "host", "1.0.0")
		g.entry("node_modules/bind", "bind", "1.0.0", optEntry(map[string]any{"cpu": []string{"wasm32"}}))
		g.entry("node_modules/runtime", "runtime", "1.0.0", map[string]any{}) // not flagged optional: not a member, not omitted
		g.lock["node_modules/bind"]["dependencies"] = map[string]any{"runtime": "1.0.0"}
		expectProblems(t, g.verify(Selection{OS: "linux", CPU: "x64", Omit: []string{"optional"}}), map[string]string{"node_modules/runtime": "missing"})
	})
	t.Run("omit=dev with a set", func(t *testing.T) {
		f := wasmFx(t)
		f.entry("node_modules/devtool", "devtool", "1.0.0", map[string]any{"dev": true, "dependencies": map[string]any{"runtime": "1.0.0"}})
		// a dev package that is omitted still counts as a dependent outside the set: runtime stays required
		expectProblems(t, f.verify(Selection{OS: "linux", CPU: "x64", Omit: []string{"dev"}}), map[string]string{"node_modules/runtime": "missing"})
	})
}

// A set is computed from the lockfile and the stated selection only.
func TestOptionalSetIsAFunctionOfTheLockfileAndTheSelection(t *testing.T) {
	t.Setenv("npm_config_omit", "optional")
	t.Setenv("NODE_ENV", "production")
	f := wasmFx(t)
	// the tree decides nothing: with the binding's directory there, the set still names it, and it is verified as any entry
	f.install("node_modules/runtime", "runtime", "1.0.0")
	expectProblems(t, f.verify(linuxX64), nil)
	if got := f.verify(linuxX64); got.Checked != 2 || got.Absent != 1 {
		t.Fatalf("checked=%d absent=%d", got.Checked, got.Absent)
	}
}

func TestOptionalSetHiddenLockfile(t *testing.T) {
	// npm kept no record for the absent member (the case of both real hidden lockfiles)
	f := wasmFx(t)
	f.hiddenLockfile(nil)
	expectProblems(t, f.verify(linuxX64), nil)
	// npm kept a record for an absent member (an older npm marks it ideallyInert): consistent while the set proves it
	g := wasmFx(t)
	g.hiddenLockfile(func(p map[string]any) {
		p["node_modules/runtime"] = g.lock["node_modules/runtime"]
		p["node_modules/bind"] = g.lock["node_modules/bind"]
	})
	expectProblems(t, g.verify(linuxX64), nil)
	// the same record when the set does not prove it: npm recorded an entry the tree does not hold
	h := wasmFx(t)
	delete(h.lock["node_modules/runtime"], "optional")
	h.hiddenLockfile(func(p map[string]any) { p["node_modules/runtime"] = h.lock["node_modules/runtime"] })
	expectProblems(t, h.verify(linuxX64), map[string]string{"node_modules/runtime": "hidden_lockfile_inconsistent+missing"})
}

func TestOptionalSetOnTheRealHiddenLockfileSizes(t *testing.T) {
	// a quick guard that the oracle trees are not trivial
	for _, size := range []string{"medium", "large"} {
		rt := buildRealTree(t, size)
		if len(rt.absent) < 50 || !bytes.Contains(rt.lock, []byte("@rolldown/binding-wasm32-wasi")) {
			t.Fatalf("%s: %d absent", size, len(rt.absent))
		}
	}
}

// The set under a workspace member's own node_modules, when npm created no such directory: that site of the verifier
// asks the same question as every other, and a member is a project node (what it needs is never in a set).
func TestOptionalSetUnderAnAbsentMemberNodeModules(t *testing.T) {
	f, sel := makeWorkspaceTreeFx(t, true)
	before := f.verify(sel)
	expectProblems(t, before, nil)
	f.write("packages/alpha/package.json", `{"name":"@ws/alpha","version":"1.0.0","bin":{"alpha-cli":"bin/cli.js"},"dependencies":{"shared":"1.0.0"},"optionalDependencies":{"bind":"1.0.0"}}`)
	f.lock["packages/alpha"]["optionalDependencies"] = map[string]string{"bind": "1.0.0"}
	f.entry("packages/alpha/node_modules/bind", "bind", "1.0.0", optEntry(map[string]any{"cpu": []string{"wasm32"}, "dependencies": map[string]any{"runtime": "1.0.0"}}))
	f.entry("packages/alpha/node_modules/runtime", "runtime", "1.0.0", optEntry(nil))
	report := f.verify(sel)
	expectProblems(t, report, nil)
	if report.Absent != before.Absent+2 {
		t.Fatalf("absent = %d, want %d: the binding and what only it needed", report.Absent, before.Absent+2)
	}
	// the platform unstated: no seed, and both are required
	expectProblems(t, f.verify(Selection{Members: sel.Members}), map[string]string{
		"packages/alpha/node_modules/bind": "missing", "packages/alpha/node_modules/runtime": "missing",
	})
	// the member itself needs the runtime: a project node is outside every set
	f.write("packages/alpha/package.json", `{"name":"@ws/alpha","version":"1.0.0","bin":{"alpha-cli":"bin/cli.js"},"dependencies":{"shared":"1.0.0","runtime":"1.0.0"},"optionalDependencies":{"bind":"1.0.0"}}`)
	f.lock["packages/alpha"]["dependencies"] = map[string]string{"shared": "1.0.0", "runtime": "1.0.0"}
	expectProblems(t, f.verify(sel), map[string]string{"packages/alpha/node_modules/runtime": "missing"})
}

// A member inside another member (security review, round 2, F2). npm resolves what the inner member needs through the
// node_modules of the member that encloses it before the root's: the inner member's resolve parent is that member, not
// the root. So what the inner member needs there is required, and the same name at the top is not what it needs.
func TestOptionalSetWithAMemberInsideAMember(t *testing.T) {
	nested := func(t *testing.T, needs string) (*treeFx, Selection) {
		f := newTreeFx(t)
		f.lock[""] = map[string]any{"name": "root", "version": "1.0.0", "workspaces": []string{"packages/a", "packages/a/sub"}}
		f.write("package.json", `{"name":"root","version":"1.0.0","workspaces":["packages/a","packages/a/sub"]}`)
		f.lock["packages/a"] = map[string]any{"name": "a", "version": "1.0.0"}
		f.write("packages/a/package.json", `{"name":"a","version":"1.0.0"}`)
		f.lock["packages/a/sub"] = map[string]any{"name": "sub", "version": "1.0.0", "dependencies": map[string]string{"x": needs}}
		f.write("packages/a/sub/package.json", `{"name":"sub","version":"1.0.0","dependencies":{"x":"`+needs+`"}}`)
		f.lock["node_modules/a"] = map[string]any{"resolved": "packages/a", "link": true}
		f.lock["node_modules/sub"] = map[string]any{"resolved": "packages/a/sub", "link": true}
		f.symlink("../packages/a", "node_modules/a")
		f.symlink("../packages/a/sub", "node_modules/sub")
		return f, Selection{OS: "linux", CPU: "x64", Members: []string{"packages/a", "packages/a/sub"}}
	}
	wasm := map[string]any{"cpu": []string{"wasm32"}, "dependencies": map[string]any{"x": "1.0.0"}}
	t.Run("what the inner member needs in the enclosing member's node_modules is required", func(t *testing.T) {
		f, sel := nested(t, "1.0.0")
		f.entry("packages/a/node_modules/seed", "seed", "1.0.0", optEntry(wasm))
		f.entry("packages/a/node_modules/x", "x", "1.0.0", optEntry(nil))
		report := f.verify(sel)
		expectProblems(t, report, map[string]string{"packages/a/node_modules/x": "missing"})
		if report.Absent != 1 { // the seed, by its own fields
			t.Fatalf("absent = %d, want 1", report.Absent)
		}
	})
	t.Run("the same name at the top is not what the inner member needs", func(t *testing.T) {
		f, sel := nested(t, "2.0.0")
		f.lock[""]["optionalDependencies"] = map[string]string{"seed": "1.0.0"}
		f.entry("node_modules/seed", "seed", "1.0.0", optEntry(wasm))
		f.entry("node_modules/x", "x", "1.0.0", optEntry(nil))
		f.pkg("packages/a/node_modules/x", "x", "2.0.0") // the enclosing member's own copy, installed
		report := f.verify(sel)
		expectProblems(t, report, nil)
		if report.Absent != 2 { // the seed and the copy at the top that only the seed needed
			t.Fatalf("absent = %d, want 2", report.Absent)
		}
	})
}
