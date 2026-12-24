package projectlane

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/privtrust"
)

// Ticket 2327: an npm alias dependency of a lockfile entry is a registry package under another directory name. These tests
// follow it through the admission, the graph, the binding, the difference, the decision, the report and the tree verifier.

// aliasParent is an installed package whose dependency `dir` is the alias `spec`.
func aliasParent(kind, dir, spec string) map[string]any {
	return with(entry("p", "1.0.0"), map[string]any{kind: map[string]any{dir: spec}})
}

// aliasEntry is the entry npm writes for the alias directory: the real package's identity under the directory's name.
func aliasEntry(real, version string) map[string]any {
	return with(entry(real, version), map[string]any{"name": real})
}

func admitLock(t *testing.T, packages map[string]map[string]any, in AdmitInput) Admission {
	t.Helper()
	in.LockfileFile = writeLock(t, packages)
	result, err := Admit(in)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func refusalText(a Admission) string {
	var parts []string
	for _, r := range a.Refusals {
		parts = append(parts, r.Where+": "+r.Reason+" ("+r.Text+")")
	}
	return strings.Join(parts, "; ")
}

func TestAliasAdmissionOfAnEntrysDependency(t *testing.T) {
	cases := []struct {
		name     string
		packages map[string]map[string]any
		refuse   string // "" admitted, else a fragment of the reason
	}{
		{name: "a range of a registry package",
			packages: map[string]map[string]any{"node_modules/p": aliasParent("dependencies", "x-cjs", "npm:x@^1.0.0"), "node_modules/x-cjs": aliasEntry("x", "1.2.0")}},
		{name: "an exact version, an optional dependency and a peer dependency",
			packages: map[string]map[string]any{"node_modules/p": with(entry("p", "1.0.0"), map[string]any{
				"optionalDependencies": map[string]any{"x-cjs": "npm:x@1.2.0"}, "peerDependencies": map[string]any{"y-cjs": "npm:y@2"}}),
				"node_modules/x-cjs": aliasEntry("x", "1.2.0"), "node_modules/y-cjs": aliasEntry("y", "2.0.0")}},
		{name: "a scoped package and a tag",
			packages: map[string]map[string]any{"node_modules/p": aliasParent("dependencies", "x-cjs", "npm:@s/x@latest"), "node_modules/x-cjs": aliasEntry("@s/x", "1.2.0")}},
		{name: "a package with no version, and an upper-case prefix",
			packages: map[string]map[string]any{"node_modules/p": with(entry("p", "1.0.0"), map[string]any{"dependencies": map[string]any{"x-cjs": "npm:x", "y-cjs": "NPM:y@1"}}),
				"node_modules/x-cjs": aliasEntry("x", "1.2.0"), "node_modules/y-cjs": aliasEntry("y", "1.0.0")}},
		{name: "an alias whose directory is not installed (an optional dependency npm left out)",
			packages: map[string]map[string]any{"node_modules/p": aliasParent("optionalDependencies", "x-cjs", "npm:x@^1.0.0")}},
		{name: "a nested alias",
			packages: map[string]map[string]any{"node_modules/p": aliasParent("dependencies", "x-cjs", "npm:npm:x@1"), "node_modules/x-cjs": aliasEntry("x", "1.2.0")},
			refuse:   "nested alias"},
		{name: "a target that is a file",
			packages: map[string]map[string]any{"node_modules/p": aliasParent("dependencies", "x-cjs", "npm:x@file:../x"), "node_modules/x-cjs": aliasEntry("x", "1.2.0")},
			refuse:   "(file)"},
		{name: "a target that is a URL",
			packages: map[string]map[string]any{"node_modules/p": aliasParent("dependencies", "x-cjs", "npm:x@https://example.invalid/x.tgz"), "node_modules/x-cjs": aliasEntry("x", "1.2.0")},
			refuse:   "(remote)"},
		{name: "a target that is git",
			packages: map[string]map[string]any{"node_modules/p": aliasParent("dependencies", "x-cjs", "npm:x@git+https://example.invalid/x.git"), "node_modules/x-cjs": aliasEntry("x", "1.2.0")},
			refuse:   "(git)"},
		{name: "a target that is a bare path",
			packages: map[string]map[string]any{"node_modules/p": aliasParent("dependencies", "x-cjs", "npm:./x"), "node_modules/x-cjs": aliasEntry("x", "1.2.0")},
			refuse:   "alias target"},
		{name: "a target with no name",
			packages: map[string]map[string]any{"node_modules/p": aliasParent("dependencies", "x-cjs", "npm:^1.0.0"), "node_modules/x-cjs": aliasEntry("x", "1.2.0")},
			refuse:   "names no registry package"},
		{name: "an empty target",
			packages: map[string]map[string]any{"node_modules/p": aliasParent("dependencies", "x-cjs", "npm:"), "node_modules/x-cjs": aliasEntry("x", "1.2.0")},
			refuse:   "alias target"},
		{name: "an invalid name",
			packages: map[string]map[string]any{"node_modules/p": aliasParent("dependencies", "x-cjs", "npm:X Y@1"), "node_modules/x-cjs": aliasEntry("x", "1.2.0")},
			refuse:   "npm would reject"},
		{name: "a target that is no name and no spec npm reads",
			packages: map[string]map[string]any{"node_modules/p": aliasParent("dependencies", "x-cjs", "npm:@1.0.0"), "node_modules/x-cjs": aliasEntry("x", "1.2.0")},
			refuse:   "npm would reject"},
		{name: "a target npm would reject for its spelling",
			packages: map[string]map[string]any{"node_modules/p": aliasParent("dependencies", "x-cjs", "npm:x@é"), "node_modules/x-cjs": aliasEntry("x", "1.2.0")},
			refuse:   "(invalid)"},
		{name: "an alias that resolves to an entry which is another package",
			packages: map[string]map[string]any{"node_modules/p": aliasParent("dependencies", "x-cjs", "npm:x@^1.0.0"), "node_modules/x-cjs": aliasEntry("other", "1.2.0")},
			refuse:   "is the package other"},
		{name: "an alias that resolves to an entry with no name of its own (the package x-cjs)",
			packages: map[string]map[string]any{"node_modules/p": aliasParent("dependencies", "x-cjs", "npm:x@^1.0.0"), "node_modules/x-cjs": entry("x-cjs", "1.2.0")},
			refuse:   "is the package x-cjs"},
		{name: "an alias that resolves to a link",
			packages: map[string]map[string]any{"node_modules/p": aliasParent("dependencies", "x-cjs", "npm:x@^1.0.0"), "node_modules/x-cjs": {"resolved": "packages/x", "link": true}},
			refuse:   "resolves to a link"},
		{name: "a nearer entry of another package shadows the alias the top level has right",
			packages: map[string]map[string]any{"node_modules/p": aliasParent("dependencies", "x-cjs", "npm:x@^1.0.0"), "node_modules/x-cjs": aliasEntry("x", "1.2.0"),
				"node_modules/p/node_modules/x-cjs": aliasEntry("other", "1.2.0")},
			refuse: "node_modules/p/node_modules/x-cjs"},
		{name: "a nested alias directory that is right, with the top level wrong, is the one npm reads",
			packages: map[string]map[string]any{"node_modules/p": aliasParent("dependencies", "x-cjs", "npm:x@^1.0.0"), "node_modules/x-cjs": aliasEntry("other", "1.2.0"),
				"node_modules/p/node_modules/x-cjs": aliasEntry("x", "1.2.0")}},
		{name: "an edge of a package two levels down finds the entry of the level between, which is another package",
			packages: map[string]map[string]any{"node_modules/p": entry("p", "1.0.0"), "node_modules/x-cjs": aliasEntry("x", "1.2.0"),
				"node_modules/p/node_modules/x-cjs":            aliasEntry("other", "1.2.0"),
				"node_modules/p/node_modules/q":                entry("q", "1.0.0"),
				"node_modules/p/node_modules/q/node_modules/r": aliasParent("dependencies", "x-cjs", "npm:x@^1.0.0")},
			refuse: "node_modules/p/node_modules/x-cjs"},
		{name: "an edge of a nested package reaches the top level",
			packages: map[string]map[string]any{"node_modules/p": entry("p", "1.0.0"), "node_modules/x-cjs": aliasEntry("x", "1.2.0"),
				"node_modules/p/node_modules/q": aliasParent("dependencies", "x-cjs", "npm:x@^1.0.0")}},
		{name: "the root entry's alias stays outside the lane (a manifest's own)",
			packages: map[string]map[string]any{"": {"name": "root", "version": "1.0.0", "dependencies": map[string]any{"x-cjs": "npm:x@1"}}, "node_modules/x-cjs": aliasEntry("x", "1.2.0")},
			refuse:   "(alias)"},
		{name: "a workspace member's alias stays outside the lane",
			packages: map[string]map[string]any{"packages/m": {"name": "m", "version": "1.0.0", "dependencies": map[string]any{"x-cjs": "npm:x@1"}}, "node_modules/x-cjs": aliasEntry("x", "1.2.0")},
			refuse:   "(alias)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := admitLock(t, tc.packages, AdmitInput{})
			switch {
			case tc.refuse == "" && !result.Ok:
				t.Fatalf("refused: %s", refusalText(result))
			case tc.refuse != "" && result.Ok:
				t.Fatalf("admitted, want a refusal naming %q", tc.refuse)
			case tc.refuse != "":
				text := refusalText(result)
				if !strings.Contains(text, tc.refuse) {
					t.Fatalf("refusal = %s, want it to say %q", text, tc.refuse)
				}
				for _, r := range result.Refusals {
					if r.File != "package-lock.json" || r.Route != RouteEstablished {
						t.Fatalf("refusal %+v is not an established lockfile shape", r)
					}
				}
			}
		})
	}
}

func TestAliasAdmissionLeavesTheManifestTheOverridesAndTheCommandLineAsTheyWere(t *testing.T) {
	dir := t.TempDir()
	for name, manifest := range map[string]string{
		"a manifest dependency":           `{"dependencies":{"x-cjs":"npm:x@1"}}`,
		"a manifest dev dependency":       `{"devDependencies":{"x-cjs":"npm:x@1"}}`,
		"an override value":               `{"overrides":{"x":"npm:y@1"}}`,
		"an override selector":            `{"overrides":{"x@npm:y@1":"1.0.0"}}`,
		"a nested override":               `{"dependencies":{"p":"1"},"overrides":{"p":{"x":"npm:y@1"}}}`,
		"an alias in the manifest's text": `{"dependencies":{"x-cjs":"NPM:x@1"}}`,
	} {
		file := filepath.Join(dir, "package.json")
		if err := os.WriteFile(file, []byte(manifest), 0o600); err != nil {
			t.Fatal(err)
		}
		result, err := Admit(AdmitInput{ManifestFile: file})
		if err != nil {
			t.Fatal(err)
		}
		if result.Ok {
			t.Fatalf("%s: admitted", name)
		}
	}
	result, err := Admit(AdmitInput{Args: []string{"x-cjs@npm:x@1.0.0"}})
	if err != nil || result.Ok {
		t.Fatalf("a command-line alias: ok=%v err=%v", result.Ok, err)
	}
}

func TestAliasAdmissionPutsBothNamesUnderTheRegistryRules(t *testing.T) {
	view := privView(t, map[string]privtrust.Registry{
		"corp": {Ecosystem: "npm", Origin: "https://npm.corp.example", Namespace: []string{"@corp/*"}},
	}, nil, nil)
	t.Run("the names the admission read include the directory's and the real one", func(t *testing.T) {
		result := admitLock(t, map[string]map[string]any{"node_modules/p": aliasParent("dependencies", "x-cjs", "npm:x@^1.0.0")}, AdmitInput{})
		if !result.Ok {
			t.Fatal(refusalText(result))
		}
		got := map[string]bool{}
		for _, name := range result.Names {
			got[name] = true
		}
		// no entry of the alias directory is in the lockfile: only the edge names them
		if !got["x-cjs"] || !got["x"] || !got["p"] {
			t.Fatalf("names = %v", result.Names)
		}
	})
	t.Run("the real name matches a private namespace only by case folding", func(t *testing.T) {
		result := admitLock(t, map[string]map[string]any{"node_modules/p": aliasParent("dependencies", "x-cjs", "npm:@CORP/x@^1.0.0")}, AdmitInput{Private: view})
		if result.Ok || !strings.Contains(refusalText(result), "private_name_case") {
			t.Fatalf("result = %+v", result)
		}
		if result.Refusals[0].Exit != ExitPolicy {
			t.Fatalf("exit = %d", result.Refusals[0].Exit)
		}
	})
	t.Run("the directory's name matches a private namespace only by case folding", func(t *testing.T) {
		result := admitLock(t, map[string]map[string]any{"node_modules/p": aliasParent("dependencies", "@CORP/x", "npm:x@^1.0.0")}, AdmitInput{Private: view})
		if result.Ok || !strings.Contains(refusalText(result), "private_name_case") {
			t.Fatalf("result = %+v", result)
		}
	})
	t.Run("the projected lockfile read for registry rules only still reads the alias's real name", func(t *testing.T) {
		result := admitLock(t, map[string]map[string]any{"node_modules/p": aliasParent("dependencies", "x-cjs", "npm:@CORP/x@^1.0.0")}, AdmitInput{Private: view, RegistriesOnly: true})
		if result.Ok || !strings.Contains(refusalText(result), "private_name_case") {
			t.Fatalf("result = %+v", result)
		}
	})
	t.Run("an alias for a registered private package, public registry configured for its scope, is the same refusal a plain one gets", func(t *testing.T) {
		packages := map[string]map[string]any{"node_modules/p": aliasParent("dependencies", "x-cjs", "npm:@corp/x@^1.0.0")}
		registries := filepath.Join(t.TempDir(), "registries.json")
		if err := os.WriteFile(registries, []byte(`{"schema_version":1,"registry":"https://registry.npmjs.org/","scope":"","scoped":{}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		result := admitLock(t, packages, AdmitInput{Private: view, RegistriesFile: registries})
		if result.Ok || !strings.Contains(refusalText(result), "private_scope") {
			t.Fatalf("result = %+v", result)
		}
		if result.Refusals[0].Exit != ExitBlock {
			t.Fatalf("exit = %d, want %d", result.Refusals[0].Exit, ExitBlock)
		}
	})
}

// npm's own parser is asked about the alias exactly as the lockfile spells it (it must read an alias for the package
// the admission read), and about the target as a dependency of its own.
func TestAliasAdmissionNamesWhatNpmsParserIsAskedAbout(t *testing.T) {
	result := admitLock(t, map[string]map[string]any{"node_modules/p": aliasParent("dependencies", "x-cjs", "npm:@s/x@^1.0.0"), "node_modules/x-cjs": aliasEntry("@s/x", "1.2.0")}, AdmitInput{})
	if !result.Ok {
		t.Fatal(refusalText(result))
	}
	got := map[Checked]bool{}
	for _, c := range result.Checked {
		got[c] = true
		if c.Kind == "dep" && strings.HasPrefix(strings.ToLower(c.Spec), "npm:") {
			t.Fatalf("the alias spelling is handed over as a plain dependency, which npm's parser would refuse: %+v", c)
		}
	}
	for _, want := range []Checked{
		{Kind: "alias", Name: "@s/x", Spec: "npm:@s/x@^1.0.0"},
		{Kind: "dep", Name: "@s/x", Spec: "^1.0.0"},
		{Kind: "name", Name: "x-cjs"},
		{Kind: "name", Name: "@s/x"},
	} {
		if !got[want] {
			t.Fatalf("checked = %+v, want %+v in it", result.Checked, want)
		}
	}
}

// The entry an alias reaches is npm's lookup (arborist's node.js: the node's own node_modules, then its resolve
// parent's, the nearest directory above that is itself a node), by the walk the tree verifier uses.
func TestAliasEdgeReachesTheEntryNpmsLookupReaches(t *testing.T) {
	member := func(name string) map[string]any { return map[string]any{"name": name, "version": "1.0.0"} }
	for _, tc := range []struct {
		name     string
		packages map[string]map[string]any
		refuse   string
	}{
		{name: "a package of a member inside a member finds the enclosing member's entry before the root's: another package there is refused",
			packages: map[string]map[string]any{"packages/a": member("a"), "packages/a/packages/b": member("b"),
				"packages/a/packages/b/node_modules/p": aliasParent("dependencies", "x-cjs", "npm:x@^1.0.0"),
				"packages/a/node_modules/x-cjs":        aliasEntry("other", "1.2.0"),
				"node_modules/x-cjs":                   aliasEntry("x", "1.2.0")},
			refuse: "packages/a/node_modules/x-cjs"},
		{name: "and the right package there is admitted, whatever the root holds under that name",
			packages: map[string]map[string]any{"packages/a": member("a"), "packages/a/packages/b": member("b"),
				"packages/a/packages/b/node_modules/p": aliasParent("dependencies", "x-cjs", "npm:x@^1.0.0"),
				"packages/a/node_modules/x-cjs":        aliasEntry("x", "1.2.0"),
				"node_modules/x-cjs":                   aliasEntry("other", "1.2.0")}},
		{name: "a member's package does not look in a sibling member",
			packages: map[string]map[string]any{"packages/a": member("a"), "packages/b": member("b"),
				"packages/b/node_modules/p":     aliasParent("dependencies", "x-cjs", "npm:x@^1.0.0"),
				"packages/a/node_modules/x-cjs": aliasEntry("other", "1.2.0"),
				"node_modules/x-cjs":            aliasEntry("x", "1.2.0")}},
		{name: "an entry whose parent directory the lockfile does not list is held by nobody: the root's is the one reached",
			packages: map[string]map[string]any{"node_modules/ghost/node_modules/p": aliasParent("dependencies", "x-cjs", "npm:x@^1.0.0"),
				"node_modules/ghost/node_modules/x-cjs": aliasEntry("other", "1.2.0"),
				"node_modules/x-cjs":                    aliasEntry("x", "1.2.0")}},
		{name: "and the root's own wrong package is refused from there",
			packages: map[string]map[string]any{"node_modules/ghost/node_modules/p": aliasParent("dependencies", "x-cjs", "npm:x@^1.0.0"),
				"node_modules/ghost/node_modules/x-cjs": aliasEntry("x", "1.2.0"),
				"node_modules/x-cjs":                    aliasEntry("other", "1.2.0")},
			refuse: "resolves to node_modules/x-cjs,"},
		{name: "one name in two dependency maps of one entry, each with its own target: each is held to the entry",
			packages: map[string]map[string]any{"node_modules/p": with(entry("p", "1.0.0"), map[string]any{
				"dependencies": map[string]any{"x-cjs": "npm:x@^1.0.0"}, "peerDependencies": map[string]any{"x-cjs": "npm:other@^1.0.0"}}),
				"node_modules/x-cjs": aliasEntry("x", "1.2.0")},
			refuse: "lockfile[node_modules/p].peerDependencies.x-cjs: an alias for other"},
		{name: "a scoped directory name and a scoped target",
			packages: map[string]map[string]any{"node_modules/@p/q": with(entry("@p/q", "1.0.0"), map[string]any{"dependencies": map[string]any{"@d/x-cjs": "npm:@s/x@^1.0.0"}}),
				"node_modules/@p/q/node_modules/@d/x-cjs": aliasEntry("@s/x", "1.2.0"), "node_modules/@d/x-cjs": aliasEntry("other", "1.2.0")}},
		{name: "a workspace member in a directory whose name ends in node_modules is a member: its alias stays outside the lane",
			packages: map[string]map[string]any{"x_node_modules/m": {"name": "m", "version": "1.0.0", "dependencies": map[string]any{"x-cjs": "npm:x@1"}}, "node_modules/x-cjs": aliasEntry("x", "1.2.0")},
			refuse:   "(alias)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := admitLock(t, tc.packages, AdmitInput{})
			switch {
			case tc.refuse == "" && !result.Ok:
				t.Fatalf("refused: %s", refusalText(result))
			case tc.refuse != "" && (result.Ok || len(result.Refusals) != 1 || !strings.Contains(refusalText(result), tc.refuse)):
				t.Fatalf("refusals = %s, want one that says %q", refusalText(result), tc.refuse)
			}
		})
	}
}

// A lockfile is input: one key nested 5 000 levels deep whose entry names 20 000 alias dependencies (half held at the
// top, half nowhere) is 1 MB. Looking each one up by walking the key upward builds 5 000 candidate keys of up to 75 KB
// for every name: hours. The admission resolves them all in one walk of the lockfile.
func TestAliasAdmissionCostOneDeepKeyWithManyAliases(t *testing.T) {
	const depth, names = 5000, 20000
	deep := strings.TrimSuffix(strings.Repeat("node_modules/a/", depth), "/")
	needs := map[string]any{}
	packages := map[string]map[string]any{}
	for i := 0; i < names; i++ {
		dir, real := fmt.Sprintf("dir%05d", i), fmt.Sprintf("real%05d", i)
		if i%2 == 0 {
			packages["node_modules/"+dir] = aliasEntry(real, "1.0.0")
		}
		needs[dir] = "npm:" + real + "@^1.0.0"
	}
	// one of them is another package than its alias names: the walk must reach it
	packages["node_modules/dir00042"] = aliasEntry("other", "1.0.0")
	packages[deep] = with(entry("a", "1.0.0"), map[string]any{"dependencies": needs})
	file := writeLock(t, packages)
	type answer struct {
		result Admission
		err    error
	}
	done := make(chan answer, 1)
	go func() {
		result, err := Admit(AdmitInput{LockfileFile: file})
		done <- answer{result, err}
	}()
	select {
	case got := <-done:
		if got.err != nil {
			t.Fatal(got.err)
		}
		if len(got.result.Refusals) != 1 || !strings.Contains(got.result.Refusals[0].Reason, "an alias for real00042 that resolves to node_modules/dir00042, which is the package other") {
			t.Fatalf("%d refusals, want the one entry that is another package", len(got.result.Refusals))
		}
	case <-time.After(costDeadline):
		t.Fatalf("%d alias dependencies of one key %d levels deep were not admitted in %s", names, depth, costDeadline)
	}
}

// The real lockfile npm 12.2.3 wrote for the large fixture: five alias entries.
func TestAliasRealLockfileIsAdmittedBoundAndVerified(t *testing.T) {
	file := filepath.Join(t.TempDir(), "package-lock.json")
	if err := os.WriteFile(file, readGz(t, "optionalset-large.package-lock.json.gz"), 0o600); err != nil {
		t.Fatal(err)
	}
	admission, err := Admit(AdmitInput{LockfileFile: file})
	if err != nil || !admission.Ok {
		t.Fatalf("admission: err=%v refusals=%s", err, refusalText(admission))
	}
	graph, err := LoadGraph(file, Hosts{})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"node_modules/@jest/react-is-18": "react-is@18.3.1",
		"node_modules/@jest/react-is-19": "react-is@19.3.1",
		"node_modules/string-width-cjs":  "string-width@4.2.3",
		"node_modules/strip-ansi-cjs":    "strip-ansi@6.0.1",
		"node_modules/wrap-ansi-cjs":     "wrap-ansi@7.0.0",
	}
	got := map[string]string{}
	for _, occ := range graph.Occurrences {
		if occ.Alias != "" {
			got[occ.Path] = occ.Name + "@" + occ.Version
			if occ.Alias != packageNameOfPath(occ.Path) || occ.Kind != KindRegistry {
				t.Fatalf("occurrence %+v", occ)
			}
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("alias occurrences = %v, want %v", got, want)
	}
	if verdict := CheckBindable(graph, nil); !verdict.Bound {
		t.Fatalf("unbound: %+v", verdict.Unbound)
	}
	// the tree verifier's oracle on that tree, and each alias directory removed alone is missing
	rt := buildRealTree(t, "large")
	expectProblems(t, rt.verify(t, linuxX64Glibc), nil)
	held := t.TempDir()
	for path := range want {
		from := filepath.Join(rt.root, filepath.FromSlash(path))
		to := filepath.Join(held, "held")
		if err := os.Rename(from, to); err != nil {
			t.Fatal(err)
		}
		got := problemsOf(rt.verify(t, linuxX64Glibc))
		if err := os.Rename(to, from); err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[path] != TreeMissing {
			t.Fatalf("removing %s: problems = %v", path, got)
		}
	}
	// an alias directory that holds the directory's own name, another package or another version is not accepted
	dir := filepath.Join(rt.root, "node_modules", "string-width-cjs", "package.json")
	for manifest, problem := range map[string]string{
		`{"name":"string-width-cjs","version":"4.2.3"}`: TreeWrongName,
		`{"name":"strip-ansi","version":"4.2.3"}`:       TreeWrongName,
		`{"name":"string-width","version":"4.2.2"}`:     TreeWrongVersion,
	} {
		if err := os.WriteFile(dir, []byte(manifest), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := problemsOf(rt.verify(t, linuxX64Glibc)); len(got) != 1 || got["node_modules/string-width-cjs"] != problem {
			t.Fatalf("%s: problems = %v, want %s", manifest, got, problem)
		}
	}
}

func TestAliasEntryIsBoundUnderItsRealName(t *testing.T) {
	cases := []struct {
		name   string
		entry  map[string]any
		reason string // "" bound
	}{
		{name: "the canonical tarball of the real name and version", entry: aliasEntry("x", "1.2.0")},
		{name: "the tarball of the directory's name", entry: with(aliasEntry("x", "1.2.0"), map[string]any{"resolved": tarball("x-cjs", "1.2.0")}), reason: ReasonOriginNotCanonical},
		{name: "the tarball of another version", entry: with(aliasEntry("x", "1.2.0"), map[string]any{"resolved": tarball("x", "1.2.1")}), reason: ReasonOriginNotCanonical},
		{name: "no integrity", entry: with(aliasEntry("x", "1.2.0"), map[string]any{"integrity": nil}), reason: ReasonIntegrityMissing},
		{name: "a real name that cannot stand in a URL", entry: with(aliasEntry("x", "1.2.0"), map[string]any{"name": "x?y"}), reason: ReasonIdentityInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			graph := graphOf(t, map[string]map[string]any{"node_modules/x-cjs": tc.entry})
			if len(graph.Occurrences) != 1 || graph.Occurrences[0].Alias != "x-cjs" && tc.reason != ReasonIdentityInvalid {
				t.Fatalf("graph = %+v", graph.Occurrences)
			}
			verdict := CheckBindable(graph, nil)
			if tc.reason == "" {
				if !verdict.Bound {
					t.Fatalf("unbound: %+v", verdict.Unbound)
				}
				return
			}
			if verdict.Bound || verdict.Unbound[0].Reason != tc.reason {
				t.Fatalf("verdict = %+v, want %s", verdict, tc.reason)
			}
			if tc.reason != ReasonIdentityInvalid && verdict.Unbound[0].Alias != "x-cjs" {
				t.Fatalf("the refusal names no directory: %+v", verdict.Unbound[0])
			}
		})
	}
}

func TestAliasPrivateOriginRulesFollowBothNames(t *testing.T) {
	view := privView(t, map[string]privtrust.Registry{
		"corp": {Ecosystem: "npm", Origin: "https://npm.corp.example", Namespace: []string{"@corp/*"}},
	}, nil, nil)
	t.Run("a public package mounted under a registered private name", func(t *testing.T) {
		graph := graphWithHosts(t, map[string]map[string]any{"node_modules/@corp/shim": aliasEntry("x", "1.2.0")}, Hosts{Private: view})
		occ := graph.Occurrences[0]
		if occ.Name != "x" || occ.Alias != "@corp/shim" || occ.PrivateLane != PrivateLaneTrusted || occ.PrivateName != "@corp/shim" || occ.Public {
			t.Fatalf("occurrence = %+v", occ)
		}
		verdict := CheckBindable(graph, nil)
		if verdict.Bound || verdict.Unbound[0].Reason != ReasonPrivateOriginMismatch {
			t.Fatalf("verdict = %+v", verdict)
		}
	})
	t.Run("a private package mounted under a public name", func(t *testing.T) {
		e := with(aliasEntry("@corp/x", "1.2.0"), map[string]any{"resolved": "https://npm.corp.example/@corp/x/-/x-1.2.0.tgz"})
		graph := graphWithHosts(t, map[string]map[string]any{"node_modules/x-cjs": e}, Hosts{Private: view})
		occ := graph.Occurrences[0]
		if occ.Name != "@corp/x" || occ.Alias != "x-cjs" || occ.PrivateLane != PrivateLaneTrusted || occ.Public {
			t.Fatalf("occurrence = %+v", occ)
		}
		if verdict := CheckBindable(graph, nil); !verdict.Bound {
			t.Fatalf("unbound: %+v", verdict.Unbound)
		}
	})
	t.Run("a private package mounted under a public name but fetched from the public registry", func(t *testing.T) {
		graph := graphWithHosts(t, map[string]map[string]any{"node_modules/x-cjs": aliasEntry("@corp/x", "1.2.0")}, Hosts{Private: view})
		verdict := CheckBindable(graph, nil)
		if verdict.Bound || verdict.Unbound[0].Reason != ReasonPrivateOriginMismatch {
			t.Fatalf("verdict = %+v", verdict)
		}
	})
}

func TestAliasBlocklistIsReadOnTheRealNameAndOnTheDirectorys(t *testing.T) {
	target := map[string]map[string]any{"node_modules/p": entry("p", "1.0.0"), "node_modules/x-cjs": aliasEntry("x", "1.2.0")}
	run := func(blocklisted ...string) Report {
		return Decide(Input{Target: graphOf(t, target), Evidence: evidenceOf(read("p", "1.0.0"), read("x", "1.2.0")).blocklisted(blocklisted...)})
	}
	for _, name := range []string{"x", "x-cjs"} {
		report := run(name)
		if report.Outcome.Status != "stopped" || report.Outcome.Class != ClassMalice || report.Outcome.Exit != ExitBlock {
			t.Fatalf("blocklist on %s: outcome = %+v", name, report.Outcome)
		}
		if len(report.Malice) != 1 || report.Malice[0].Name != name || !reflect.DeepEqual(report.Malice[0].Versions, []string{"1.2.0"}) {
			t.Fatalf("blocklist on %s: malice = %+v", name, report.Malice)
		}
		if name == "x-cjs" && !reflect.DeepEqual(report.Malice[0].Mounts, []string{"x@1.2.0"}) {
			t.Fatalf("the directory's hit does not say what it mounts: %+v", report.Malice[0])
		}
		if name == "x" && report.Malice[0].Mounts != nil {
			t.Fatalf("the real name's hit carries mounts: %+v", report.Malice[0])
		}
	}
	if report := run("other"); report.Outcome.Status == "stopped" {
		t.Fatalf("a blocklist on a name the graph does not hold stops: %+v", report.Outcome)
	}
	// no alias, no hit on a name that only looks like it
	plain := Decide(Input{Target: graphOf(t, pkgs("x", "1.2.0")), Evidence: evidenceOf(read("x", "1.2.0")).blocklisted("x-cjs")})
	if plain.Outcome.Status == "stopped" {
		t.Fatalf("outcome = %+v", plain.Outcome)
	}
}

func TestAliasIntroducedHighAdvisoryRefusesAndNamesTheRealPackage(t *testing.T) {
	target := map[string]map[string]any{"node_modules/p": entry("p", "1.0.0"), "node_modules/x-cjs": aliasEntry("x", "1.2.0")}
	for _, tc := range []struct {
		severity, class string
		exit            int
	}{{"high", ClassAdverseAdvisory, ExitPolicy}, {"critical", ClassBlockingAdvisory, ExitBlock}} {
		report := Decide(Input{HasBaseline: true, Baseline: graphOf(t, pkgs("p", "1.0.0")), Target: graphOf(t, target),
			Evidence: evidenceOf(read("p", "1.0.0"), read("x", "1.2.0", hit("GHSA-x", tc.severity)))})
		if report.Outcome.Status != "stopped" || report.Outcome.Class != tc.class || report.Outcome.Exit != tc.exit {
			t.Fatalf("%s: outcome = %+v", tc.severity, report.Outcome)
		}
		if len(report.Advisories.Introduced) != 1 || report.Advisories.Introduced[0].Name != "x" || report.Advisories.Introduced[0].ID != "GHSA-x" {
			t.Fatalf("%s: introduced = %+v", tc.severity, report.Advisories.Introduced)
		}
	}
	// the evidence is asked for the real identity and never for the directory's
	graph := graphOf(t, target)
	if got := graph.Identities(); !reflect.DeepEqual(got, []Identity{{"p", "1.0.0"}, {"x", "1.2.0"}}) {
		t.Fatalf("identities = %v", got)
	}
}

func TestAliasBaselineAndDifferenceCountTheRealIdentity(t *testing.T) {
	plain := pkgs("x", "1.2.0")
	aliased := map[string]map[string]any{"node_modules/x-cjs": aliasEntry("x", "1.2.0")}
	both := map[string]map[string]any{"node_modules/x": entry("x", "1.2.0"), "node_modules/x-cjs": aliasEntry("x", "1.2.0")}
	diffOf := func(base, target map[string]map[string]any) Difference {
		return Diff(graphOf(t, base), graphOf(t, target))
	}
	empty := func(d Difference) bool {
		return len(d.Introduced) == 0 && len(d.Dropped) == 0 && len(d.Added) == 0 && len(d.Removed) == 0 && len(d.Changed) == 0
	}
	t.Run("an alias added over a package already present under its own name introduces nothing", func(t *testing.T) {
		if d := diffOf(plain, both); !empty(d) {
			t.Fatalf("difference = %+v", d)
		}
	})
	t.Run("the same package under the alias alone, or under its own name alone, is the same artifact", func(t *testing.T) {
		if d := diffOf(plain, aliased); !empty(d) {
			t.Fatalf("difference = %+v", d)
		}
		if d := diffOf(aliased, plain); !empty(d) {
			t.Fatalf("difference = %+v", d)
		}
	})
	t.Run("an alias at another version introduces that version", func(t *testing.T) {
		d := diffOf(plain, map[string]map[string]any{"node_modules/x": entry("x", "1.2.0"), "node_modules/x-cjs": aliasEntry("x", "2.0.0")})
		if len(d.Introduced) != 1 || d.Introduced[0].Name != "x" || d.Introduced[0].Version != "2.0.0" || !reflect.DeepEqual(d.Introduced[0].Occurrences, []string{"node_modules/x-cjs"}) {
			t.Fatalf("difference = %+v", d)
		}
	})
	t.Run("an alias at the same version with another hash introduces other bytes", func(t *testing.T) {
		other := with(aliasEntry("x", "1.2.0"), map[string]any{"integrity": integrityOf("tampered")})
		d := diffOf(plain, map[string]map[string]any{"node_modules/x": entry("x", "1.2.0"), "node_modules/x-cjs": other})
		if len(d.Introduced) != 1 || d.Introduced[0].Reason != IntroducedIntegrity {
			t.Fatalf("difference = %+v", d)
		}
	})
	t.Run("a package that is only an alias is a name the baseline lacks", func(t *testing.T) {
		d := diffOf(map[string]map[string]any{}, aliased)
		if len(d.Added) != 1 || d.Added[0].Name != "x" || len(d.Introduced) != 1 {
			t.Fatalf("difference = %+v", d)
		}
	})
	t.Run("the decision reads an alias added over a present package as nothing introduced", func(t *testing.T) {
		report := Decide(Input{HasBaseline: true, Baseline: graphOf(t, plain), Target: graphOf(t, both), Evidence: evidenceOf(read("x", "1.2.0", hit("GHSA-x", "high")))})
		if report.Outcome.Status != "clear" || len(report.Advisories.Introduced) != 0 {
			t.Fatalf("report = %+v", report)
		}
	})
}

func TestAliasReportNamesBothNames(t *testing.T) {
	graph := graphOf(t, map[string]map[string]any{"node_modules/p": entry("p", "1.0.0"), "node_modules/x-cjs": aliasEntry("x", "1.2.0"), "node_modules/x": entry("x", "1.2.0")})
	d := Diff(Graph{}, graph)
	report := ecosystems[npm].differenceOf(d, false)
	var found *ReportIntroduced
	for i := range report.Introduced {
		if report.Introduced[i].Name == "x" {
			found = &report.Introduced[i]
		}
	}
	if found == nil || !reflect.DeepEqual(found.InstalledAs, []string{"x-cjs"}) {
		t.Fatalf("introduced = %+v", report.Introduced)
	}
	for _, intro := range report.Introduced {
		if intro.Name == "p" && intro.InstalledAs != nil {
			t.Fatalf("a package under its own name carries a directory: %+v", intro)
		}
	}
	// a directory that is no package name never reaches the document
	if got := ecosystems[npm].installedAs("x", []string{"node_modules/x?y", "node_modules/x-cjs", "node_modules/x"}); !reflect.DeepEqual(got, []string{"x-cjs"}) {
		t.Fatalf("installedAs = %v", got)
	}
	// the document keeps its closed grammar: a directory that is the package's own name, or no name, is refused
	doc := ReportDifference{Listed: true, Introduced: []ReportIntroduced{{Name: "x", Version: "1.2.0", Reason: IntroducedNew, InstalledAs: []string{"x"}}}}
	if err := ecosystems[npm].validateIntroducedDirs(doc); err == nil {
		t.Fatal("a directory equal to the package's name is accepted")
	}
	doc.Introduced[0].InstalledAs = []string{"x y"}
	if err := ecosystems[npm].validateIntroducedDirs(doc); err == nil {
		t.Fatal("a directory that is not a package name is accepted")
	}
	doc.Introduced[0].InstalledAs = []string{"x-cjs"}
	if err := ecosystems[npm].validateIntroducedDirs(doc); err != nil {
		t.Fatal(err)
	}
}

func TestAliasTreeVerifierAcceptsTheRealPackageUnderTheDirectory(t *testing.T) {
	build := func() *treeFx {
		f := newTreeFx(t)
		f.pkg("node_modules/p", "p", "1.0.0", map[string]any{"dependencies": map[string]any{"x-cjs": "npm:x@^1.0.0"}})
		f.pkg("node_modules/x-cjs", "x", "1.2.0")
		return f
	}
	expectProblems(t, build().verify(linuxX64), nil)
	f := build()
	f.hiddenLockfile(nil)
	expectProblems(t, f.verify(linuxX64), nil)
	for name, tc := range map[string]struct {
		edit func(f *treeFx)
		want map[string]string
	}{
		"the directory's own name": {func(f *treeFx) { f.install("node_modules/x-cjs", "x-cjs", "1.2.0") }, map[string]string{"node_modules/x-cjs": TreeWrongName}},
		"another package":          {func(f *treeFx) { f.install("node_modules/x-cjs", "y", "1.2.0") }, map[string]string{"node_modules/x-cjs": TreeWrongName}},
		"another version":          {func(f *treeFx) { f.install("node_modules/x-cjs", "x", "1.2.1") }, map[string]string{"node_modules/x-cjs": TreeWrongVersion}},
		"an absent directory": {func(f *treeFx) {
			if err := os.RemoveAll(filepath.Join(f.root, "node_modules", "x-cjs")); err != nil {
				t.Fatal(err)
			}
		}, map[string]string{"node_modules/x-cjs": TreeMissing}},
		"the real package's own directory beside it": {func(f *treeFx) { f.install("node_modules/x", "x", "1.2.0") }, map[string]string{"node_modules/x": TreeNotInLockfile}},
	} {
		t.Run(name, func(t *testing.T) {
			f := build()
			tc.edit(f)
			expectProblems(t, f.verify(linuxX64), tc.want)
		})
	}
	t.Run("npm's record of the directory", func(t *testing.T) {
		g := build()
		g.hiddenLockfile(func(p map[string]any) { p["node_modules/x-cjs"] = with(entry("x", "1.2.0"), nil) })
		got := problemsOf(g.verify(linuxX64))
		if got["node_modules/x-cjs"] != TreeWrongName {
			t.Fatalf("problems = %v", got)
		}
	})
}

func TestAliasEdgesAreFollowedByTheDirectorysName(t *testing.T) {
	t.Run("the optional set: what only a deselected package needs, through an alias edge, is absent", func(t *testing.T) {
		build := func(extraDep bool) *treeFx {
			f := newTreeFx(t)
			f.pkg("node_modules/a", "a", "1.0.0", map[string]any{"optionalDependencies": map[string]any{"native": "1.0.0"}})
			f.entry("node_modules/native", "native", "1.0.0", map[string]any{"optional": true, "os": []string{"win32"},
				"dependencies": map[string]any{"helper-cjs": "npm:helper@^1.0.0"}})
			f.entry("node_modules/helper-cjs", "helper", "1.0.0", map[string]any{"optional": true})
			if extraDep {
				f.lock["node_modules/a"]["dependencies"] = map[string]any{"helper-cjs": "npm:helper@^1.0.0"}
			}
			return f
		}
		report := build(false).verify(linuxX64)
		expectProblems(t, report, nil)
		if report.Absent != 2 {
			t.Fatalf("absent = %d, want native and the alias directory", report.Absent)
		}
		// the same directory needed by an installed package is required
		expectProblems(t, build(true).verify(linuxX64), map[string]string{"node_modules/helper-cjs": TreeMissing})
	})
	t.Run("the workspace selection: a package reached only through an alias edge is required", func(t *testing.T) {
		build := func() (*treeFx, Selection) {
			f, sel := makeWorkspaceTreeFx(t, false)
			f.lock["node_modules/shared"]["dependencies"] = map[string]any{"sc-cjs": "npm:sc@^1.0.0"}
			f.entry("node_modules/sc-cjs", "sc", "1.0.0")
			f.install("node_modules/shared", "shared", "1.0.0")
			f.symlink("../../packages/alpha", "node_modules/@ws/alpha")
			f.symlink("../@ws/alpha/bin/cli.js", "node_modules/.bin/alpha-cli")
			return f, sel
		}
		f, sel := build()
		sel.SelectedRoots = []string{"packages/alpha"}
		if report := f.verify(sel); report.Ok || !hasProblem(report, "node_modules/sc-cjs", TreeMissing) {
			t.Fatalf("problems = %+v", report.Problems)
		}
		// installed under the directory's name, with the real package's manifest, it is what the lockfile says
		f.install("node_modules/sc-cjs", "sc", "1.0.0")
		if report := f.verify(sel); !report.Ok {
			t.Fatalf("problems = %+v", report.Problems)
		}
		// selecting only the root, whose closure does not reach shared, leaves the alias directory out
		g, gsel := build()
		g.install("node_modules/root-only", "root-only", "1.0.0")
		gsel.SelectedRoots = []string{""}
		if report := g.verify(gsel); !report.Ok {
			t.Fatalf("root-only selection: problems = %+v", report.Problems)
		}
	})
}

// Shapes found in real lockfiles npm 12.2.3 wrote (a sweep of other root sets), as small hand-made lockfiles: each is admitted, read into
// its graph under the real identity, bound, and its tree verified.
func TestAliasShapesOfRealLockfiles(t *testing.T) {
	cases := []struct {
		name     string
		build    func(f *treeFx)
		names    []string          // names the admission must have read
		aliases  map[string]string // alias directory -> name@version, for exactly the occurrences that are aliases
		identity []Identity        // the public identities of the graph
	}{
		{name: "a package's own name at another version under another directory, with a leading = in the range",
			build: func(f *treeFx) {
				f.pkg("node_modules/@swc/helpers", "@swc/helpers", "0.5.1")
				f.pkg("node_modules/@swc/legacy-helpers", "@swc/helpers", "0.4.14")
				f.pkg("node_modules/p", "p", "1.0.0", map[string]any{"dependencies": map[string]any{
					"@swc/helpers": "^0.5.0", "@swc/legacy-helpers": "npm:@swc/helpers@=0.4.14"}})
			},
			names:    []string{"@swc/helpers", "@swc/legacy-helpers", "p"},
			aliases:  map[string]string{"@swc/legacy-helpers": "@swc/helpers@0.4.14"},
			identity: []Identity{{"@swc/helpers", "0.4.14"}, {"@swc/helpers", "0.5.1"}, {"p", "1.0.0"}}},
		{name: "an alias under the same name as its target (the entry carries no name)",
			build: func(f *treeFx) {
				f.pkg("node_modules/typescript", "typescript", "6.0.0")
				f.pkg("node_modules/@vercel/node", "@vercel/node", "5.0.0", map[string]any{"dependencies": map[string]any{"typescript": "npm:typescript@5.9.3"}})
				f.pkg("node_modules/@vercel/node/node_modules/typescript", "typescript", "5.9.3")
			},
			names:    []string{"typescript", "@vercel/node"},
			aliases:  map[string]string{},
			identity: []Identity{{"@vercel/node", "5.0.0"}, {"typescript", "5.9.3"}, {"typescript", "6.0.0"}}},
		{name: "an alias whose target is in no entry (an optional peer nobody installed), with a range of || and prereleases",
			build: func(f *treeFx) {
				f.pkg("node_modules/@typescript-eslint/typescript-estree", "@typescript-eslint/typescript-estree", "8.0.0", map[string]any{
					"peerDependencies":     map[string]any{"@typescript/native": "npm:typescript@>=7.1.0-dev.20261009.1 || >=7.1.0-beta <7.1.0-dev"},
					"peerDependenciesMeta": map[string]any{"@typescript/native": map[string]any{"optional": true}}})
			},
			names:    []string{"@typescript/native", "typescript", "@typescript-eslint/typescript-estree"},
			aliases:  map[string]string{},
			identity: []Identity{{"@typescript-eslint/typescript-estree", "8.0.0"}}},
		{name: "a scoped target under an unscoped directory",
			build: func(f *treeFx) {
				f.pkg("node_modules/firebase-tools", "firebase-tools", "14.0.0", map[string]any{"dependencies": map[string]any{"pglite-2": "npm:@electric-sql/pglite@0.2.17"}})
				f.pkg("node_modules/pglite-2", "@electric-sql/pglite", "0.2.17")
			},
			names:    []string{"pglite-2", "@electric-sql/pglite", "firebase-tools"},
			aliases:  map[string]string{"pglite-2": "@electric-sql/pglite@0.2.17"},
			identity: []Identity{{"@electric-sql/pglite", "0.2.17"}, {"firebase-tools", "14.0.0"}}},
		{name: "the same alias from two dependents",
			build: func(f *treeFx) {
				f.pkg("node_modules/@vercel/node", "@vercel/node", "5.0.0", map[string]any{"dependencies": map[string]any{"path-to-regexp-updated": "npm:path-to-regexp@6.3.0"}})
				f.pkg("node_modules/@vercel/remix-builder", "@vercel/remix-builder", "5.0.0", map[string]any{"dependencies": map[string]any{"path-to-regexp-updated": "npm:path-to-regexp@6.3.0"}})
				f.pkg("node_modules/path-to-regexp-updated", "path-to-regexp", "6.3.0")
			},
			names:    []string{"path-to-regexp-updated", "path-to-regexp"},
			aliases:  map[string]string{"path-to-regexp-updated": "path-to-regexp@6.3.0"},
			identity: []Identity{{"@vercel/node", "5.0.0"}, {"@vercel/remix-builder", "5.0.0"}, {"path-to-regexp", "6.3.0"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newTreeFx(t)
			tc.build(f)
			file := filepath.Join(t.TempDir(), "package-lock.json")
			if err := os.WriteFile(file, f.lockBytes(), 0o600); err != nil {
				t.Fatal(err)
			}
			admission, err := Admit(AdmitInput{LockfileFile: file})
			if err != nil || !admission.Ok {
				t.Fatalf("admission: err=%v refusals=%s", err, refusalText(admission))
			}
			have := map[string]bool{}
			for _, n := range admission.Names {
				have[n] = true
			}
			for _, n := range tc.names {
				if !have[n] {
					t.Fatalf("names = %v, missing %s", admission.Names, n)
				}
			}
			graph, err := LoadGraph(file, Hosts{})
			if err != nil {
				t.Fatal(err)
			}
			aliases := map[string]string{}
			for _, occ := range graph.Occurrences {
				if occ.Alias != "" {
					aliases[occ.Alias] = occ.Name + "@" + occ.Version
				}
			}
			if !reflect.DeepEqual(aliases, tc.aliases) {
				t.Fatalf("aliases = %v, want %v", aliases, tc.aliases)
			}
			if verdict := CheckBindable(graph, nil); !verdict.Bound {
				t.Fatalf("unbound: %+v", verdict.Unbound)
			}
			if got := graph.Identities(); !reflect.DeepEqual(got, tc.identity) {
				t.Fatalf("identities = %v, want %v", got, tc.identity)
			}
			expectProblems(t, f.verify(linuxX64), nil)
		})
	}
	t.Run("an edge with no entry stays what it is for a plain dependency of the same kind", func(t *testing.T) {
		for _, kind := range []string{"dependencies", "optionalDependencies", "peerDependencies"} {
			alias, plain := newTreeFx(t), newTreeFx(t)
			alias.pkg("node_modules/p", "p", "1.0.0", map[string]any{kind: map[string]any{"missing-cjs": "npm:typescript@>=7.1.0-beta"}})
			plain.pkg("node_modules/p", "p", "1.0.0", map[string]any{kind: map[string]any{"missing-cjs": ">=7.1.0-beta"}})
			a, b := alias.verify(linuxX64), plain.verify(linuxX64)
			if !reflect.DeepEqual(problemsOf(a), problemsOf(b)) || a.Ok != b.Ok || a.Checked != b.Checked || a.Absent != b.Absent {
				t.Fatalf("%s: alias %+v, plain %+v", kind, a, b)
			}
		}
	})
}
