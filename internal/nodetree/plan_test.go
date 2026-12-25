package nodetree

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// layout writes a project's trees: "path" -> "name@version" for a package
// folder, "-> target" for a link, "" for a directory, anything else a file.
func layout(t *testing.T, entries map[string]string) (string, map[string]string) {
	t.Helper()
	root := t.TempDir()
	trees := map[string]string{}
	for at, what := range entries {
		file := filepath.Join(root, at)
		if member, _, ok := strings.Cut("/"+at+"/", "/node_modules/"); ok {
			member = strings.TrimPrefix(member, "/")
			trees[member] = filepath.Join(root, member, "node_modules")
		}
		os.MkdirAll(filepath.Dir(file), 0o755)
		var err error
		if target, ok := strings.CutPrefix(what, "-> "); ok {
			err = os.Symlink(target, file)
		} else if at := strings.LastIndex(what, "@"); at > 0 {
			os.MkdirAll(file, 0o755)
			err = os.WriteFile(file+"/package.json", []byte(`{"name":"`+what[:at]+`","version":"`+what[at+1:]+`"}`), 0o644)
		} else if what == "" {
			err = os.MkdirAll(file, 0o755)
		} else {
			err = os.WriteFile(file, []byte(what), 0o644)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return root, trees
}

// The plan: the project needs a and an alias of c, a needs b, the workspace
// packages/w needs b and the workspace packages/x. d is for another platform.
func somePlan() Plan {
	return Plan{
		Store: ".store", State: []string{".state"},
		Packages: map[string]PlanPackage{
			"a@1": {Name: "a", Version: "1.0.0", Needs: []PlanEdge{{Name: "b", ID: "b@1"}, {Name: "@s/d", ID: "d@1", Optional: true}}},
			"b@1": {Name: "b", Version: "1.0.0"},
			"c@2": {Name: "c", Version: "2.0.0"},
			"d@1": {Name: "@s/d", Version: "1.0.0", MayBeAbsent: true},
		},
		Projects: map[string][]PlanEdge{
			"":           {{Name: "a", ID: "a@1"}, {Name: "al", ID: "c@2"}},
			"packages/w": {{Name: "b", ID: "b@1"}, {Name: "x", ID: "packages/x", Workspace: true}},
			"packages/x": nil,
		},
	}
}

func isolated() map[string]string {
	return map[string]string{
		"node_modules/a":                                 "-> .store/a@1/node_modules/a",
		"node_modules/al":                                "-> .store/c@2/node_modules/c",
		"node_modules/.bin/a":                            "a shim",
		"node_modules/.state":                            "x",
		"node_modules/.store/lock.yaml":                  "x",
		"node_modules/.store/a@1/node_modules/a":         "a@1.0.0",
		"node_modules/.store/a@1/node_modules/b":         "-> ../../b@1/node_modules/b",
		"node_modules/.store/b@1/node_modules/b":         "b@1.0.0",
		"node_modules/.store/c@2/node_modules/c":         "c@2.0.0",
		"node_modules/.store/node_modules/b":             "-> ../b@1/node_modules/b",
		"node_modules/.store/node_modules/x":             "-> ../../../packages/x",
		"packages/w/node_modules/b":                      "-> ../../../node_modules/.store/b@1/node_modules/b",
		"packages/w/node_modules/x":                      "-> ../../x",
		"node_modules/.store/a@1/node_modules/a/file.js": "x",
	}
}

func flat() map[string]string {
	return map[string]string{
		"node_modules/a": "a@1.0.0", "node_modules/b": "b@1.0.0", "node_modules/al": "c@2.0.0", "node_modules/x": "-> ../packages/x",
	}
}

func TestATreeThatIsItsPlan(t *testing.T) {
	for name, entries := range map[string]map[string]string{"links into a store": isolated(), "flat": flat()} {
		_, trees := layout(t, entries)
		result, err := somePlan().Verify(trees)
		if err != nil || len(result.Problems) > 0 {
			t.Errorf("%s: %v %+v", name, err, result.Problems)
		}
		if len(result.At["a@1"]) != 1 || len(result.At["c@2"]) != 1 || len(result.Absent) != 1 || result.Absent[0] != "d@1" {
			t.Errorf("%s: found %v, absent %v", name, result.At, result.Absent)
		}
	}
}

func TestAToolMayHaveAFolderOfItsOwn(t *testing.T) {
	entries := flat()
	entries["node_modules/.tool/made"], entries["node_modules/a/node_modules/.tool/made"] = "x", "x"
	_, trees := layout(t, entries)
	plan := somePlan()
	plan.Hidden = true
	result, err := plan.Verify(trees)
	if err != nil || len(result.Problems) != 1 || result.Problems[0].Path != "node_modules/a/node_modules/.tool" {
		t.Fatalf("only the one at the top is a tool's: %v %+v", err, result.Problems)
	}
	entries = flat()
	entries["node_modules/.file"], entries["node_modules/.link"] = "x", "-> ../../elsewhere"
	_, trees = layout(t, entries)
	if result, err = plan.Verify(trees); err != nil || len(result.Problems) != 2 {
		t.Fatalf("a file or a link is no folder: %v %+v", err, result.Problems)
	}
}

func TestEveryDifferenceIsSaid(t *testing.T) {
	for _, c := range []struct {
		what    string
		flat    bool
		change  map[string]string // "gone" removes an entry
		problem string
		at      string
	}{
		{"another version", false, map[string]string{"node_modules/.store/b@1/node_modules/b": "b@1.0.1"}, PlanMismatch, "node_modules/.store/b@1/node_modules/b"},
		{"another name", false, map[string]string{"node_modules/.store/c@2/node_modules/c": "evil@2.0.0"}, PlanMismatch, "node_modules/.store/c@2/node_modules/c"},
		{"a package that is not there", false, map[string]string{"node_modules/a": "gone"}, PlanMissing, "node_modules/a"},
		{"a dependency of a package that is not there", true, map[string]string{"node_modules/b": "gone"}, PlanMissing, "node_modules/a/node_modules/b"},
		{"a package too many in the store", false, map[string]string{"node_modules/.store/e@1/node_modules/e": "e@1.0.0"}, PlanExtra, "node_modules/.store/e@1/node_modules/e"},
		{"a package too many", true, map[string]string{"node_modules/e": "e@1.0.0"}, PlanExtra, "node_modules/e"},
		{"a package too many in a scope", true, map[string]string{"node_modules/@z/e": "@z/e@1.0.0"}, PlanExtra, "node_modules/@z/e"},
		{"a package too many below another", true, map[string]string{"node_modules/a/node_modules/e": "e@1.0.0"}, PlanExtra, "node_modules/a/node_modules/e"},
		{"a nearer package takes the place", true, map[string]string{"node_modules/a/node_modules/b": "b@9.0.0"}, PlanMismatch, "node_modules/a/node_modules/b"},
		{"a file at the place of a package", false, map[string]string{"node_modules/z.js": "x"}, PlanExtra, "node_modules/z.js"},
		{"a hidden folder nobody knows", false, map[string]string{"node_modules/.other/x": "x"}, PlanExtra, "node_modules/.other"},
		{"a link to nothing", false, map[string]string{"node_modules/z": "-> .store/z"}, PlanBadLink, "node_modules/z"},
		{"a link out of the project", false, map[string]string{"node_modules/z": "-> ../../z"}, PlanBadLink, "node_modules/z"},
		{"an absolute link", false, map[string]string{"node_modules/a": "-> /etc"}, PlanBadLink, "node_modules/a"},
		{"a link to the project's own code", false, map[string]string{"node_modules/z": "-> ../src"}, PlanBadLink, "node_modules/z"},
		{"a link under another name", false, map[string]string{"node_modules/z": "-> .store/b@1/node_modules/b"}, PlanExtra, "node_modules/z"},
		{"links that go round", false, map[string]string{"node_modules/z": "-> y", "node_modules/y": "-> z"}, PlanBadLink, "node_modules/z"},
		{"a workspace that is another", false, map[string]string{"packages/w/node_modules/x": "-> ../../w"}, PlanBadLink, "packages/w/node_modules/x"},
		{"a workspace in the place of a package", false, map[string]string{"node_modules/a": "-> ../packages/x"}, PlanMismatch, "node_modules/a"},
		{"more than a package in a store folder", false, map[string]string{"node_modules/.store/b@1/x": "x"}, PlanExtra, "node_modules/.store/b@1"},
	} {
		entries := isolated()
		if c.flat {
			entries = flat()
		}
		for at, what := range c.change {
			if entries[at] = what; what == "gone" {
				delete(entries, at)
			}
		}
		_, trees := layout(t, entries)
		result, err := somePlan().Verify(trees)
		if err != nil {
			t.Errorf("%s: %v", c.what, err)
			continue
		}
		found := false
		for _, p := range result.Problems {
			found = found || p.Problem == c.problem && p.Path == c.at
		}
		if !found {
			t.Errorf("%s: no %s at %s in %+v", c.what, c.problem, c.at, result.Problems)
		}
	}
}

func TestAnOptionalPackageThatIsThereIsHeldToItsPlan(t *testing.T) {
	entries := isolated()
	entries["node_modules/.store/a@1/node_modules/@s/d"] = "-> ../../../d@1/node_modules/@s/d"
	entries["node_modules/.store/d@1/node_modules/@s/d"] = "@s/d@1.0.0"
	_, trees := layout(t, entries)
	if result, err := somePlan().Verify(trees); err != nil || len(result.Problems) > 0 || len(result.Absent) > 0 {
		t.Errorf("%v %+v", err, result)
	}
	entries["node_modules/.store/d@1/node_modules/@s/d"] = "@s/d@1.0.1"
	_, trees = layout(t, entries)
	if result, _ := somePlan().Verify(trees); len(result.Problems) == 0 {
		t.Error("another version of an optional package passed")
	}
	// The platform allows it and it is not there.
	plan := somePlan()
	d := plan.Packages["d@1"]
	d.MayBeAbsent = false
	plan.Packages["d@1"] = d
	_, trees = layout(t, isolated())
	if result, _ := plan.Verify(trees); len(result.Problems) != 1 || result.Problems[0].Problem != PlanMissing {
		t.Errorf("a package this platform needs is absent: %+v", result.Problems)
	}
}

func TestABundleIsThePackagesOwn(t *testing.T) {
	entries := flat()
	entries["node_modules/b/node_modules/inside"] = "inside@1.0.0"
	_, trees := layout(t, entries)
	if result, _ := somePlan().Verify(trees); len(result.Problems) != 1 {
		t.Errorf("a package nobody declares passed: %+v", result.Problems)
	}
	plan := somePlan()
	plan.Packages["b@1"] = PlanPackage{Name: "b", Version: "1.0.0", Bundled: []string{"inside"}}
	if result, err := plan.Verify(trees); err != nil || len(result.Problems) > 0 {
		t.Errorf("a bundle is no difference: %v %+v", err, result.Problems)
	}
}

func TestATreeOutsideThePlanIsAnError(t *testing.T) {
	_, trees := layout(t, flat())
	trees["elsewhere"] = trees[""]
	if _, err := somePlan().Verify(trees); err == nil {
		t.Error("a tree of no workspace was checked")
	}
	plan := somePlan()
	delete(plan.Packages, "b@1")
	delete(trees, "elsewhere")
	if _, err := plan.Verify(trees); err == nil {
		t.Error("a plan that names a package it does not hold was checked")
	}
}

// A virtual store gives a package the peer its importer has.
func TestAPeerIsOneOfThePackagesOfItsName(t *testing.T) {
	plan := Plan{
		Store: ".store",
		Packages: map[string]PlanPackage{
			"a":      {Name: "a", Version: "1.0.0", Needs: []PlanEdge{{Name: "peer", ID: "peer", Any: []string{"peer", "w/peer"}}}},
			"peer":   {Name: "peer", Version: "1.0.0"},
			"w/peer": {Name: "peer", Version: "2.0.0", MayBeAbsent: true},
		},
		Projects: map[string][]PlanEdge{"": {{Name: "a", ID: "a"}, {Name: "peer", ID: "peer"}}},
	}
	for found, wrong := range map[string]bool{"peer@1.0.0": false, "peer@2.0.0": false, "peer@3.0.0": true, "other@1.0.0": true, "": false} {
		entries := map[string]string{
			"node_modules/a": "-> .store/a@1/node_modules/a", "node_modules/.store/a@1/node_modules/a": "a@1.0.0", "node_modules/peer": "peer@1.0.0",
		}
		if found != "" {
			entries["node_modules/.store/a@1/node_modules/peer"] = found
		} else {
			// Without one of its own it reaches the project's.
			delete(entries, "node_modules/.store/a@1/node_modules/a")
			entries["node_modules/a"] = "a@1.0.0"
		}
		_, trees := layout(t, entries)
		result, err := plan.Verify(trees)
		if err != nil || len(result.Problems) > 0 != wrong {
			t.Errorf("with %q: %v %+v", found, err, result.Problems)
		}
	}
}
