//go:build linux

package yarn

import (
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/projectlane"
)

const planLock = `
"a@workspace:*, a@workspace:a":
  version: 0.0.0-use.local
  resolution: "a@workspace:a"
  dependencies:
    left: "npm:^1.0.0"
  languageName: unknown
  linkType: soft

"root@workspace:.":
  version: 0.0.0-use.local
  resolution: "root@workspace:."
  dependencies:
    a: "workspace:*"
    left: "patch:left@npm%3A1.0.0#./p.patch"
    native: "npm:1.0.0"
    second: "npm:left@1.0.0"
  languageName: unknown
  linkType: soft

"left@npm:1.0.0, left@npm:^1.0.0, second@npm:left@1.0.0":
  version: 1.0.0
  resolution: "left@npm:1.0.0"
  checksum: 10c0/` + digest + `
  languageName: node
  linkType: hard

"left@patch:left@npm%3A1.0.0#./p.patch::locator=root%40workspace%3A.":
  version: 1.0.0
  resolution: "left@patch:left@npm%3A1.0.0#./p.patch::version=1.0.0&hash=abc&locator=root%40workspace%3A."
  checksum: 10c0/` + digest + `
  languageName: node
  linkType: hard

"native@npm:1.0.0":
  version: 1.0.0
  resolution: "native@npm:1.0.0"
  conditions: os=darwin
  languageName: node
  linkType: hard
`

const planInfo = `➤ YN0000: a line of text
{"value":"a@workspace:a","children":{"Version":"0.0.0","Dependencies":[{"descriptor":"left@npm:^1.0.0","locator":"left@npm:1.0.0"},{"descriptor":"gone@npm:*","locator":null}]}}
{"value":"left@npm:1.0.0","children":{"Version":"1.0.0"}}
{"value":"left@patch:left@npm%3A1.0.0#./p.patch::version=1.0.0&hash=abc&locator=root%40workspace%3A.","children":{"Version":"1.0.0"}}
{"value":"native@npm:1.0.0","children":{"Version":"1.0.0"}}
{"value":"root@workspace:.","children":{"Version":"0.0.0","Dependencies":[{"descriptor":"a@workspace:*","locator":"a@workspace:a"},{"descriptor":"left@patch:x","locator":"left@patch:left@npm%3A1.0.0#./p.patch::version=1.0.0&hash=abc&locator=root%40workspace%3A."},{"descriptor":"native@virtual:0a1b#npm:1.0.0","locator":"native@virtual:0a1b#npm:1.0.0"},{"descriptor":"second@npm:left@1.0.0","locator":"left@npm:1.0.0"}]}}
`

func planOf(t *testing.T) *plan {
	t.Helper()
	lock, err := readLockfile(lockOf(planLock))
	if err != nil {
		t.Fatal(err)
	}
	p, err := readInfo([]byte(planInfo), lock)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestThePlanHasTheResolutionYarnMade(t *testing.T) {
	p := planOf(t)
	if want := []need{{"left", "left@npm:1.0.0"}}; !reflect.DeepEqual(p.needs["a@workspace:a"], want) {
		t.Errorf("%+v", p.needs["a@workspace:a"])
	}
	if want := map[string]string{"a@workspace:a": "a", "root@workspace:.": ""}; !reflect.DeepEqual(p.dirs, want) {
		t.Errorf("%+v", p.dirs)
	}
	for what, change := range map[string][2]string{
		"a package the lockfile does not have":  {`{"value":"native@npm:1.0.0"`, `{"value":"native@npm:2.0.0"`},
		"a need the lockfile does not have":     {`"locator":"a@workspace:a"`, `"locator":"b@workspace:b"`},
		"a package that Yarn does not describe": {`{"value":"left@npm:1.0.0","children":{"Version":"1.0.0"}}`, ``},
	} {
		if _, err := readInfo([]byte(strings.Replace(planInfo, change[0], change[1], 1)), p.lock); err == nil {
			t.Errorf("%s passes", what)
		}
	}
}

func TestAnArtifactIsTheRegistrysPackage(t *testing.T) {
	p := planOf(t)
	list := artifacts(p.lock, p, projectlane.Registries{Default: publicServer})
	graph, err := projectlane.NewGraph("npm", list, projectlane.Hosts{})
	if err != nil {
		t.Fatal(err)
	}
	if verdict := projectlane.CheckBindable(graph, nil); !verdict.Bound || len(graph.Occurrences) != 3 {
		t.Errorf("%+v %+v", graph.Occurrences, verdict)
	}
	// The patched package of the root is the registry's below its patch.
	if places := graph.Places("", "left"); !slices.Equal(places, []string{"left@npm:1.0.0", "left@npm:1.0.0 as second"}) {
		t.Errorf("%q", places)
	}
	lock, err := readLockfile(lockOf(strings.Replace(planLock, "  conditions: os=darwin\n", "", 1)))
	if err != nil {
		t.Fatal(err)
	}
	graph, _ = projectlane.NewGraph("npm", artifacts(lock, nil, projectlane.Registries{Default: publicServer}), projectlane.Hosts{})
	if verdict := projectlane.CheckBindable(graph, nil); verdict.Bound || verdict.Unbound[0].Reason != projectlane.ReasonIntegrityMissing {
		t.Errorf("a package for every platform without a checksum is bound: %+v", verdict)
	}
}

func TestAPackageAndItsAliasAreTwoAnswers(t *testing.T) {
	var list []projectlane.Artifact
	for version, alias := range map[string]string{"1.0.0": "second", "1.1.0": ""} {
		list = append(list, projectlane.Artifact{Name: "left", Alias: alias, Version: version, Path: "left@npm:" + version, NamedBy: []string{""},
			Source: publicServer + "/left/-/left-" + version + ".tgz", Hash: "10c0/" + strings.Repeat("a", 128)})
	}
	graph, err := projectlane.NewGraph("npm", list, projectlane.Hosts{})
	if err != nil {
		t.Fatal(err)
	}
	roots := []projectlane.NamedRoot{{Name: "left", Version: "1.0.0"}, {Name: "left", Version: "1.1.0"}}
	if tied, untied := lane.Tie(graph, roots, nil); len(tied) != 2 || len(untied) != 0 {
		t.Errorf("%+v %+v", tied, untied)
	}
}

func TestAnArchiveOfYarnsNameIsThePublicRegistrys(t *testing.T) {
	for from, want := range map[string]string{
		"https://registry.yarnpkg.com/a/-/a-1.0.0.tgz":          "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
		"https://registry.yarnpkg.com.evil.example/a-1.tgz":     "https://registry.yarnpkg.com.evil.example/a-1.tgz",
		"https://u:p@registry.yarnpkg.com/a/-/a-1.0.0.tgz":      "https://u:p@registry.yarnpkg.com/a/-/a-1.0.0.tgz",
		"https://npm.acme.example/@acme/a/-/a-1.0.0.tgz":        "https://npm.acme.example/@acme/a/-/a-1.0.0.tgz",
		"http://registry.yarnpkg.com/a/-/a-1.0.0.tgz":           "http://registry.yarnpkg.com/a/-/a-1.0.0.tgz",
		"https://registry.npmjs.org/a/-/a-1.0.0.tgz":            "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
		"https://registry.yarnpkg.com:8443/a/-/a-1.0.0.tgz":     "https://registry.yarnpkg.com:8443/a/-/a-1.0.0.tgz",
		"https://registry.yarnpkg.com@evil.example/a-1.0.0.tgz": "https://registry.yarnpkg.com@evil.example/a-1.0.0.tgz",
	} {
		if got := publicArchive(from); got != want {
			t.Errorf("%s: %s", from, got)
		}
	}
}

func install(t *testing.T, dir string, packages map[string]string) string {
	t.Helper()
	for at, name := range packages {
		put(t, dir+"/node_modules/"+at+"/package.json", `{"name":"`+name+`","version":"1.0.0"}`, 0o644)
	}
	if err := os.Symlink("../a", dir+"/node_modules/a"); err != nil {
		t.Fatal(err)
	}
	put(t, dir+"/node_modules/"+stateFile, "", 0o644)
	return dir + "/node_modules"
}

func TestTheInstalledTreeIsHeldToThePlan(t *testing.T) {
	c := &command{line: line{verb: "install"}, plan: planOf(t), members: []member{{"a", "a"}}}
	good := map[string]string{"left": "left", "second": "left"}
	report, err := c.verify(t.Context(), map[string]string{"": install(t, t.TempDir(), good)})
	if err != nil || len(report.Problems) != 0 || report.Absent != 1 || report.Checked != 1 {
		t.Fatalf("%+v %v", report, err)
	}
	if want := []projectlane.TreePresent{{Name: "left", Version: "1.0.0", Path: "left@npm:1.0.0"}}; !reflect.DeepEqual(report.Present, want) {
		t.Errorf("%+v", report.Present)
	}
	for what, packages := range map[string]map[string]string{
		"a missing package":  {"left": "left"},
		"another package":    {"left": "right", "second": "left"},
		"a package too many": {"left": "left", "second": "left", "more": "more"},
	} {
		if report, err := c.verify(t.Context(), map[string]string{"": install(t, t.TempDir(), packages)}); err != nil || len(report.Problems) == 0 {
			t.Errorf("%s passes: %v", what, err)
		}
	}
}

func TestFocusInstallsTheNamedWorkspacesAndTheirOwn(t *testing.T) {
	c := &command{line: line{verb: "focus", operands: []string{"a"}}, plan: planOf(t), members: []member{{"a", "a"}}}
	if got := c.selected(); !reflect.DeepEqual(got, map[string]bool{"a@workspace:a": true}) {
		t.Errorf("%+v", got)
	}
	c.line = line{verb: "focus"}
	if got := c.selected(); len(got) != 2 {
		t.Errorf("the root needs a, and gets %+v", got)
	}
	c.within = "a/src"
	if got := c.selected(); !reflect.DeepEqual(got, map[string]bool{"a@workspace:a": true}) {
		t.Errorf("%+v", got)
	}
}

func TestAWindowOfTheProjectIsReadInMinutes(t *testing.T) {
	for text, want := range map[string]int{"1440": 1440, "1d": 1440, "2h": 120, "3m": 3, "1w": 10080, "0": 0, "": 0, "soon": 0} {
		if got := minutes(text); got != want {
			t.Errorf("%q: %d", text, got)
		}
	}
}

func TestYarnNamesThePackagesItHoldsBack(t *testing.T) {
	for said, want := range map[string]string{
		`➤ YN0016: │ @s/young@npm:^1.0.0: All versions satisfying "^1.0.0" are quarantined`: "@s/young",
		`➤ YN0016: │ young@npm:next: The version for tag "next" is quarantined`:             "young",
		`➤ YN0035: │ young@npm:1.0.0: Package not found`:                                    "",
	} {
		got := ""
		if found := young.FindStringSubmatch(said); found != nil {
			got = found[1]
		}
		if got != want {
			t.Errorf("%s: %q", said, got)
		}
	}
}
