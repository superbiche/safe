package bun

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/tomlread"
)

func TestTheWordsOfACommandAreReadAsBunReadsThem(t *testing.T) {
	line := func(text string) commandLine { return parse(strings.Fields(text)) }
	for text, verb := range map[string]string{
		"install": "install", "i": "install", "ci": "ci", "add x@1.0.0": "add", "a x": "add", "install x@1.0.0": "add", "i -d x": "add", "update": "update", "up x": "update",
		"remove x": "remove", "rm x": "remove", "r x": "remove", "--silent install": "install", "add -- x": "add", "--cwd=a install": "install",
		// Bun has other meanings for these, or none.
		"upgrade": "", "uninstall x": "", "pm trust x": "", "run build": "", "x tool": "", "create a": "", "": "", "--version": "", "add --help": "", "install -h": "",
	} {
		c := line(text)
		if c.verb != verb {
			t.Errorf("%q is %q, not %q", text, c.verb, verb)
		}
		if verb != "" && c.refused != "" {
			t.Errorf("%q is refused: %s", text, c.refused)
		}
	}
	for text, want := range map[string]string{
		"install --new-option": "--new-option", "update -i": "-i", "ci x": "naming packages", "install --config=x": "--config", "install --filter": "without its value",
		"install --minimum-release-age=soon": "--minimum-release-age=soon", "add --analyze x": "--analyze", "remove --exact x": "--exact", "add --frozen-lockfile x": "--frozen-lockfile", "install --omit=all": "--omit",
	} {
		if c := line(text); !strings.Contains(c.refused, want) {
			t.Errorf("%q: %q does not name %q", text, c.refused, want)
		}
	}
	c := line("add -DE x@1.0.0 --cwd a --linker=hoisted y --registry=https://r.test --minimum-release-age 60 --minimum-release-age-excludes=a,b")
	if !slices.Equal(c.specs, []string{"x@1.0.0", "y"}) || !slices.Equal(c.projected, []string{"-D", "-E"}) || !slices.Equal(c.both, []string{"--linker=hoisted"}) || c.dir != "a" || c.registry != "https://r.test" ||
		c.window != 60 || !slices.Equal(c.exempt, []string{"a", "b"}) {
		t.Errorf("an add is read as %+v", c)
	}
	if c = line("install -p --omit optional"); !c.frozen || c.groups() != (groups{peer: true}) || !slices.Equal(c.omitted(), []string{"--omit=dev", "--omit=optional"}) {
		t.Errorf("a production install is read as %+v", c)
	}
	if c = line("install --production --no-frozen-lockfile"); c.frozen || !c.thawed {
		t.Errorf("%+v", c)
	}
	if c = line("install -Fweb --filter=api"); !slices.Equal(c.widened, []string{"--filter=web", "--filter=api"}) || len(c.projected) > 0 {
		t.Errorf("a selection of an install is read as %+v", c)
	}
	if Covers([]string{"add", "-g", "x"}) != "" || !line("add -g x").global {
		t.Error("a global add is not seen")
	}
}

func TestAnArgumentNamesARegistryPackage(t *testing.T) {
	for arg, want := range map[string][]string{"x": {"x"}, "x@1.0.0": {"x"}, "@s/x@^1": {"@s/x"}, "a@npm:@s/x@1.0.0": {"a", "@s/x"}, "x@latest": {"x"}} {
		s, ok := argument(arg)
		if names, known := s.registry(); !ok || !known || !slices.Equal(names, want) {
			t.Errorf("%s names %v (%v, %v), not %v", arg, names, ok, known, want)
		}
	}
	for _, arg := range []string{"./local", "github:a/b", "a/b", "https://x.test/a.tgz", "x@file:./x", "x@git+ssh://git@x.test/y", "x@", "../up"} {
		s, ok := argument(arg)
		if _, known := s.registry(); ok && known {
			t.Errorf("%s is taken for a registry package", arg)
		}
	}
}

const sample = `{
  "lockfileVersion": 1,
  "configVersion": 1,
  "workspaces": {
    "": { "name": "root", "dependencies": { "left": "1.0.1", "dup": "1.0.0", "second": "npm:left@1.0.0", }, "devDependencies": { "tool": "1.0.0", }, "optionalDependencies": { "mac": "1.0.0", }, },
    "pk/a": { "name": "@w/a", "version": "1.0.0", "dependencies": { "left": "1.0.0", }, "peerDependencies": { "peer": "*", }, },
  },
  "trustedDependencies": [ "dup", ],
  "packages": {
    "@w/a": ["@w/a@workspace:pk/a"],

    "dup": ["dup@1.0.0", "", { "dependencies": { "left": "1.0.0", "in": "2.0.0" }, "peerDependencies": { "peer": "*", "gone": "*" }, "optionalPeers": ["gone"] }, "sha512-ZHVw"],

    "left": ["left@1.0.1", "", {}, "sha512-bGVmdA=="],

    "mac": ["mac@1.0.0", "", { "dependencies": { "only": "1.0.0" }, "os": "none" }, "sha512-bWFj"],

    "only": ["only@1.0.0", "", {}, "sha512-b25seQ=="],

    "peer": ["peer@1.0.0", "https://npm.acme.test/", {}, "sha512-cGVlcg=="],

    "second": ["left@1.0.0", "", {}, "sha512-b2xk"],

    "tool": ["tool@1.0.0", "", {}, "sha512-dG9vbA=="],

    "@w/a/left": ["left@1.0.0", "", {}, "sha512-b2xk"],

    "dup/in": ["in@2.0.0", "", { "bundled": true }, "sha512-aW4="],

    "dup/left": ["left@1.0.0", "", {}, "sha512-b2xk"],
  }
}
`

func readSample(t *testing.T) *lockfile {
	t.Helper()
	l, err := readLockfile([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestALockfileIsReadAsBunWritesIt(t *testing.T) {
	l := readSample(t)
	if doubts := l.doubts(); len(doubts) > 0 {
		t.Errorf("doubts: %v", doubts)
	}
	if missing := l.gap(); missing != "" {
		t.Errorf("a gap: %s", missing)
	}
	if !slices.Equal(l.dirs(), []string{"pk/a"}) || !slices.Equal(l.names(), []string{"dup", "in", "left", "mac", "only", "peer", "tool"}) || !slices.Equal(l.bundlers(), []string{"dup"}) {
		t.Errorf("%v %v %v", l.dirs(), l.names(), l.bundlers())
	}
	for from, want := range map[string]string{"": "left", "@w/a": "@w/a/left", "dup": "dup/left", "tool": "left"} {
		if key, ok := l.find(from, "left"); !ok || key != want {
			t.Errorf("left from %q is %q, not %q", from, key, want)
		}
	}
	list := map[string]projectlane.Artifact{}
	for _, a := range l.artifacts(projectlane.Registries{Default: publicRegistry}) {
		list[a.Path] = a
	}
	want := projectlane.Artifact{Name: "left", Version: "1.0.0", Alias: "second", Kind: projectlane.KindRegistry, Hash: "sha512-b2xk", Source: "https://registry.npmjs.org/left/-/left-1.0.0.tgz", Path: "node_modules/second", NamedBy: []string{""}}
	if !reflect.DeepEqual(list["node_modules/second"], want) {
		t.Errorf("an alias is %+v", list["node_modules/second"])
	}
	if a := list["node_modules/peer"]; a.Source != "https://npm.acme.test/peer/-/peer-1.0.0.tgz" || !slices.Equal(a.NamedBy, []string{"pk/a"}) {
		t.Errorf("a package of another registry is %+v", a)
	}
	if !list["node_modules/tool"].Dev || list["node_modules/left"].Dev || !list["node_modules/mac"].Optional || !list["node_modules/only"].Optional || list["node_modules/dup"].Optional {
		t.Error("the groups are not told")
	}
}

func TestALockfileThatCannotBeHeldToIsSaid(t *testing.T) {
	for name, change := range map[string][2]string{
		"an integrity hash": {`"sha512-dG9vbA=="`, `""`},
		"no registry":       {`["tool@1.0.0", "", {}, "sha512-dG9vbA=="]`, `["tool@github:a/tool#abc", {}, "a-tool-abc"]`},
		"a new member":      {`"configVersion": 1,`, `"configVersion": 1, "novel": {},`},
		"a workspace":       {`"@w/a@workspace:pk/a"`, `"@w/a@workspace:pk/b"`},
	} {
		text := strings.Replace(sample, change[0], change[1], 1)
		l, err := readLockfile([]byte(text))
		if text == sample || err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(l.doubts()) == 0 {
			t.Errorf("%s: no doubt", name)
		}
	}
	for name, change := range map[string][2]string{
		"a package twice":     {`"left": ["left@1.0.1"`, `"tool": ["left@1.0.1"`},
		"a comment":           {`"configVersion": 1,`, `// "configVersion": 1,`},
		"two commas":          {`"configVersion": 1,`, `"configVersion": 1,,`},
		"another format":      {`"lockfileVersion": 1`, `"lockfileVersion": 9`},
		"no version":          {`"lockfileVersion": 1,`, ``},
		"a folder further up": {`"pk/a": {`, `"../a": {`},
		"nothing at all":      {sample, ``},
	} {
		if _, err := readLockfile([]byte(strings.Replace(sample, change[0], change[1], 1))); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	l, err := readLockfile([]byte(strings.Replace(sample, `"dup/left": ["left@1.0.0", "", {}, "sha512-b2xk"],`, "", 1)))
	if err != nil || l.gap() != "" {
		t.Errorf("a name that a package further up answers is a gap: %v", err)
	}
	if l, err = readLockfile([]byte(strings.Replace(sample, `"tool": ["tool@1.0.0", "", {}, "sha512-dG9vbA=="],`, "", 1))); err != nil || l.gap() != "tool" {
		t.Errorf("a missing package is no gap: %v", err)
	}
}

func TestThePlanOfATree(t *testing.T) {
	l := readSample(t)
	p := l.plan(everything, false)
	if len(p.Packages) != 10 || !slices.Equal(p.Packages["dup"].Bundled, []string{"in"}) {
		t.Errorf("the packages: %+v", p.Packages)
	}
	if !p.Packages["mac"].MayBeAbsent || p.Packages["tool"].MayBeAbsent {
		t.Error("a package of another platform can be absent, and no other one")
	}
	for _, edge := range p.Projects["pk/a"] {
		if edge.Name == "peer" && !slices.Equal(edge.Any, []string{"peer"}) || edge.Name == "left" && edge.ID != "@w/a/left" {
			t.Errorf("a workspace needs %+v", edge)
		}
	}
	p = l.plan(groups{peer: true}, false)
	if _, in := p.Packages["tool"]; in {
		t.Error("a development dependency is in a production tree")
	}
	if _, in := p.Packages["mac"]; in {
		t.Error("an optional dependency is in a tree without them")
	}
}

func TestBunfigIsKeptAsFarAsItSaysWhatIsInstalled(t *testing.T) {
	s, err := readBunfig([]byte(`
preload = ["./x.ts"]
[install]
registry = "https://registry.npmjs.org/"
linker = "isolated"
exact = true
peer = false
auto = "disable"
minimumReleaseAge = 600
minimumReleaseAgeExcludes = ["a"]
publicHoistPattern = ["*types*"]
[install.scopes]
acme = { url = "https://npm.acme.test/", token = "literal" }
"@other" = "https://npm.acme.test/other"
[install.cache]
dir = "x"
[test]
coverage = true
`), false)
	if err != nil || len(s.doubts) > 0 {
		t.Fatalf("%v %v", err, s.doubts)
	}
	if s.window != 600 || !slices.Equal(s.exempt, []string{"a"}) || !slices.Equal(s.without, []string{"peer"}) || s.scopes["@acme"].token != "literal" || s.scopes["@other"].url != "https://npm.acme.test/other" {
		t.Errorf("%+v", s)
	}
	s.public()
	written, err := tomlread.Parse(s.config(60, []string{"b"}))
	if err != nil {
		t.Fatalf("%v in %s", err, s.config(60, nil))
	}
	want := tomlread.Table{"install": tomlread.Table{"exact": true, "linker": "isolated", "publicHoistPattern": []any{"*types*"}, "minimumReleaseAge": int64(60), "minimumReleaseAgeExcludes": []any{"b"}, "registry": publicRegistry,
		"scopes": tomlread.Table{"@acme": tomlread.Table{"url": "https://npm.acme.test/", "token": "literal"}, "@other": "https://npm.acme.test/other"}}}
	if !reflect.DeepEqual(written, want) {
		t.Errorf("the lane writes %v", written)
	}
	for text, doubt := range map[string]string{
		"[install.security]\nscanner = \"x\"":            "security scanner",
		"[install]\nnovel = 1":                           "install.novel",
		"[install]\nlinker = \"pnp\"":                    "install.linker",
		"[install]\nglobalStore = true":                  "install.globalStore",
		"[install]\nsaveTextLockfile = false":            "install.saveTextLockfile",
		"[install.lockfile]\nsave = false":               "install.lockfile",
		"[install]\ndryRun = true":                       "install.dryRun",
		"[install]\nregistry = \"$WHERE\"":               "address comes from the environment",
		"[install.scopes]\na = {url=\"u\",token=\"$T\"}": "variable T",
		"[install]\ncafile = \"/etc/ca.pem\"":            "certificate authority",
		"[install]\nminimumReleaseAge = \"1d\"":          "install.minimumReleaseAge",
		"install = 1":                                    "not a table",
	} {
		if s, err := readBunfig([]byte(text), false); err != nil || !strings.Contains(strings.Join(s.doubts, "\n"), doubt) {
			t.Errorf("%q: %v %v does not name %q", text, err, s.doubts, doubt)
		}
	}
	if s, err = readBunfig([]byte("[install]\ncafile = \"/etc/ca.pem\"\n[install.scopes]\na = {url=\"u\",token=\"$ACME_TOKEN\"}"), true); err != nil || len(s.doubts) > 0 || !slices.Equal(s.carries, []string{"ACME_TOKEN"}) {
		t.Errorf("the operator's own file: %v %+v", err, s)
	}
	if s, _ = readBunfig([]byte("[install.scopes]\na = {url=\"u\",token=\"$LD_PRELOAD\"}"), true); len(s.doubts) == 0 || len(s.carries) > 0 {
		t.Error("a variable that steers programs is carried")
	}
}

func TestAnNpmrcGivesRegistriesAndCredentials(t *testing.T) {
	text := "; a comment\nregistry=https://registry.npmjs.org/\n@acme:registry = https://npm.acme.test\n//npm.acme.test/:_authToken=${ACME_TOKEN}\nfund=false\nomit=dev, optional\nsave-exact=true\n"
	s := readNpmrc([]byte(text), true)
	if len(s.doubts) > 0 || s.registry.url != "https://registry.npmjs.org/" || s.scopes["@acme"].url != "https://npm.acme.test" || !slices.Equal(s.carries, []string{"ACME_TOKEN"}) || !slices.Equal(s.without, []string{"dev", "optional"}) || s.passed["exact"] != true {
		t.Errorf("%+v", s)
	}
	if got := string(s.npmrc()); got != "//npm.acme.test/:_authToken=${ACME_TOKEN}\n" {
		t.Errorf("the lane writes %q", got)
	}
	if s = readNpmrc([]byte(text), false); len(s.doubts) != 1 || len(s.carries) > 0 {
		t.Errorf("a project has a variable carried: %+v", s)
	}
	for _, line := range []string{"registry=${WHERE}", "//x/:certfile=/x", "${A}=1", "node-linker=pnp", "dry-run=true", "hoist-pattern[]=x", "//x/:_authToken=${A:-b}", "cafile=ca.pem"} {
		if s := readNpmrc([]byte(line), true); len(s.doubts) == 0 {
			t.Errorf("%q: no doubt", line)
		}
	}
}

func TestANearerFileComesFirst(t *testing.T) {
	far, near := noSettings(), noSettings()
	far.registry, far.window, far.scopes["@a"], far.scopes["@b"] = &server{url: "far"}, 5, server{url: "far", token: "t"}, server{url: "far"}
	near.scopes["@a"], near.frozen = server{url: "near"}, true
	all := near.over(far)
	// The credential of one registry never goes to another one.
	if all.registry.url != "far" || all.window != 5 || all.scopes["@a"] != (server{url: "near"}) || all.scopes["@b"].url != "far" || !all.frozen {
		t.Errorf("%+v", all)
	}
	if far.scopes["@a"].url != "far" {
		t.Error("the farther settings have changed")
	}
}
