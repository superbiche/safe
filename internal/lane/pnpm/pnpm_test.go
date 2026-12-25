package pnpm

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/projectlane"
)

func TestParse(t *testing.T) {
	words := func(line string) commandLine { return parse(strings.Fields(line)) }
	// A word that is not pnpm's own help keeps the command in the lane.
	for _, line := range []string{"add x -- --help", "add x --unknown -h"} {
		if c := words(line); c.verb != "add" || c.refused == "" {
			t.Errorf("%q is %q, refused: %q", line, c.verb, c.refused)
		}
	}
	if c := words("add x --config.tag=next"); c.refused != "" {
		t.Error("another tag than latest is refused:", c.refused)
	}
	for line, verb := range map[string]string{
		"install": "install", "i": "install", "add x@1.0.0": "add", "install x@1.0.0": "add", "i -D x": "add", "up": "update", "upgrade x": "update", "un x": "remove", "rm x": "remove",
		"uni x": "remove", "dedupe": "dedupe", "prune --prod": "prune", "ci": "ci", "clean-install": "ci", "it": "install-test", "-C packages/a add x": "add", "add -- x": "add", "--filter w... install": "install",
		"--reporter silent update": "update", "recursive install": "install", "m add x": "add",
		// How or where the packages are put down, or a source that is judged.
		"install --store-dir /tmp/x --offline --cpu=arm64 --ignore-scripts=false": "install", "install --filter [origin/main]": "install", "update -i": "update",
		"add --allow-build=x x": "add", "add --prod x --config.registry=https://x --@s:registry https://y": "add", "install --config.offline=true --config.nodeLinker=pnp": "install",
		"add x --userconfig f --no-proxy z": "add",
		// Not the lane's: the gate has them as before.
		"import": "", "run build": "", "exec x": "", "dlx x": "", "audit --fix": "", "": "", "--version": "",
		"add --help": "", "install -h": "", "add -h x": "", "-r update --help": "", "install --version": "", "update --tag -h x": "update",
	} {
		c := words(line)
		if c.verb != verb {
			t.Errorf("%q is %q, not %q", line, c.verb, verb)
		}
		if verb != "" && c.refused != "" {
			t.Errorf("%q is refused: %s", line, c.refused)
		}
	}
	for line, want := range map[string]string{
		"add x -- --y": "a dash", "ci x": "naming packages", "install --filter": "without its value", "add --lockfile-dir .. x": "--lockfile-dir", "install --new-option": "--new-option",
		"install --config.pnpmfile=x": "--pnpmfile", "install --lockfile=false": "--no-lockfile", "add --config x": "a configuration dependency", "remove --save-exact x": "--save-exact",
		"update -i --filter [main]": "changed in git", "install --env-file=x": "--env-file",
		"install --config.//registry.npmjs.org/:tokenHelper=/tmp/h.sh":  "tokenHelper",
		"install --config.//registry.npmjs.org/:token-helper=/tmp/h.sh": "token-helper",
		"install --config.//registry.npmjs.org/:TOKEN_HELPER=/tmp/h.sh": "TOKEN_HELPER",
		"install --config.tokenHelper=/tmp/h.sh":                        "token-helper",
		"install --config.//registry.npmjs.org/:strict-ssl=false":       "strict-ssl",
	} {
		if c := words(line); !strings.Contains(c.refused, want) {
			t.Errorf("%q: %q does not name %q", line, c.refused, want)
		}
	}
	if c := words("install --config.//registry.npmjs.org/:tokenHelper=/tmp/h.sh"); !c.startup {
		t.Error("a command-line tokenHelper is not marked as a start-up input")
	}
	if c := words("install --config.//registry.npmjs.org/:_authToken=tok"); c.refused != "" || len(c.settings) != 1 {
		t.Errorf("a registry token setting is refused: %+v", c)
	}
	c := words("-C a add --save-exact -D x@1.0.0 --filter=w y@2.0.0 --reporter=silent -r")
	if c.dir != "a" || !slices.Equal(c.specs, []string{"x@1.0.0", "y@2.0.0"}) || !slices.Equal(c.projected, []string{"--save-exact", "-D", "--recursive"}) || !slices.Equal(c.filters, []string{"--filter=w"}) || c.inGit {
		t.Errorf("an add is read as %+v", c)
	}
	if c = words("-F w -r install --prod"); !slices.Equal(c.placed, []string{"--filter=w"}) || len(c.projected) > 0 || c.groups() != (groups{prod: true, optional: true}) || !slices.Equal(c.groupFlags(), []string{"--prod"}) {
		t.Errorf("a selection of an install is read as %+v", c)
	}
	if c = words("add x --filter ...[main]"); !c.inGit || c.refused != "" {
		t.Errorf("%+v", c)
	}
	c = words("ci -C a --store-dir /s --offline --prod --config.nodeLinker=hoisted --no-hoist --config.auto-install-peers --reporter=silent")
	if got, want := strings.Join(c.install(), " "), "ci --frozen-lockfile --ignore-scripts --ignore-pnpmfile --dir=a --prod --config.node-linker=hoisted --config.hoist=false --config.auto-install-peers=true --store-dir=/s --offline --reporter=silent"; got != want {
		t.Errorf("pnpm installs with\n%s\nnot\n%s", got, want)
	}
	if c = words("add x --offline --no-ignore-scripts"); !c.scripts || len(c.placed) > 0 || !c.offline {
		t.Errorf("scripts flag should stay in the lane: %+v", c)
	}
	if c = words("install --store-dir /s --no-ignore-scripts --no-verify-store-integrity --ignore-workspace"); !slices.Contains(c.install(), "--frozen-lockfile") ||
		!slices.Contains(c.install(), "--ignore-scripts") || !slices.Contains(c.install(), "--ignore-pnpmfile") ||
		slices.Contains(c.install(), "--no-frozen-lockfile") || slices.Contains(c.install(), "--no-verify-store-integrity") {
		t.Errorf("post-judgement install flags weakened: %v", c.install())
	}
	if c = words("add -g x"); !c.global {
		t.Error("a global add is not seen")
	}
	if c = words("install --no-frozen-lockfile --lockfile-only"); !c.notFrozen || !c.lockOnly || c.frozen {
		t.Errorf("%+v", c)
	}
	if c = words("install --frozen-lockfile=false"); !c.notFrozen || c.frozen {
		t.Errorf("%+v", c)
	}
	if c = words("install --dev"); c.groups() != (groups{dev: true}) {
		t.Errorf("%+v", c.groups())
	}
}

func TestWorkspaceFile(t *testing.T) {
	w, err := readWorkspace([]byte(`packages:
  - packages/*
  - '!packages/old'
catalog:
  react: ^18.0.0
catalogs:
  next:
    react: 19.0.0
overrides:
  a>@s/b@1: 2.0.0
  c: '-'
packageExtensions:
  d@1:
    peerDependencies:
      e: '*'
patchedDependencies:
  f@1.0.0: patches/f.patch
allowBuilds:
  esbuild: true
  core-js: false
supportedArchitectures:
  os: [current, darwin]
nodeLinker: hoisted
`))
	if err != nil || len(w.doubts) > 0 {
		t.Fatal(err, w.doubts)
	}
	want := []spec{{"catalog", "react", "^18.0.0"}, {"catalog", "react", "19.0.0"}, {"override", "@s/b", "2.0.0"}, {"override", "c", "-"}, {"package extension", "e", "*"}}
	if !reflect.DeepEqual(w.specs, want) || !slices.Equal(w.patches, []string{"patches/f.patch"}) || !slices.Equal(w.allowed, []string{"esbuild"}) || !w.foreign || len(w.patterns) != 2 {
		t.Errorf("%+v", w)
	}
	for text, doubt := range map[string]string{
		"configDependencies:\n  x: 1.0.0+sha512-aa\n": "configDependencies", "settingOfTomorrow: true\n": "settingOfTomorrow", "nodeLinker: other\n": "nodeLinker: other",
		"injectWorkspacePackages: true\n": "injectWorkspacePackages", "patchedDependencies:\n  a: ../a.patch\n": "no file of the project",
		"registries:\n  default: https://evil.test/\n": "default registry", "- a\n": "not a map", "catalog: [a]\n": "not a map", "pnpmfile: x.cjs\n": "pnpmfile",
	} {
		if w, err := readWorkspace([]byte(text)); err != nil || !strings.Contains(strings.Join(w.doubts, "\n"), doubt) {
			t.Errorf("%q: %v %q", text, err, w.doubts)
		}
	}
	for _, text := range []string{"nodeLinker: pnp\n", "enableGlobalVirtualStore: true\n", "virtualStoreDir: ../x\n", "symlink: false\n"} {
		if w, err := readWorkspace([]byte(text)); err != nil || len(w.doubts) > 0 || len(w.placed) != 1 {
			t.Errorf("%q is judged, and pnpm installs: %v %+v", text, err, w)
		}
	}
	if w, err := readWorkspace(nil); err != nil || len(w.doubts) > 0 {
		t.Error("an empty file is in doubt", err, w.doubts)
	}
}

func TestGroupedSettings(t *testing.T) {
	w, err := readWorkspace([]byte("overrides:\n  rules:\n    a: 1.0.0\n  unused: warn\ncatalog:\n  entries:\n    b: 2.0.0\n  unused: ignore\n" +
		"permissions:\n  esbuild:\n    build: true\n    skills: false\npatchedDependencies:\n  c@1.0.0:\n    path: patches/c.patch\n    fixes: [GHSA-1]\n  unused: warn\nskills:\n  dirs: []\n"))
	if err != nil || len(w.doubts) > 0 || !reflect.DeepEqual(w.specs, []spec{{"catalog", "b", "2.0.0"}, {"override", "a", "1.0.0"}}) || !slices.Equal(w.allowed, []string{"esbuild"}) || !slices.Equal(w.patches, []string{"patches/c.patch"}) {
		t.Errorf("%v %+v", err, w)
	}
	for _, text := range []string{"permissions:\n  a:\n    skills: true\n", "permissions:\n  a:\n    skills: [x]\n", "skills:\n  dirs: [.claude/skills]\n", "python:\n  enabled: true\n", "cargo:\n  enabled: true\n",
		"overrides:\n  a:\n    b: 1\n", "patchedDependencies:\n  include: [x]\n", "registries:\n  https://x.test/:\n    scopes: ['@a']\n", "runtimeOnFail: download\n", "nodeLinker:\n  type: loaded\n", "strictSsl: false\n", "blockExoticSubdeps: false\n"} {
		if w, err := readWorkspace([]byte(text)); err != nil || len(w.doubts) == 0 {
			t.Errorf("%q is followed: %v", text, err)
		}
	}
}

func TestFollows(t *testing.T) {
	for name, want := range map[string]bool{
		"python_enabled": false, "node_linker": true, "minimum_release_age": true, "offline": false, "tag": true,
		"global_pnpmfile": false, "https_proxy": true, "modules_dir": false, "of_tomorrow": false,
		"//registry.npmjs.org/:_authToken": true, "//127.0.0.1:4873/:_authToken": true,
		"//registry.npmjs.org/:tokenHelper": false, "//127.0.0.1:4873/:token-helper": false,
		"//registry.npmjs.org/:strict-ssl": false, "@acme:registry": true,
	} {
		key := name
		if !strings.Contains(key, ":") {
			key = camel(name)
		}
		if follows(key) != want {
			t.Errorf("%s (%s) is followed: %v", name, key, !want)
		}
	}
}

func TestManifest(t *testing.T) {
	m, err := readManifest([]byte(`{"name":"a","bin":{"b":"./cli.js"},"packageManager":"pnpm@12.1.0+sha512.abc","dependencies":{"x":"1"},"resolutions":{"y/z":"2"}}`))
	if err != nil || m.manager != "pnpm" || m.pin != "12.1.0" || !slices.Equal(m.bins, []string{"./cli.js"}) || !reflect.DeepEqual(m.specs, []spec{{"dependencies", "x", "1"}, {"resolutions", "z", "2"}}) {
		t.Errorf("%v %+v", err, m)
	}
	if m, _ = readManifest([]byte(`{"devEngines":{"packageManager":{"name":"yarn","version":"4"}}}`)); m.manager != "yarn" {
		t.Errorf("%+v", m)
	}
	if m, _ = readManifest([]byte(`{"dependenciesMeta":{"x":{"injected":true}}}`)); len(m.doubts) != 1 {
		t.Errorf("an injected dependency is not in doubt: %+v", m)
	}
	for _, text := range []string{`{"dependenciesMeta":{"x":{"tool":true}}}`, `{"devEngines":{"runtime":{"name":"node","version":"24","onFail":"download"}}}`, `{"engines":{"runtime":[{"name":"node","version":"24","onFail": "download"}]}}`} {
		if m, err := readManifest([]byte(text)); err != nil || len(m.doubts) != 1 {
			t.Errorf("%s is followed: %v", text, err)
		}
	}
	for _, text := range []string{`{"dependencies":{"x":"1","x":"2"}}`, `{"dependencies":{"x":1}}`, `[]`, `{`} {
		if _, err := readManifest([]byte(text)); err == nil {
			t.Errorf("%s is read", text)
		}
	}
}

func TestSpecRegistry(t *testing.T) {
	for value, names := range map[string]string{"^1.0.0": "a", "latest": "a", "": "a", "npm:b@1.0.0": "a b", "catalog:": "a", "catalog:x": "a", "workspace:*": "", "workspace:../x": ""} {
		if got, ok := (spec{"dependencies", "a", value}).registry(); !ok || strings.Join(got, " ") != names {
			t.Errorf("%q: %v %v", value, got, ok)
		}
	}
	for _, value := range []string{"git+https://x.test/a.git", "github:a/b", "a/b", "https://x.test/a.tgz", "file:../a", "link:../a", "../a"} {
		if names, ok := (spec{"dependencies", "a", value}).registry(); ok {
			t.Errorf("%q is taken for a registry package: %v", value, names)
		}
	}
}

func TestMembers(t *testing.T) {
	list, bad := patterns([]string{"packages/*", "apps/**", "!apps/**/test", "tools/a-*"})
	if bad != "" {
		t.Fatal(bad)
	}
	for dir, want := range map[string]bool{"packages/a": true, "packages/a/b": false, "packages": false, "apps": true, "apps/x/y": true, "apps/x/test": false, "tools/a-b": true, "tools/b": false, "packages/.hidden": false} {
		if member(list, dir, false) != want {
			t.Errorf("%s is a workspace: %v", dir, !want)
		}
	}
	if !member(list, "tools", true) || member(list, "docs", true) {
		t.Error("the walk goes to the wrong directories")
	}
	for _, text := range []string{"../x", "/x", "a/{b,c}", "a/[bc]", "a/b**"} {
		if _, bad := patterns([]string{text}); bad == "" {
			t.Errorf("%s is followed", text)
		}
	}
}

const someLock = `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      a:
        specifier: ^1.0.0
        version: 1.0.0(p@2.0.0)
      al:
        specifier: npm:c@2.0.0
        version: c@2.0.0
    devDependencies:
      only-dev:
        specifier: 1.0.0
        version: 1.0.0

  packages/w:
    dependencies:
      root:
        specifier: workspace:*
        version: link:../..
      x:
        specifier: workspace:*
        version: link:../x

  packages/x: {}

packages:

  '@s/native@1.0.0':
    resolution: {integrity: sha512-aaaa}
    os: [none]

  a@1.0.0:
    resolution: {integrity: sha512-bbbb}
    peerDependencies:
      p: '*'

  c@2.0.0:
    resolution: {integrity: sha512-cccc}

  only-dev@1.0.0:
    resolution: {integrity: sha512-dddd}

  p@2.0.0:
    resolution: {integrity: sha512-eeee}

snapshots:

  '@s/native@1.0.0':
    optional: true

  a@1.0.0(p@2.0.0):
    dependencies:
      p: 2.0.0
    optionalDependencies:
      '@s/native': 1.0.0

  c@2.0.0: {}

  only-dev@1.0.0: {}

  p@2.0.0: {}
`

func TestLockfile(t *testing.T) {
	l, err := readLockfile([]byte(someLock))
	if err != nil {
		t.Fatal(err)
	}
	if doubts := l.doubts(); len(doubts) > 0 {
		t.Error(doubts)
	}
	if !slices.Equal(l.projects(), []string{"", "packages/w", "packages/x"}) {
		t.Error(l.projects())
	}
	from := registries{normal: "https://registry.npmjs.org/", scopes: map[string]string{"@s": "https://npm.acme.test/x"}}
	sources, dev, links := map[string]string{}, []string{}, 0
	for _, a := range l.artifacts(from) {
		if a.Kind == projectlane.KindLink {
			links++
			continue
		}
		sources[a.Name+" "+a.Alias] = a.Source
		if a.Dev {
			dev = append(dev, a.Name)
		}
	}
	want := map[string]string{"@s/native ": "https://npm.acme.test/x/@s/native/-/native-1.0.0.tgz", "a ": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "c ": "https://registry.npmjs.org/c/-/c-2.0.0.tgz",
		"c al": "https://registry.npmjs.org/c/-/c-2.0.0.tgz", "only-dev ": "https://registry.npmjs.org/only-dev/-/only-dev-1.0.0.tgz", "p ": "https://registry.npmjs.org/p/-/p-2.0.0.tgz"}
	if !reflect.DeepEqual(sources, want) || !slices.Equal(dev, []string{"only-dev"}) || links != 2 {
		t.Errorf("%v %v %d", sources, dev, links)
	}

	p := l.plan(groups{prod: true, optional: true}, platform{"linux", "x64", "glibc"})
	if native := p.Packages["@s/native@1.0.0"]; !native.MayBeAbsent {
		t.Error("a package for another platform has to be there")
	}
	if p.Packages["a@1.0.0(p@2.0.0)"].MayBeAbsent {
		t.Error("a package that is not optional may be absent")
	}
	if names := p.Projects[""]; len(names) != 2 || names[0].Name != "a" || names[1].Name != "al" {
		t.Errorf("without the development dependencies: %+v", names)
	}
	if w := p.Projects["packages/w"]; len(w) != 2 || w[0].ID != "" || w[1].ID != "packages/x" || !w[0].Workspace {
		t.Errorf("%+v", w)
	}
}

func TestLockfileDoubts(t *testing.T) {
	change := func(from, to string) string { return strings.Replace(someLock, from, to, 1) }
	for name, c := range map[string]struct{ text, doubt string }{
		"a git source":             {change("resolution: {integrity: sha512-cccc}", "resolution: {commit: abc, repo: https://x.test/c, type: git}"), "a git repository"},
		"an archive":               {change("resolution: {integrity: sha512-cccc}", "resolution: {integrity: sha512-cccc, tarball: https://x.test/c.tgz, gitHosted: true}"), "a git repository"},
		"a directory":              {change("resolution: {integrity: sha512-cccc}", "resolution: {directory: ../c, type: directory}"), "a file or a directory"},
		"a field of tomorrow":      {change("{integrity: sha512-cccc}", "{integrity: sha512-cccc, mirror: x}"), "does not know"},
		"no hash":                  {change("{integrity: sha512-cccc}", "{tarball: https://registry.npmjs.org/c/-/c-2.0.0.tgz}"), "no strong hash"},
		"a weak hash":              {change("sha512-cccc", "sha1-cccc"), "no strong hash"},
		"a pnpmfile":               {change("importers:", "pnpmfileChecksum: abc\n\nimporters:"), "pnpmfile"},
		"a link that leads astray": {change("link:../x", "link:../../../x"), "no workspace"},
	} {
		l, err := readLockfile([]byte(c.text))
		if err != nil {
			t.Errorf("%s: %v", name, err)
		} else if doubts := strings.Join(l.doubts(), "\n"); !strings.Contains(doubts, c.doubt) {
			t.Errorf("%s: %q", name, doubts)
		}
	}
	for name, text := range map[string]string{
		"no package behind a snapshot": change("  c@2.0.0: {}\n", "  c@2.0.0: {}\n\n  d@1.0.0: {}\n"), "no snapshot of a package": change("  c@2.0.0: {}\n", ""),
		"a dependency of nothing": change("p: 2.0.0", "p: 3.0.0"), "nothing": "",
	} {
		if _, err := readLockfile([]byte(text)); err == nil {
			t.Errorf("%s: it is read", name)
		}
	}
	// A workspace can do without a manifest at its root: the lane compares the
	// projects with those it found.
	if l, err := readLockfile([]byte(change("  .:", "  packages/y:"))); err != nil || slices.Contains(l.projects(), "") || !slices.Contains(l.projects(), "packages/y") {
		t.Error("a lockfile without the root project:", err)
	}
	if _, err := readLockfile([]byte(change("'9.0'", "'6.0'"))); !errors.Is(err, errLockVersion) {
		t.Error(err)
	}
}

// A lockfile can hold pnpm itself in a document before the project's.
func TestLockfileOfPnpmItself(t *testing.T) {
	l, err := readLockfile([]byte("---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    configDependencies: {}\n    packageManagerDependencies:\n      pnpm:\n        specifier: 12.1.0\n        version: 12.1.0\n\n---\n" + someLock))
	if err != nil || l.own == nil || len(l.packages) != 5 {
		t.Error(err, l)
	}
}

func TestPlatform(t *testing.T) {
	linux := platform{"linux", "x64", "glibc"}
	for _, c := range []struct {
		e    entry
		on   platform
		want bool
	}{
		{entry{os: []string{"darwin"}}, linux, true}, {entry{os: []string{"linux"}, cpu: []string{"x64"}, libc: []string{"glibc"}}, linux, false}, {entry{libc: []string{"musl"}}, linux, true},
		{entry{os: []string{"!win32"}}, linux, false}, {entry{os: []string{"!linux"}}, linux, true}, {entry{libc: []string{"musl"}}, platform{"linux", "x64", ""}, true}, {entry{}, platform{}, false},
	} {
		if c.on.excludes(c.e) != c.want {
			t.Errorf("%+v on %+v", c.e, c.on)
		}
	}
}

func TestInstalled(t *testing.T) {
	lock := func(importers, packages, snapshots string) *lockfile {
		l, err := readLockfile([]byte("lockfileVersion: '9.0'\nimporters:\n  .:\n" + importers + "packages:\n" + packages + "snapshots:\n" + snapshots))
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	const (
		a, b     = "    dependencies:\n      a: {specifier: 1.0.0, version: 1.0.0}\n", "    devDependencies:\n      b: {specifier: 1.0.0, version: 1.0.0}\n"
		pa, pb   = "  a@1.0.0:\n    resolution: {integrity: sha512-a}\n", "  b@1.0.0:\n    resolution: {integrity: sha512-b}\n"
		sa, sb   = "  a@1.0.0: {}\n", "  b@1.0.0: {}\n"
		anotherA = "  a@1.0.0:\n    resolution: {integrity: sha512-other}\n"
	)
	all, prod := groups{true, true, true}, groups{prod: true, optional: true}
	plan := lock(a+b, pa+pb, sa+sb)
	for _, c := range []struct {
		what string
		tree *lockfile
		g    groups
		want bool
	}{
		{"the same", plan, all, true}, {"without the development ones, as asked", lock(a, pa, sa), prod, true}, {"without them, not asked", lock(a, pa, sa), all, false},
		{"with them, not asked", plan, prod, false}, {"another archive", lock(a+b, anotherA+pb, sa+sb), all, false}, {"a package of an older lockfile", lock(a+b, pa+pb+"  c@1.0.0:\n    resolution: {integrity: sha512-c}\n", sa+sb+"  c@1.0.0: {}\n"), all, false},
	} {
		if got := plan.installed(c.tree, c.g); got != c.want {
			t.Errorf("%s: %t", c.what, got)
		}
	}
}
