package projectlane

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestClassifySpecTable(t *testing.T) {
	cases := []struct {
		spec string
		want string
	}{
		{"1.2.3", ClassVersion}, {"1.2.3-beta.1", ClassVersion}, {"1.2.3+build.5", ClassVersion},
		{"^1.0.0", ClassRange}, {"~1.2.3", ClassRange}, {">=1.0.0 <2.0.0", ClassRange}, {"1.x", ClassRange}, {"*", ClassRange},
		{"1.0.0 - 2.0.0", ClassRange}, {"^1.0.0 || ^2.0.0", ClassRange}, {"", ClassRange}, {">= 1.0.0 < 2.0.0", ClassRange},
		{"latest", ClassTag}, {"next", ClassTag}, {"beta-1", ClassTag}, {"my_tag", ClassTag},
		// a version npm cannot read as one is a tag, never a version
		{"99999999999999999999.0.0", ClassTag}, {"9007199254740992.0.0", ClassTag},
		// archive suffixes, whatever the case, are files
		{"1.2.3-x.tgz", ClassFile}, {"1.2.3-X.TGZ", ClassFile}, {"1.2.3.TAR", ClassFile}, {"fixture.tgz", ClassFile},
		{"Fixture.TGZ", ClassFile}, {"x.tar.gz", ClassFile}, {"x.TAR.GZ", ClassFile},
		{"file:../x", ClassFile}, {"FILE:../x", ClassFile}, {"./x", ClassFile}, {"../x", ClassFile}, {"/abs/x", ClassFile},
		{"~/x", ClassFile}, {"C:\\x", ClassFile}, {".hidden", ClassFile},
		{"npm:foo@1.0.0", ClassAlias}, {"NPM:foo@1.0.0", ClassAlias},
		{"github:user/repo", ClassGit}, {"user/repo", ClassGit}, {"git+https://example.com/x.git", ClassGit},
		{"git+ssh://git@example.com/x.git", ClassGit}, {"git://example.com/x.git", ClassGit}, {"git@github.com:user/repo.git", ClassGit},
		{"workspace:*", ClassGit}, {"link:../x", ClassGit}, {"catalog:", ClassGit},
		{"https://example.com/x.tgz", ClassRemote}, {"HTTPS://example.com/x", ClassRemote},
		// non-ASCII and whitespace-laden text is not taken
		{"é1.0.0", ClassInvalid}, {"１.０.０", ClassInvalid}, {"foo bar", ClassInvalid}, {"1.0.0/x", ClassGit},
	}
	for _, tc := range cases {
		if got := ClassifySpec(tc.spec); got != tc.want {
			t.Errorf("ClassifySpec(%q) = %s, want %s", tc.spec, got, tc.want)
		}
	}
}

func TestExactArg(t *testing.T) {
	exact := []string{"foo@1.2.3", "@scope/foo@1.2.3", "foo@1.2.3-beta.1", "foo@1.2.3+b", "Foo@1.0.0"}
	notExact := []string{"foo", "foo@", "foo@^1.0.0", "foo@latest", "foo@1.2", "foo@v1.2.3", "foo@1.2.3-x.tgz", "foo@1.2.3-X.TGZ",
		"foo@99999999999999999999.0.0", "foo@npm:bar@1.0.0", "foo@file:../x", "fixture.tgz", "github:user/repo", "user/repo@1.0.0",
		"foo@1.2.3 ", " foo@1.2.3", "foo@1.2.3\n", "é@1.0.0", "foo@１.０.０", "@scope@1.0.0", "foo@01.2.3", "./foo@1.0.0", "foo@git+https://x/y.git"}
	for _, arg := range exact {
		if !ExactArg(arg) {
			t.Errorf("ExactArg(%q) = false", arg)
		}
	}
	for _, arg := range notExact {
		if ExactArg(arg) {
			t.Errorf("ExactArg(%q) = true", arg)
		}
	}
}

// registriesFile writes the registry settings of npm, spelled as npm prints them, as the document the lane hands to the admission.
func registriesFile(t *testing.T, npmConfig string) string {
	t.Helper()
	var settings map[string]string
	if err := json.Unmarshal([]byte(npmConfig), &settings); err != nil {
		t.Fatal(err)
	}
	doc := RegistriesConfig{SchemaVersion: RegistriesSchema, Registry: settings["registry"], Scope: settings["scope"], Scoped: map[string]string{}}
	for key, value := range settings {
		if strings.HasSuffix(key, ":registry") {
			doc.Scoped[key] = value
		}
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return writeAdmitFile(t, "registries.json", string(raw))
}

func writeAdmitFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func refusalWheres(a Admission) string {
	var out []string
	for _, r := range a.Refusals {
		out = append(out, r.Where)
	}
	return strings.Join(out, ",")
}

func TestAdmitManifestTypedOverridesAndEdges(t *testing.T) {
	manifest := writeAdmitFile(t, "package.json", `{"name":"p","dependencies":{"a":"^1.0.0","b":"latest"},
	  "overrides":{"a":"1.2.3","b@^2":{".":"2.0.0","c":{"d":"$a"}}}}`)
	got, err := Admit(AdmitInput{ManifestFile: manifest})
	if err != nil || !got.Ok {
		t.Fatalf("clean manifest: %+v err=%v", got, err)
	}
	for name, body := range map[string]string{
		"dependency source":  `{"dependencies":{"a":"git+https://x/y.git"}}`,
		"archive suffix":     `{"dependencies":{"a":"1.2.3-X.TGZ"}}`,
		"alias":              `{"dependencies":{"a":"npm:b@1"}}`,
		"workspaces":         `{"workspaces":["p/*"]}`,
		"override leaf type": `{"overrides":{"a":7}}`,
		"override null":      `{"overrides":{"a":null}}`,
		"override array":     `{"overrides":{"a":["1.0.0"]}}`,
		"override selector":  `{"overrides":{"a@git+https://x/y.git":"1.0.0"}}`,
		"override nested":    `{"overrides":{"a":{"b":"file:../x"}}}`,
		"override string":    `{"overrides":"1.0.0"}`,
		"dependency type":    `{"dependencies":{"a":1}}`,
		"name":               `{"dependencies":{"../x":"1.0.0"}}`,
	} {
		got, err := Admit(AdmitInput{ManifestFile: writeAdmitFile(t, "package.json", body)})
		if err != nil || got.Ok {
			t.Errorf("%s: admitted (%+v, err=%v)", name, got, err)
		}
	}
	// A string with a NUL stays one string: nothing here is framed by it.
	got, _ = Admit(AdmitInput{ManifestFile: writeAdmitFile(t, "package.json", `{"dependencies":{"a":"1.0.0\u0000file:../x"}}`)})
	if got.Ok {
		t.Error("a spec with a NUL was admitted")
	}
	// Repeated members are refused by the strict reader.
	if _, err := Admit(AdmitInput{ManifestFile: writeAdmitFile(t, "package.json", `{"dependencies":{"a":"1.0.0","a":"git+https://x/y.git"}}`)}); err == nil {
		t.Error("a repeated member was read")
	}
}

func TestAdmitLockfileDependencyEdges(t *testing.T) {
	good := writeAdmitFile(t, "package-lock.json", `{"lockfileVersion":3,"packages":{"":{"dependencies":{"a":"^1.0.0"}},
	  "node_modules/a":{"version":"1.0.0","dependencies":{"b":"~2.1.0"},"peerDependencies":{"c":"*"}}}}`)
	if got, err := Admit(AdmitInput{LockfileFile: good}); err != nil || !got.Ok {
		t.Fatalf("clean lockfile: %+v err=%v", got, err)
	}
	bad := writeAdmitFile(t, "package-lock.json", `{"lockfileVersion":3,"packages":{"":{},
	  "node_modules/a":{"version":"1.0.0","optionalDependencies":{"b":"github:user/repo"}}}}`)
	got, err := Admit(AdmitInput{LockfileFile: bad})
	if err != nil || got.Ok || !strings.Contains(refusalWheres(got), "optionalDependencies.b") {
		t.Fatalf("a lockfile edge to a git source was admitted: %+v err=%v", got, err)
	}
}

// An `npm:` alias dependency of an installed lockfile entry is admitted by the lane's own rule, with or without the option
// (ticket 2327). AllowRegistryAliases (the gate's lockfile-only route, ticket 2479) extends the admission to the places the
// lane keeps outside it, a manifest and the lockfile's root and member entries: there an alias whose target is a registry
// package is admitted and its target is a name the registry rules check, while an alias to a git, file or remote source, a
// nameless target or a nested alias stays refused.
func TestAdmitRegistryAliasesOnlyWhenAllowed(t *testing.T) {
	lock := writeAdmitFile(t, "package-lock.json", `{"lockfileVersion":3,"packages":{"":{"dependencies":{"@isaacs/cliui":"^8.0.2"}},
	  "node_modules/@isaacs/cliui":{"version":"8.0.2","dependencies":{"string-width":"^5.1.2","string-width-cjs":"npm:string-width@^4.2.0"}},
	  "node_modules/string-width-cjs":{"name":"string-width","version":"4.2.3"}}}`)
	for _, allowed := range []bool{false, true} {
		got, err := Admit(AdmitInput{LockfileFile: lock, AllowRegistryAliases: allowed})
		if err != nil || !got.Ok {
			t.Fatalf("option %v: a registry alias of an installed entry was refused: %+v err=%v", allowed, got, err)
		}
		if !slices.Contains(got.Names, "string-width") || !slices.Contains(got.Names, "string-width-cjs") {
			t.Fatalf("option %v: the alias's two names are not both among the names the registry rules check: %v", allowed, got.Names)
		}
	}
	// the option does not loosen the rule of an installed entry: the entry the alias reaches must be its target
	other := writeAdmitFile(t, "package-lock.json", `{"lockfileVersion":3,"packages":{"":{"dependencies":{"@isaacs/cliui":"^8.0.2"}},
	  "node_modules/@isaacs/cliui":{"version":"8.0.2","dependencies":{"string-width-cjs":"npm:string-width@^4.2.0"}},
	  "node_modules/string-width-cjs":{"version":"4.2.3"}}}`)
	for _, allowed := range []bool{false, true} {
		got, err := Admit(AdmitInput{LockfileFile: other, AllowRegistryAliases: allowed})
		if err != nil || got.Ok || !strings.Contains(refusalWheres(got), "string-width-cjs") {
			t.Fatalf("option %v: an alias whose directory holds another package was admitted: %+v err=%v", allowed, got, err)
		}
	}
	// the root's own alias, in the manifest and in the lockfile's root entry that mirrors it, is the option's
	rootEntry := writeAdmitFile(t, "package-lock.json", `{"lockfileVersion":3,"packages":{"":{"dependencies":{"y":"npm:z@^1.0.0"}},
	  "node_modules/y":{"name":"z","version":"1.0.0"}}}`)
	rootManifest := writeAdmitFile(t, "package.json", `{"name":"p","version":"1.0.0","dependencies":{"y":"npm:z@^1.0.0"}}`)
	for what, in := range map[string]AdmitInput{"the lockfile's root entry": {LockfileFile: rootEntry}, "the manifest": {ManifestFile: rootManifest}} {
		if got, err := Admit(in); err != nil || got.Ok || !strings.Contains(refusalWheres(got), "dependencies.y") {
			t.Fatalf("%s: an alias was admitted without the option: %+v err=%v", what, got, err)
		}
		in.AllowRegistryAliases = true
		got, err := Admit(in)
		if err != nil || !got.Ok {
			t.Fatalf("%s: a registry alias was refused with the option: %+v err=%v", what, got, err)
		}
		if !slices.Contains(got.Names, "z") || !slices.Contains(got.Names, "y") {
			t.Fatalf("%s: the alias's two names are not both among the names the registry rules check: %v", what, got.Names)
		}
		// the registries-only reading takes the target's name too
		in.RegistriesOnly = true
		if got, err := Admit(in); err != nil || (in.LockfileFile != "" && !slices.Contains(got.Names, "z")) {
			t.Fatalf("%s: registries only: %+v err=%v", what, got, err)
		}
	}
	for _, target := range []string{"npm:x@github:user/repo", "npm:x@file:../x", "npm:x@https://example.invalid/x.tgz", "npm:@1.0.0", "npm:npm:x@1.0.0", "npm:"} {
		manifest := writeAdmitFile(t, "package.json", `{"name":"p","version":"1.0.0","dependencies":{"y":"`+target+`"}}`)
		got, err := Admit(AdmitInput{ManifestFile: manifest, AllowRegistryAliases: true})
		if err != nil || got.Ok {
			t.Fatalf("alias %q was admitted: %+v err=%v", target, got, err)
		}
	}
	// The registry rules judge the target, a name that appears nowhere but in the alias spec: a scope mapped elsewhere refuses
	// it, one mapped to the public registry admits it.
	cfg := func(body string) string { return registriesFile(t, body) }
	aliasOnly := writeAdmitFile(t, "package.json", `{"name":"p","version":"1.0.0","dependencies":{"y":"npm:@priv/lib@^1.0.0"}}`)
	got, err := Admit(AdmitInput{ManifestFile: aliasOnly, AllowRegistryAliases: true,
		RegistriesFile: cfg(`{"registry":"https://registry.npmjs.org/","@priv:registry":"https://npm.private.example/"}`)})
	if err != nil || got.Ok {
		t.Fatalf("an alias to a scope mapped elsewhere was admitted: %+v err=%v", got, err)
	}
	got, err = Admit(AdmitInput{ManifestFile: aliasOnly, AllowRegistryAliases: true,
		RegistriesFile: cfg(`{"registry":"https://registry.npmjs.org/","@priv:registry":"https://registry.npmjs.org/"}`)})
	if err != nil || !got.Ok || !slices.Contains(got.Names, "@priv/lib") {
		t.Fatalf("an alias to a scope mapped to the public registry: %+v err=%v", got, err)
	}
	// overrides stay strict
	manifest := writeAdmitFile(t, "package.json", `{"name":"p","version":"1.0.0","dependencies":{"y":"^1.0.0"},"overrides":{"y":"npm:z@1.0.0"}}`)
	if got, err := Admit(AdmitInput{ManifestFile: manifest, AllowRegistryAliases: true}); err != nil || got.Ok {
		t.Fatalf("an alias in overrides was admitted: %+v err=%v", got, err)
	}
}

// The same option on a workspace member (review of ticket 2327, round 2, N1): a member's manifest and the lockfile's entry for
// the member mirror each other like the root's two. Without the option an alias there is refused, where it is; with it the
// alias is admitted and both names are the registry rules' to check, in the registries-only reading of the lockfile too.
func TestAdmitRegistryAliasesOfAWorkspaceMember(t *testing.T) {
	root := writeAdmitFile(t, "package.json", `{"name":"p","version":"1.0.0","workspaces":["apps/*"]}`)
	member := writeAdmitFile(t, "member.json", `{"name":"m","version":"1.0.0","dependencies":{"y":"npm:z@^1.0.0"}}`)
	lock := writeAdmitFile(t, "package-lock.json", `{"lockfileVersion":3,"packages":{"":{"name":"p","version":"1.0.0","workspaces":["apps/*"]},
	  "apps/m":{"name":"m","version":"1.0.0","dependencies":{"y":"npm:z@^1.0.0"}},
	  "node_modules/m":{"resolved":"apps/m","link":true},
	  "node_modules/y":{"name":"z","version":"1.0.0"}}}`)
	for what, tc := range map[string]struct {
		in    AdmitInput
		where string
	}{
		"the member's manifest":       {AdmitInput{AllowWorkspaces: true, ManifestFile: root, MemberManifests: []MemberManifest{{Rel: "apps/m", File: member}}}, "member.apps/m.dependencies.y"},
		"the lockfile's member entry": {AdmitInput{AllowWorkspaces: true, LockfileFile: lock}, "lockfile[apps/m].dependencies.y"},
	} {
		in := tc.in
		if got, err := Admit(in); err != nil || got.Ok || !slices.Contains(strings.Split(refusalWheres(got), ","), tc.where) {
			t.Fatalf("%s: an alias was admitted without the option, or refused elsewhere than at %s: %+v err=%v", what, tc.where, got, err)
		}
		in.AllowRegistryAliases = true
		got, err := Admit(in)
		if err != nil || !got.Ok {
			t.Fatalf("%s: a registry alias was refused with the option: %+v err=%v", what, got, err)
		}
		if !slices.Contains(got.Names, "z") || !slices.Contains(got.Names, "y") {
			t.Fatalf("%s: the alias's two names are not both among the names the registry rules check: %v", what, got.Names)
		}
	}
	// The registries-only reading of the lockfile takes the directory's name whatever the option, and the target's name with
	// it. The entry node_modules/y carries the name z by itself, so the edge's own reading is seen on a lockfile without it.
	for _, allowed := range []bool{false, true} {
		got, err := Admit(AdmitInput{AllowWorkspaces: true, LockfileFile: lock, RegistriesOnly: true, AllowRegistryAliases: allowed})
		if err != nil || !slices.Contains(got.Names, "y") {
			t.Fatalf("option %v: registries only: the directory's name is not among the names: %+v err=%v", allowed, got, err)
		}
	}
	bare := writeAdmitFile(t, "package-lock.json", `{"lockfileVersion":3,"packages":{"":{"name":"p","version":"1.0.0","workspaces":["apps/*"]},
	  "apps/m":{"name":"m","version":"1.0.0","dependencies":{"y":"npm:z@^1.0.0"}},
	  "node_modules/m":{"resolved":"apps/m","link":true}}}`)
	for _, allowed := range []bool{false, true} {
		got, err := Admit(AdmitInput{AllowWorkspaces: true, LockfileFile: bare, RegistriesOnly: true, AllowRegistryAliases: allowed})
		if err != nil || slices.Contains(got.Names, "z") != allowed {
			t.Fatalf("option %v: registries only: the target's name is among the names: %v, want %v (%+v err=%v)", allowed, slices.Contains(got.Names, "z"), allowed, got, err)
		}
	}
	// a target that is not a registry package stays refused in a member with the option
	for _, target := range []string{"npm:x@github:user/repo", "npm:npm:x@1.0.0", "npm:@1.0.0"} {
		bad := writeAdmitFile(t, "member.json", `{"name":"m","version":"1.0.0","dependencies":{"y":"`+target+`"}}`)
		got, err := Admit(AdmitInput{AllowWorkspaces: true, ManifestFile: root, AllowRegistryAliases: true, MemberManifests: []MemberManifest{{Rel: "apps/m", File: bad}}})
		if err != nil || got.Ok {
			t.Fatalf("member alias %q was admitted: %+v err=%v", target, got, err)
		}
	}
}

// A `$name` override reference is judged on the spec npm reads for it: devDependencies, optionalDependencies, dependencies,
// then peerDependencies, the first non-empty one (Arborist's edge.js). A registry spec declared later cannot vouch for an
// alias npm would apply.
func TestAdmitOverrideReferenceReadsNpmOrder(t *testing.T) {
	for _, tc := range []struct {
		manifest string
		ok       bool
	}{
		{`{"dependencies":{"y":"^1.0.0"},"devDependencies":{"y":"npm:z@1.0.0"},"overrides":{"y":"$y"}}`, false},
		{`{"dependencies":{"y":"npm:z@1.0.0"},"devDependencies":{"y":"^1.0.0"},"overrides":{"y":"$y"}}`, true},
		{`{"peerDependencies":{"y":"npm:z@1.0.0"},"optionalDependencies":{"y":"^1.0.0"},"overrides":{"y":"$y"}}`, true},
		{`{"dependencies":{"y":"^1.0.0"},"optionalDependencies":{"y":"npm:z@1.0.0"},"overrides":{"y":"$y"}}`, false},
		{`{"devDependencies":{"y":""},"dependencies":{"y":"npm:z@1.0.0"},"overrides":{"y":"$y"}}`, false},
	} {
		manifest := writeAdmitFile(t, "package.json", tc.manifest)
		got, err := Admit(AdmitInput{ManifestFile: manifest, AllowRegistryAliases: true})
		if err != nil {
			t.Fatalf("%s: %v", tc.manifest, err)
		}
		if refused := strings.Contains(refusalWheres(got), "manifest.overrides"); refused == tc.ok {
			t.Errorf("%s: the reference was %s: %+v", tc.manifest, map[bool]string{true: "refused", false: "admitted"}[refused], got)
		}
	}
}

func TestAdmitRegistriesOnParsedIdentities(t *testing.T) {
	cfg := func(body string) string { return registriesFile(t, body) }
	manifest := writeAdmitFile(t, "package.json", `{"dependencies":{"@priv/lib":"^1.0.0","plain":"^1.0.0"}}`)
	// A scope mapped to the canonical public registry is accepted.
	got, err := Admit(AdmitInput{ManifestFile: manifest, RegistriesFile: cfg(`{"registry":"https://registry.npmjs.org/","@priv:registry":"https://registry.npmjs.org/"}`)})
	if err != nil || !got.Ok {
		t.Fatalf("scope mapped to the canonical registry: %+v err=%v", got, err)
	}
	// A scope mapped elsewhere refuses when a package of it is in the graph...
	got, _ = Admit(AdmitInput{ManifestFile: manifest, RegistriesFile: cfg(`{"registry":"https://registry.npmjs.org/","@priv:registry":"https://npm.private.example/"}`)})
	if got.Ok {
		t.Fatal("a scope mapped elsewhere was admitted")
	}
	// ... and not when none is.
	other := writeAdmitFile(t, "package.json", `{"dependencies":{"plain":"^1.0.0"}}`)
	got, _ = Admit(AdmitInput{ManifestFile: other, RegistriesFile: cfg(`{"registry":"https://registry.npmjs.org/","@priv:registry":"https://npm.private.example/"}`)})
	if !got.Ok {
		t.Fatalf("an unused scope refused: %+v", got)
	}
	// A package first discovered in the projected lockfile counts.
	lock := writeAdmitFile(t, "package-lock.json", `{"lockfileVersion":3,"packages":{"":{},"node_modules/@priv/lib":{"version":"1.0.0"}}}`)
	got, _ = Admit(AdmitInput{LockfileFile: lock, RegistriesFile: cfg(`{"registry":"https://registry.npmjs.org/","@priv:registry":"https://npm.private.example/"}`)})
	if got.Ok {
		t.Fatal("a scope first discovered by the lockfile was admitted")
	}
	// The default scope picks the registry of an unscoped name.
	got, _ = Admit(AdmitInput{ManifestFile: other, RegistriesFile: cfg(`{"registry":"https://registry.npmjs.org/","scope":"@priv","@priv:registry":"https://npm.private.example/"}`)})
	if got.Ok {
		t.Fatal("the default scope was ignored")
	}
	// The default registry must be the canonical one, over https, exactly.
	for _, registry := range []string{"http://registry.npmjs.org/", "https://registry.npmjs.org:8443/", "https://registry.npmjs.org/prefix/", "https://user:pw@registry.npmjs.org/", "https://registry.npmjs.org/?x=1", ""} {
		got, _ = Admit(AdmitInput{ManifestFile: other, RegistriesFile: cfg(`{"registry":"` + registry + `"}`)})
		if got.Ok {
			t.Errorf("registry %q admitted", registry)
		}
	}
}

// The spellings of tests/fixtures/admit-spellings.txt never classify as a
// registry spec when npm would not: the registry ones are listed here from what
// npm answered (tests/live/npm_spec_oracle.sh re-derives them against npm).
func TestSpellingsFixtureIsClassifiable(t *testing.T) {
	file, err := os.Open(filepath.Join("..", "..", "tests", "fixtures", "admit-spellings.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	rows := 0
	for scanner.Scan() {
		rows++
		text := strings.NewReplacer(`\s`, " ", `\t`, "\t").Replace(scanner.Text())
		_ = ClassifySpec(text)
		_, _, _ = ClassifyArg(text)
	}
	if rows < 100 {
		t.Fatalf("the spellings table has %d rows", rows)
	}
}

func TestAdmitNpmrcAllowList(t *testing.T) {
	good := "; a comment\n# another\n\nsave-exact=true\nsave-prefix=~\nengine-strict=false\nfund=false\naudit=false\nloglevel=warn\nprogress=false\nregistry=https://registry.npmjs.org/\n@scope:registry=https://registry.npmjs.org/\n"
	if got := AdmitNpmrc([]byte(good)); len(got) != 0 {
		t.Fatalf("the allow-list refused itself: %+v", got)
	}
	bad := map[string]string{
		"cache":             "cache=./.npm\n",
		"logs":              "logs-dir=/tmp/x\n",
		"prefix":            "prefix=/tmp/x\n",
		"location":          "location=global\n",
		"global":            "global=true\n",
		"other registry":    "registry=https://npm.private.example/\n",
		"http registry":     "registry=http://registry.npmjs.org/\n",
		"scoped elsewhere":  "@p:registry=https://npm.private.example/\n",
		"scoped credential": "@p:registry=https://user:hunter2@npm.private.example/\n",
		"auth":              "//registry.npmjs.org/:_authToken=abc\n",
		"proxy":             "proxy=http://p\n",
		"https-proxy":       "https-proxy=http://p\n",
		"cafile":            "cafile=/x\n",
		"strict-ssl":        "strict-ssl=false\n",
		"script-shell":      "script-shell=/bin/x\n",
		"git":               "git=/bin/git\n",
		"allow-git":         "allow-git=all\n",
		"min-release-age":   "min-release-age=3\n",
		"before":            "before=2020-01-01\n",
		"workspaces":        "workspaces=true\n",
		"package-lock":      "package-lock=false\n",
		"package-lock-only": "package-lock-only=true\n",
		"dry-run":           "dry-run=true\n",
		"ignore-scripts":    "ignore-scripts=false\n",
		"section":           "[section]\nsave-exact=true\n",
		"interpolation":     "registry=${REG}\n",
		"continuation":      "loglevel=warn\\\n",
		"duplicate":         "fund=true\nfund=false\n",
		"no equals":         "fund\n",
		"quoted":            "loglevel=\"warn\"\n",
		"inline comment":    "fund=false ; no\n",
		"bad bool":          "fund=maybe\n",
		"bad prefix":        "save-prefix=>=\n",
		"bad level":         "loglevel=loud\n",
		"array":             "fund[]=true\n",
		"bom":               "\xef\xbb\xbffund=true\n",
		"crlf":              "fund=true\r\n",
		"nul":               "fund=true\x00\n",
		"invalid utf8":      "fund=\xff\n",
		"upper key":         "Fund=true\n",
	}
	for name, text := range bad {
		got := AdmitNpmrc([]byte(text))
		if len(got) == 0 {
			t.Errorf("%s: admitted", name)
			continue
		}
		for _, r := range got {
			if strings.Contains(r.Text, "hunter2") || strings.Contains(r.Reason, "hunter2") {
				t.Errorf("%s: a credential in the refusal %+v", name, r)
			}
		}
	}
}

// Ticket 2830: the canonical public registry written without its trailing slash
// is the same registry, for the default registry and a scope alike, in the
// project .npmrc admission and in the registry decision on npm's answer. What
// only resembles it is still refused.
func TestCanonicalRegistryWithoutTrailingSlash(t *testing.T) {
	for _, text := range []string{
		"registry=https://registry.npmjs.org\n",
		"@scope:registry=https://registry.npmjs.org\n",
		"registry=https://registry.npmjs.org\n@scope:registry=https://registry.npmjs.org/\n",
	} {
		if got := AdmitNpmrc([]byte(text)); len(got) != 0 {
			t.Errorf("%q refused: %+v", text, got)
		}
	}
	lookalikes := []string{
		"https://registry.npmjs.org.evil.example",
		"https://registry.npmjs.org.evil.example/",
		"https://evil.example/registry.npmjs.org",
		"https://registry.npmjs.org:443",
		"https://registry.npmjs.org:8443",
		"http://registry.npmjs.org",
		"https://registry.npmjs.org/npm",
		"https://registry.npmjs.org//",
		"https://user@registry.npmjs.org",
		"https://user:pw@registry.npmjs.org",
		"https://registry.npmjs.org?x=1",
		"//registry.npmjs.org",
		"registry.npmjs.org",
		"https://registry.npmjs.com",
		"https://registry.yarnpkg.com",
	}
	for _, registry := range lookalikes {
		for _, key := range []string{"registry", "@scope:registry"} {
			if got := AdmitNpmrc([]byte(key + "=" + registry + "\n")); len(got) == 0 {
				t.Errorf(".npmrc %s=%s admitted", key, registry)
			}
		}
	}
	cfg := func(body string) string { return registriesFile(t, body) }
	manifest := writeAdmitFile(t, "package.json", `{"dependencies":{"@scope/lib":"^1.0.0","plain":"^1.0.0"}}`)
	for _, body := range []string{
		`{"registry":"https://registry.npmjs.org"}`,
		`{"registry":"https://registry.npmjs.org","@scope:registry":"https://registry.npmjs.org"}`,
		`{"registry":"https://registry.npmjs.org/","@scope:registry":"https://registry.npmjs.org"}`,
	} {
		got, err := Admit(AdmitInput{ManifestFile: manifest, RegistriesFile: cfg(body)})
		if err != nil || !got.Ok {
			t.Errorf("%s refused: %+v err=%v", body, got, err)
		}
	}
	for _, registry := range lookalikes {
		got, _ := Admit(AdmitInput{ManifestFile: manifest, RegistriesFile: cfg(`{"registry":"` + registry + `"}`)})
		if got.Ok {
			t.Errorf("registry %q admitted", registry)
		}
		got, _ = Admit(AdmitInput{ManifestFile: manifest, RegistriesFile: cfg(`{"registry":"https://registry.npmjs.org","@scope:registry":"` + registry + `"}`)})
		if got.Ok {
			t.Errorf("@scope:registry %q admitted", registry)
		}
	}
}

func TestAdmitNpmrcThroughTheDocument(t *testing.T) {
	file := writeAdmitFile(t, ".npmrc", "@p:registry=https://user:hunter2@npm.private.example/\n")
	got, err := Admit(AdmitInput{NpmrcFile: file})
	if err != nil || got.Ok || len(got.Refusals) != 1 {
		t.Fatalf("got %+v err=%v", got, err)
	}
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), "hunter2") {
		t.Fatalf("the document carries the credential: %s", raw)
	}
}

func TestOverridesAndNamesLikeNpm(t *testing.T) {
	cases := map[string]bool{
		`{"overrides":{"a":"1.0.0"}}`: true,
		`{"dependencies":{"a":"^1.0.0"},"overrides":{"a@^1":{".":"1.2.3","b":"$a"}}}`: true,
		`{"overrides":{"@s/a@1.x":"1.0.0"}}`:                                          true,
		`{"overrides":{"a":{".":{"x":"1.0.0"}}}}`:                                     false, // a self-override that is an object
		`{"overrides":{"x.tgz":"1.0.0"}}`:                                             false, // an archive-suffixed selector has no package name
		`{"overrides":{"a@file:../x":"1.0.0"}}`:                                       false,
		`{"overrides":{"a@npm:b@1":"1.0.0"}}`:                                         false,
		`{"overrides":{"@s/.sample":"1.0.0"}}`:                                        false,
		`{"dependencies":{"@s/.sample":"1.0.0"}}`:                                     false,
		`{"dependencies":{"a":"^9007199254740991.0.0"}}`:                              false, // npm: invalid tag name
		`{"dependencies":{"a":"9007199254740991.0.0"}}`:                               true,
		`{"dependencies":{"a":">=9007199254740990.0.0"}}`:                             true,
		`{"dependencies":{"a":"~9007199254740991.0.0"}}`:                              true, // npm reads it as a dist-tag named so
		`{"overrides":{"a":"git+https://example.invalid/x.git"}}`:                     false,
	}
	for body, want := range cases {
		got, err := Admit(AdmitInput{ManifestFile: writeAdmitFile(t, "package.json", body)})
		if err != nil || got.Ok != want {
			t.Errorf("%s: ok=%v want %v (%+v err=%v)", body, got.Ok, want, got.Refusals, err)
		}
	}
	got, _ := Admit(AdmitInput{Args: []string{"foo@1.2.3"}, ManifestFile: writeAdmitFile(t, "package.json", `{"dependencies":{"a":"^1.0.0"},"overrides":{"b@2":"2.0.0"}}`)})
	kinds := map[string]bool{}
	for _, c := range got.Checked {
		kinds[c.Kind] = true
	}
	for _, kind := range []string{"arg", "dep", "name", "override-key", "override-value"} {
		if !kinds[kind] {
			t.Errorf("the document does not list %s among what it checked: %+v", kind, got.Checked)
		}
	}
}

func TestUpdateNotifierIsNotOnTheNpmrcAllowList(t *testing.T) {
	if got := AdmitNpmrc([]byte("update-notifier=false\n")); len(got) != 1 {
		t.Fatalf("update-notifier must be refused (the lane forces it off): %+v", got)
	}
}

func TestOverrideReferencesAreResolvedLikeArborist(t *testing.T) {
	cases := map[string]bool{
		`{"dependencies":{"a":"^1.0.0"},"overrides":{"b":"$a"}}`:          true,
		`{"devDependencies":{"a":"~1.2.3"},"overrides":{"b":{".":"$a"}}}`: true,
		`{"overrides":{"b":"$a"}}`:                                        false, // the root does not declare a
		`{"dependencies":{"a":"github:u/r"},"overrides":{"b":"$a"}}`:      false,
		`{"dependencies":{"a":"^1.0.0"},"overrides":{"b":"$../x"}}`:       false,
	}
	for body, want := range cases {
		got, err := Admit(AdmitInput{ManifestFile: writeAdmitFile(t, "package.json", body)})
		if body == `{"dependencies":{"a":"github:u/r"},"overrides":{"b":"$a"}}` {
			want = false
		}
		if err != nil || got.Ok != want {
			t.Errorf("%s: ok=%v want %v (%+v err=%v)", body, got.Ok, want, got.Refusals, err)
		}
	}
	got, _ := Admit(AdmitInput{ManifestFile: writeAdmitFile(t, "package.json", `{"dependencies":{"a":"^1.0.0"},"overrides":{"b":"$a"}}`)})
	found := false
	for _, c := range got.Checked {
		if c.Kind == "override-value" && c.Name == "a" && c.Spec == "^1.0.0" {
			found = true
		}
	}
	if !found {
		t.Errorf("the spec a reference denotes is not among what is checked: %+v", got.Checked)
	}
}

func TestLockfileDecodingFailureIsABaselineError(t *testing.T) {
	for name, body := range map[string]string{
		"wrong shape":     `{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"dependencies":["x"]}}}`,
		"repeated member": `{"lockfileVersion":3,"packages":{},"packages":{}}`,
		"not json":        `{"lockfileVersion":3,`,
	} {
		_, err := Admit(AdmitInput{LockfileFile: writeAdmitFile(t, "package-lock.json", body)})
		var lockErr *LockfileError
		if !errors.As(err, &lockErr) {
			t.Errorf("%s: err = %v, want a LockfileError", name, err)
		}
	}
	// a readable but unsupported source is a refusal, not an error
	got, err := Admit(AdmitInput{LockfileFile: writeAdmitFile(t, "package-lock.json", `{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"dependencies":{"b":"github:u/r"}}}}`)})
	if err != nil || got.Ok {
		t.Fatalf("a git edge: %+v err=%v", got, err)
	}
}

func TestAdmissionKnowsEveryNameAProjectCarries(t *testing.T) {
	lock := writeAdmitFile(t, "package-lock.json", `{"lockfileVersion":2,"packages":{"":{},
	  "node_modules/outer/node_modules/@p/inner":{"version":"1.0.0"},
	  "node_modules/alias":{"name":"@p/real","version":"1.0.0"}},
	  "dependencies":{"legacy":{"version":"1.0.0","dependencies":{"deep":{"version":"npm:@p/aliased@1.0.0"}}}}}`)
	got, err := Admit(AdmitInput{LockfileFile: lock})
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, n := range got.Names {
		have[n] = true
	}
	for _, want := range []string{"outer", "@p/inner", "@p/real", "alias", "legacy", "deep", "@p/aliased"} {
		if !have[want] {
			t.Errorf("name %s is not among %v", want, got.Names)
		}
	}
}

func TestAdmitWorkspaceMembers(t *testing.T) {
	dir := t.TempDir()
	rootFile := filepath.Join(dir, "package.json")
	alphaFile := filepath.Join(dir, "alpha.json")
	betaFile := filepath.Join(dir, "beta.json")
	cfgFile := registriesFile(t, `{"registry":"https://registry.npmjs.org/"}`)
	os.WriteFile(rootFile, []byte(`{"name":"root","workspaces":["packages/*"],"dependencies":{"dep-plain":"1.0.0"}}`), 0o600)
	os.WriteFile(alphaFile, []byte(`{"name":"@ws/alpha","version":"1.0.0","dependencies":{"dep-update":"^1.0.0"},"bin":{"a":"cli.js"}}`), 0o600)
	os.WriteFile(betaFile, []byte(`{"name":"@ws/beta","version":"1.0.0","dependencies":{"@ws/alpha":"1.0.0"}}`), 0o600)

	// Without AllowWorkspaces, root workspaces still refuses (Part 1 gate compatibility).
	legacy, err := Admit(AdmitInput{ManifestFile: rootFile})
	if err != nil || legacy.Ok || len(legacy.Refusals) == 0 || legacy.Refusals[0].Where != "manifest.workspaces" {
		t.Fatalf("without AllowWorkspaces: want manifest.workspaces refusal, got %+v err=%v", legacy, err)
	}

	// With AllowWorkspaces and member manifests, valid workspace passes and collects member names + deps.
	got, err := Admit(AdmitInput{
		AllowWorkspaces: true,
		ManifestFile:    rootFile,
		RegistriesFile:  cfgFile,
		MemberManifests: []MemberManifest{
			{Rel: "packages/alpha", File: alphaFile},
			{Rel: "packages/beta", File: betaFile},
		},
	})
	if err != nil || !got.Ok {
		t.Fatalf("valid workspace: want ok, got %+v err=%v", got, err)
	}
	names := map[string]bool{}
	for _, n := range got.Names {
		names[n] = true
	}
	for _, want := range []string{"dep-plain", "dep-update", "@ws/alpha", "@ws/beta"} {
		if !names[want] {
			t.Errorf("missing expected name %q in %v", want, got.Names)
		}
	}

	// Member rejections: file: dep, overrides, bundleDependencies, directories.bin
	// (alone and alongside bin), and every bin form the lane refuses to stub.
	badMembers := map[string]struct {
		body      string
		wantWhere string
	}{
		"file_dep":              {`{"name":"a","dependencies":{"loc":"file:../loc"}}`, "member.packages/bad.dependencies.loc"},
		"overrides":             {`{"name":"a","overrides":{"dep":"1.0.0"}}`, "member.packages/bad.overrides"},
		"bundleDependencies":    {`{"name":"a","bundleDependencies":["dep"]}`, "member.packages/bad.bundleDependencies"},
		"directories_bin":       {`{"name":"a","directories":{"bin":"./bin"}}`, "member.packages/bad.directories.bin"},
		"directories_bin_w_bin": {`{"name":"a","bin":"cli.js","directories":{"bin":"./bin"}}`, "member.packages/bad.directories.bin"},
		"bin_absolute":          {`{"name":"a","bin":"/usr/bin/cli.js"}`, "member.packages/bad.bin"},
		"bin_escapes_member":    {`{"name":"a","bin":{"cmd":"../escape.js"}}`, "member.packages/bad.bin.cmd"},
		"bin_inner_dotdot":      {`{"name":"a","bin":{"cmd":"bin/../cli.js"}}`, "member.packages/bad.bin.cmd"},
		"bin_node_modules":      {`{"name":"a","bin":{"cmd":"node_modules/x/cli.js"}}`, "member.packages/bad.bin.cmd"},
		"bin_non_string_entry":  {`{"name":"a","bin":{"cmd":123}}`, "member.packages/bad.bin.cmd"},
		"bin_not_string_or_map": {`{"name":"a","bin":["cli.js"]}`, "member.packages/bad.bin"},
		"bin_empty_string":      {`{"name":"a","bin":""}`, "member.packages/bad.bin"},
		"bin_package_json":      {`{"name":"a","bin":"package.json"}`, "member.packages/bad.bin"},
		"bin_newline":           {`{"name":"a","bin":{"cmd":"bin/a\nb.js"}}`, "member.packages/bad.bin.cmd"},
		"bin_control_cr":        {`{"name":"a","bin":"bin/a\rb.js"}`, "member.packages/bad.bin"},
		"bin_control_nul":       {`{"name":"a","bin":{"cmd":"bin/a\u0000b.js"}}`, "member.packages/bad.bin.cmd"},
	}
	for label, tc := range badMembers {
		f := filepath.Join(dir, label+".json")
		os.WriteFile(f, []byte(tc.body), 0o600)
		res, err := Admit(AdmitInput{
			AllowWorkspaces: true,
			ManifestFile:    rootFile,
			MemberManifests: []MemberManifest{{Rel: "packages/bad", File: f}},
		})
		if err != nil || res.Ok {
			t.Errorf("%s: want refusal, got ok=%v refusals=%+v err=%v", label, res.Ok, res.Refusals, err)
			continue
		}
		matched := false
		for _, r := range res.Refusals {
			if r.Where == tc.wantWhere {
				matched = true
				break
			}
		}
		if !matched {
			t.Errorf("%s: want refusal at %q, got %+v", label, tc.wantWhere, res.Refusals)
		}
	}

	// Root escaping workspace pattern still refuses under AllowWorkspaces.
	badRoot := filepath.Join(dir, "bad-root.json")
	os.WriteFile(badRoot, []byte(`{"name":"root","workspaces":["../outside"]}`), 0o600)
	res, err := Admit(AdmitInput{AllowWorkspaces: true, ManifestFile: badRoot})
	if err != nil || res.Ok || len(res.Refusals) == 0 || res.Refusals[0].Route != RouteRefuse || res.Refusals[0].File != "package.json" {
		t.Errorf("escaping root pattern: want RouteRefuse on package.json, got %+v err=%v", res, err)
	}

	// Structured File & Route fields: dependency named bin/name/overrides/a.dependencies.b/x.devDependencies.y
	// must route as RouteEstablished on the exact member manifest file, never RouteFixMember;
	// member path holding ".dependencies." with a real invalid bin/overrides must route as RouteFixMember.
	for _, depName := range []string{"bin", "name", "overrides", "a.dependencies.b", "x.devDependencies.y"} {
		f := filepath.Join(dir, "dep-"+depName+".json")
		os.WriteFile(f, []byte(`{"name":"a","dependencies":{"`+depName+`":"github:x/y"}}`), 0o600)
		res, err := Admit(AdmitInput{
			AllowWorkspaces: true,
			ManifestFile:    rootFile,
			MemberManifests: []MemberManifest{{Rel: "packages/alpha", File: f}},
		})
		if err != nil || res.Ok || len(res.Refusals) != 1 {
			t.Fatalf("dep %q: want 1 refusal, got %+v err=%v", depName, res, err)
		}
		r := res.Refusals[0]
		if r.Route != RouteEstablished || r.File != "packages/alpha/package.json" {
			t.Errorf("dep %q: got route=%q file=%q, want route=%q file=%q", depName, r.Route, r.File, RouteEstablished, "packages/alpha/package.json")
		}
	}
	for label, body := range map[string]string{
		"bin":       `{"name":"a","bin":"/usr/bin/x"}`,
		"overrides": `{"name":"a","overrides":{"dep":"1.0.0"}}`,
	} {
		f := filepath.Join(dir, "dot-member-"+label+".json")
		os.WriteFile(f, []byte(body), 0o600)
		res, err := Admit(AdmitInput{
			AllowWorkspaces: true,
			ManifestFile:    rootFile,
			MemberManifests: []MemberManifest{{Rel: "packages/a.dependencies.b", File: f}},
		})
		if err != nil || res.Ok || len(res.Refusals) != 1 {
			t.Fatalf("dot-member %s: want 1 refusal, got %+v err=%v", label, res, err)
		}
		r := res.Refusals[0]
		if r.Route != RouteFixMember || r.File != "packages/a.dependencies.b/package.json" {
			t.Errorf("dot-member %s: got route=%q file=%q, want route=%q file=%q", label, r.Route, r.File, RouteFixMember, "packages/a.dependencies.b/package.json")
		}
	}
}
