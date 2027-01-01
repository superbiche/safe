package requirements

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func composerLock(packages, dev string) string {
	return `{"packages":[` + packages + `],"packages-dev":[` + dev + `]}`
}

func TestFixedVirtualAPINeedsBothArchivesAndConstraints(t *testing.T) {
	const old = `{"name":"v/lib","version":"7.1","provide":{"v/client":"1.0"}}`
	for _, tc := range []struct{ restriction, want string }{
		{`"require":{"v/client":"^1"}`, ""},
		{`"require":{"v/client":"^2"}`, IssueProvides},
		{`"require":{"v/client":"@dev"}`, IssueProvides},
		{`"conflict":{"v/client":"^1"}`, IssueProvides},
		{`"conflict":{"v/client":"^2"}`, ""},
	} {
		lock := composerLock(old+`,{"name":"v/peer","version":"2",`+tc.restriction+`}`, "")
		idx, err := Parse(Composer, []byte(`{"require":{"v/lib":"^7"}}`), []byte(lock))
		if err != nil {
			t.Fatal(err)
		}
		if !idx.HasContracts("v/lib") || idx.For("v/lib").Issue != IssueProvides {
			t.Fatal(idx)
		}
		seen := idx.ForDistribution("v/lib", []byte(old))
		if seen.Issue != tc.want || len(seen.Require) != 0 || len(seen.Conflict) != 0 {
			t.Fatal(tc, seen)
		}
		for _, bad := range []string{
			`{"name":"v/lib"}`, `{"name":"v/lib","provide":{"v/client":"2.0"}}`,
			`{"name":"v/lib","replace":{"v/client":"1.0"}}`,
			`{"name":"v/peer","provide":{"v/client":"1.0"}}`,
			`{"name":"v/lib","provide":{"v/client":"1.0"},"provide":{}}`,
		} {
			if why := idx.ForDistribution("v/lib", []byte(bad)).Issue; why != "provider_contract_mismatch" {
				t.Fatal(bad, why)
			}
		}
	}
}

func npmLock(root, packages string) string {
	if packages != "" {
		packages = "," + packages
	}
	return `{"lockfileVersion":3,"packages":{"":` + root + packages + `}}`
}

func TestRequirements(t *testing.T) {
	const target = `{"name":"v/t","version":"1.0.0"}`
	const npmTarget = `"node_modules/t":{"version":"1.0.0"}`
	rule := func(section, expression string) []Rule { return []Rule{{section, expression}} }
	tests := []struct {
		name, eco, manifest, lock, target string
		want                              Requirements
	}{
		{"composer direct and parents", Composer,
			`{"name":"app/app","require":{"V/T":"^1 || ^2"},"conflict":{"v/t":"1.3.0"}}`,
			composerLock(`{"name":"V/T","version":"1.0.0"},{"name":"a/a","version":"1","require":{"v/T":" >=1,<3 "},"require-dev":{"v/t":"^9"}}`,
				`{"name":"b/b","version":"1","require":{"v/t":"~1.0"},"conflict":{"v/t":"<1"}}`),
			"v/t", Requirements{Root: rule("require", "^1 || ^2"), Require: []string{" >=1,<3 ", "~1.0"}, Conflict: []string{"1.3.0", "<1"}}},
		{"composer both root fields", Composer,
			`{"require-dev":{"v/t":"1.*"},"require":{"v/t":"^1"}}`, composerLock(target, ""),
			"v/t", Requirements{Root: []Rule{{"require", "^1"}, {"require-dev", "1.*"}}}},
		{"composer indirect with empty PHP lists", Composer, `{"require":[]}`,
			composerLock(target+`,{"name":"a/a","version":"1","require":{"v/t":"^1"},"conflict":[]}`, ""),
			"v/t", Requirements{Require: []string{"^1"}}},
		{"composer unconstrained", Composer, `{}`, composerLock(target, ""), "v/t", Requirements{}},
		{"composer repeated expression", Composer, `{}`,
			composerLock(target+`,{"name":"a/a","version":"1","require":{"v/t":"^1"}},{"name":"b/b","version":"1","require":{"v/t":"^1"}}`, ""),
			"v/t", Requirements{Require: []string{"^1"}}},
		{"composer absent", Composer, `{"require":{"v/t":"^1"}}`, composerLock("", ""),
			"v/t", Requirements{Root: rule("require", "^1"), Issue: IssueAbsent}},
		{"composer replaced", Composer, `{}`,
			composerLock(`{"name":"a/a","version":"1","replace":{"V/T":"self.version"}}`, ""),
			"v/t", Requirements{Issue: IssueReplaced}},
		{"composer provided", Composer, `{}`,
			composerLock(target+`,{"name":"a/a","version":"1","provide":{"v/t":"1"}}`, ""),
			"v/t", Requirements{Issue: IssueProvided}},
		{"composer replaced by the project", Composer, `{"replace":{"v/t":"*"}}`, composerLock(target, ""),
			"v/t", Requirements{Issue: IssueReplaced}},
		{"composer stand-in at its own version", Composer, `{"require":{"v/part":"^1"}}`,
			composerLock(`{"name":"v/t","version":"1","replace":{"v/part":"self.version"}},{"name":"a/a","version":"1","require":{"v/part":"~1.2"},"conflict":{"v/part":"1.5"}}`, ""),
			"v/t", Requirements{Require: []string{"^1", "~1.2"}, Conflict: []string{"1.5"}}},
		{"composer stand-in at another version", Composer, `{}`,
			composerLock(`{"name":"v/t","version":"1","provide":{"v/api":"2"}},{"name":"a/a","version":"1","require":{"v/api":"^2"}}`, ""),
			"v/t", Requirements{Issue: IssueProvides}},
		{"composer unused stand-in and platform polyfill", Composer, `{"require":{"ext-x":"*"}}`,
			composerLock(`{"name":"v/t","version":"1","provide":{"v/api":"2","ext-x":"*"}}`, ""),
			"v/t", Requirements{}},
		{"composer inline alias", Composer, `{"require":{"v/t":"dev-main as 1.0"}}`, composerLock(target, ""),
			"v/t", Requirements{Root: rule("require", "dev-main as 1.0"), Issue: IssueAlias}},
		{"composer lock alias", Composer, `{}`,
			`{"packages":[` + target + `],"packages-dev":[],"aliases":[{"package":"v/t","alias":"1.1"}]}`,
			"v/t", Requirements{Issue: IssueAlias}},
		{"composer self version", Composer, `{}`,
			composerLock(target+`,{"name":"a/a","version":"1","require":{"v/t":"self.version"}}`, ""),
			"v/t", Requirements{Require: []string{"self.version"}, Issue: IssueParentVersion}},
		{"composer two spellings", Composer, `{"require":{"v/t":"^1","V/T":"^2"}}`, composerLock(target, ""),
			"v/t", Requirements{Root: []Rule{{"require", "^1"}, {"require", "^2"}}, Issue: IssueName}},
		{"composer production need locked for development", Composer, `{"require":{"v/t":"^1"}}`, composerLock("", target),
			"v/t", Requirements{Root: rule("require", "^1"), Issue: IssueRootLock}},
		{"composer project itself", Composer, `{"name":"V/T"}`, composerLock(target, ""),
			"v/t", Requirements{Issue: IssueProject}},
		{"composer self conflict is inert", Composer, `{}`,
			composerLock(`{"name":"v/t","version":"1","conflict":{"v/t":"<1"}}`, ""), "v/t", Requirements{}},
		{"composer path target", Composer, `{}`,
			composerLock(`{"name":"v/t","version":"1","dist":{"type":"path","url":"../t"}}`, ""),
			"v/t", Requirements{Issue: IssueLocal}},
		{"composer unrelated local and alias packages", Composer, `{"require":{"a/a":"dev-main as 1.0"}}`,
			composerLock(target+`,{"name":"a/a","version":"dev-main","dist":{"type":"path"},"source":null,"require":{"v/t":"^1"}},{"name":"m/m","version":"1","type":"metapackage","replace":{"x/y":"*"}}`, ""),
			"v/t", Requirements{Require: []string{"^1"}}},

		{"npm direct, parents and peers", NPM,
			`{"devDependencies":{"t":"^1"},"peerDependencies":{"t":">=1"}}`,
			npmLock(`{"devDependencies":{"t":"^1"},"peerDependencies":{"t":">=1"}}`, npmTarget+
				`,"node_modules/a":{"version":"1","peerDependencies":{"t":"1.x"},"devDependencies":{"t":"^7"}},"node_modules/@s/b":{"version":"1","optionalDependencies":{"t":"*"}}`),
			"t", Requirements{Root: rule("devDependencies", "^1"), Require: []string{"*", "1.x", ">=1"}}},
		{"npm nested copies at one version", NPM, `{}`,
			npmLock(`{}`, `"node_modules/a":{"version":"1","dependencies":{"t":"^1"}},"node_modules/a/node_modules/t":{"version":"1.0.0"},"node_modules/a/node_modules/b":{"version":"1","dependencies":{"t":"1"}},`+npmTarget),
			"t", Requirements{Require: []string{"1", "^1"}}},
		{"npm several versions", NPM, `{}`,
			npmLock(`{}`, npmTarget+`,"node_modules/a":{"version":"1"},"node_modules/a/node_modules/t":{"version":"2.0.0"}`),
			"t", Requirements{Issue: IssueVersions}},
		{"npm parent sees no copy", NPM, `{}`,
			npmLock(`{}`, `"node_modules/a":{"version":"1"},"node_modules/a/node_modules/t":{"version":"1"},"node_modules/b":{"version":"1","dependencies":{"t":"^1"}}`),
			"t", Requirements{Require: []string{"^1"}, Issue: IssueParentMissing}},
		{"npm names keep their case", NPM, `{"dependencies":{"T":"^2"}}`,
			npmLock(`{"dependencies":{"T":"^2"}}`, npmTarget+`,"node_modules/T":{"version":"2"}`), "t", Requirements{}},
		{"npm changed root expression", NPM, `{"dependencies":{"t":"^2"}}`,
			npmLock(`{"dependencies":{"t":"^1"}}`, npmTarget), "t", Requirements{Root: rule("dependencies", "^2"), Issue: IssueRootLock}},
		{"npm disappeared root entry", NPM, `{}`,
			npmLock(`{"dependencies":{"t":"^1"}}`, npmTarget), "t", Requirements{Issue: IssueRootLock}},
		{"npm unrelated root drift", NPM, `{"dependencies":{"u":"^1"}}`, npmLock(`{}`, npmTarget), "t", Requirements{}},
		{"npm two root fields", NPM, `{"dependencies":{"t":"1"},"optionalDependencies":{"t":"1"}}`,
			npmLock(`{"dependencies":{"t":"1"},"optionalDependencies":{"t":"1"}}`, npmTarget),
			"t", Requirements{Root: []Rule{{"dependencies", "1"}, {"optionalDependencies", "1"}}, Issue: IssueRootScope}},
		{"npm absent", NPM, `{}`, npmLock(`{}`, ""), "t", Requirements{Issue: IssueAbsent}},
		{"npm alias away", NPM, `{"dependencies":{"t":"npm:u@^1"}}`,
			npmLock(`{"dependencies":{"t":"npm:u@^1"}}`, `"node_modules/t":{"name":"u","version":"1"}`),
			"t", Requirements{Root: rule("dependencies", "npm:u@^1"), Issue: IssueAlias}},
		{"npm alias to a scoped target", NPM, `{"dependencies":{"old":"npm:@s/t@^1"}}`,
			npmLock(`{"dependencies":{"old":"npm:@s/t@^1"}}`, `"node_modules/@s/t":{"version":"1"},"node_modules/old":{"name":"@s/t","version":"1"}`),
			"@s/t", Requirements{Issue: IssueAlias}},
		{"npm git spec", NPM, `{"dependencies":{"t":"o/r"}}`, npmLock(`{"dependencies":{"t":"o/r"}}`, npmTarget),
			"t", Requirements{Root: rule("dependencies", "o/r"), Issue: IssueUnsupportedURL}},
		{"npm nested override", NPM, `{"overrides":{"a@1":{"t@^1":"1.2"}}}`, npmLock(`{}`, npmTarget), "t", Requirements{Issue: IssueOverride}},
		{"npm override alias", NPM, `{"overrides":{"a":"npm:t@1"}}`, npmLock(`{}`, npmTarget), "t", Requirements{Issue: IssueOverride}},
		{"npm unrelated override", NPM, `{"overrides":{"a":{".":"1","b":"$b"}}}`, npmLock(`{}`, npmTarget), "t", Requirements{}},
		{"npm bundled", NPM, `{}`, npmLock(`{}`, `"node_modules/t":{"version":"1","inBundle":true}`), "t", Requirements{Issue: IssueBundled}},
		{"npm inside a shrinkwrap", NPM, `{}`,
			npmLock(`{}`, `"node_modules/a":{"version":"1","hasShrinkwrap":true},"node_modules/a/node_modules/t":{"version":"1"}`),
			"t", Requirements{Issue: IssueBundled}},
		{"npm linked target", NPM, `{}`,
			npmLock(`{}`, `"node_modules/t":{"resolved":"packages/t","link":true},"packages/t":{"version":"1"}`), "t", Requirements{Issue: IssueLocal}},
		{"npm workspace parent", NPM, `{"workspaces":["packages/*"]}`,
			npmLock(`{}`, npmTarget+`,"node_modules/w":{"resolved":"packages/w","link":true},"packages/w":{"devDependencies":{"t":"^1"}}`),
			"t", Requirements{Require: []string{"^1"}, Issue: IssueLocalParent}},
		{"npm unrelated workspace", NPM, `{}`,
			npmLock(`{}`, npmTarget+`,"node_modules/w":{"resolved":"packages/w","link":true},"packages/w":{}`), "t", Requirements{}},
		{"npm target requires itself", NPM, `{}`,
			npmLock(`{}`, `"node_modules/t":{"version":"1","dependencies":{"t":"^1"}}`), "t", Requirements{Issue: IssueSelf}},
		{"npm target without a version", NPM, `{}`, npmLock(`{}`, `"node_modules/t":{}`), "t", Requirements{Issue: IssueVersions}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Maps are walked in random order, so repeat to catch any effect.
			for range 20 {
				index, err := Parse(tt.eco, []byte(tt.manifest), []byte(tt.lock))
				if err != nil {
					t.Fatal(err)
				}
				if got := index.For(tt.target); !reflect.DeepEqual(got, tt.want) {
					t.Fatalf("got %+v, want %+v", got, tt.want)
				}
			}
		})
	}
}

func TestNPMRestrictionsFollowTheInstalledCopy(t *testing.T) {
	root := `{"dependencies":{"@scope/t":"1.0.0"}}`
	lock := npmLock(root, `
		"node_modules/@scope/t":{"version":"1.0.0"},
		"node_modules/a":{"version":"1.0.0","optionalDependencies":{"@scope/t":"^2"}},
		"node_modules/a/node_modules/@scope/t":{"version":"2.1.0"},
		"node_modules/a/node_modules/b":{"version":"1.0.0","peerDependencies":{"@scope/t":"^2.1"}},
		"node_modules/c":{"version":"1.0.0","dependencies":{"@scope/t":"~1.0.0"}}`)
	index, err := Parse(NPM, []byte(root), []byte(lock))
	if err != nil {
		t.Fatal(err)
	}
	if index.For("@scope/t").Issue != IssueVersions {
		t.Fatal("choosing one version by name would be ambiguous")
	}
	for path, want := range map[string]Requirements{
		"node_modules/@scope/t":                {Root: []Rule{{"dependencies", "1.0.0"}}, Require: []string{"~1.0.0"}},
		"node_modules/a/node_modules/@scope/t": {Require: []string{"^2", "^2.1"}},
	} {
		if got := index.ForOccurrence("@scope/t", path); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %+v, want %+v", path, got, want)
		}
	}
}

func TestNewlyMissingRequirements(t *testing.T) {
	index := func(eco, manifest, lock string) *Index {
		t.Helper()
		idx, err := Parse(eco, []byte(manifest), []byte(lock))
		if err != nil {
			t.Fatal(err)
		}
		return idx
	}
	root := `{"dependencies":{"old":"^1","opt":"1"},"optionalDependencies":{"opt":"1"},"peerDependencies":{"peer":"1"}}`
	child := `"node_modules/a":{"version":"1","dependencies":{"old":"^1","optional":"1"},"optionalDependencies":{"optional":"1"},"devDependencies":{"dev":"*"},"peerDependencies":{"peer":"*"}}`
	npm := index(NPM, root, npmLock(root, child))
	before := index(NPM, root, npmLock(root, ""))
	// The root already had this gap, but the new parent does not.
	if got := npm.MissingSince(before); !reflect.DeepEqual(got, []Missing{{"old", "node_modules/a", "dependencies", "^1"}}) {
		t.Fatal(got)
	}
	if got := npm.MissingSince(npm); len(got) != 0 {
		t.Fatal(got)
	}
	if got := before.MissingSince(index(NPM, "{}", npmLock("{}", ""))); !reflect.DeepEqual(got, []Missing{{"old", "", "dependencies", "^1"}}) {
		t.Fatal(got)
	}
	composer := index(Composer, `{"name":"a/root","provide":{"a/root-api":"*"},"require":{"php":"^8","ext-json":"*"}}`, composerLock(
		`{"name":"a/parent","version":"1","require":{"a/root":"^1","a/root-api":"*","a/virtual":"*","a/other":"*","a/lost":"^1"},"conflict":{"a/no":"*"}},
		 {"name":"a/provider","version":"1","provide":{"a/virtual":"1"},"replace":{"a/other":"self.version"}}`, ""))
	if got := composer.MissingSince(index(Composer, "{}", composerLock("", ""))); !reflect.DeepEqual(got, []Missing{{"a/lost", "a/parent", "require", "^1"}}) {
		t.Fatal(got)
	}
}

func TestParseRefusesInvalidDocuments(t *testing.T) {
	composer, npm := composerLock("", ""), npmLock(`{}`, "")
	tests := []struct {
		name, eco, manifest, lock string
		want                      error
	}{
		{"ecosystem", "pypi", `{}`, composer, ErrEcosystem},
		{"empty manifest", Composer, ``, composer, ErrManifest},
		{"null manifest", Composer, `null`, composer, ErrManifest},
		{"trailing content", Composer, `{}{}`, composer, ErrManifest},
		{"repeated member", Composer, `{"require":{"SECRET/a":"1","SECRET/a":"2"}}`, composer, ErrManifest},
		{"variant section", Composer, `{"Require":{"SECRET/a":"1"}}`, composer, ErrManifest},
		{"expression type", Composer, `{"require":{"SECRET/a":1}}`, composer, ErrManifest},
		{"null expression", Composer, `{"require":{"SECRET/a":null}}`, composer, ErrManifest},
		{"filled list", Composer, `{"require":["SECRET/a"]}`, composer, ErrManifest},
		{"invalid UTF-8", Composer, "{\"require\":{\"a/\xff\":\"1\"}}", composer, ErrManifest},
		{"npm lock for composer", Composer, `{}`, npm, ErrLock},
		{"null entry", Composer, `{}`, composerLock(`null`, ""), ErrLock},
		{"missing version", Composer, `{}`, composerLock(`{"name":"SECRET/a"}`, ""), ErrLock},
		{"package name", Composer, `{}`, composerLock(`{"name":"SECRET","version":"1"}`, ""), ErrLock},
		{"package locked twice", Composer, `{}`, composerLock(`{"name":"s/a","version":"1"}`, `{"name":"S/A","version":"1"}`), ErrLock},
		{"dist type", Composer, `{}`, composerLock(`{"name":"s/a","version":"1","dist":{"type":1}}`, ""), ErrLock},
		{"aliases", Composer, `{}`, `{"packages":[],"packages-dev":[],"aliases":[{}]}`, ErrLock},
		{"composer lock for npm", NPM, `{}`, composer, ErrLock},
		{"lock version 1", NPM, `{}`, `{"lockfileVersion":1,"packages":{"":{}}}`, ErrLock},
		{"no root entry", NPM, `{}`, `{"lockfileVersion":3,"packages":{}}`, ErrLock},
		{"npm list", NPM, `{"dependencies":[]}`, npm, ErrManifest},
		{"npm override list", NPM, `{"overrides":["SECRET"]}`, npm, ErrManifest},
		{"npm null override", NPM, `{"overrides":{"SECRET":null}}`, npm, ErrManifest},
		{"npm null flag", NPM, `{}`, npmLock(`{}`, `"node_modules/a":{"version":"1","link":null}`), ErrLock},
		{"npm empty path name", NPM, `{}`, npmLock(`{}`, `"node_modules/":{"version":"1"}`), ErrLock},
		{"npm bare scope", NPM, `{}`, npmLock(`{}`, `"node_modules/@s":{"version":"1"}`), ErrLock},
		{"npm deep path name", NPM, `{}`, npmLock(`{}`, `"node_modules/a/b":{"version":"1"}`), ErrLock},
		{"npm conflict markers", NPM, `{"x":"<<<<<<< ======= >>>>>>>"}`, npm, ErrManifest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			index, err := Parse(tt.eco, []byte(tt.manifest), []byte(tt.lock))
			if index != nil || !errors.Is(err, tt.want) {
				t.Fatalf("got %v, %v, want %v", index, err, tt.want)
			}
			if strings.Contains(err.Error(), "SECRET") {
				t.Fatalf("error leaks input, %v", err)
			}
		})
	}
}

func TestIndexIsIndependent(t *testing.T) {
	manifest := []byte(`{"require":{"v/t":"^1"}}`)
	lock := []byte(composerLock(`{"name":"v/t","version":"1"},{"name":"a/a","version":"1","require":{"v/t":"~1"},"conflict":{"v/t":"1.5"}}`, ""))
	before := [][]byte{bytes.Clone(manifest), bytes.Clone(lock)}
	index, err := Parse(Composer, manifest, lock)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(manifest, before[0]) || !bytes.Equal(lock, before[1]) {
		t.Fatal("Parse changed its input")
	}
	want := index.For("v/t")
	clear(manifest)
	clear(lock)
	got := index.For("v/t")
	got.Root[0].Expression, got.Require[0], got.Conflict[0] = "x", "x", "x"
	if again := index.For("v/t"); !reflect.DeepEqual(again, want) {
		t.Fatalf("got %+v, want %+v", again, want)
	}
	for _, empty := range []*Index{nil, {}} {
		if got := empty.For("v/t"); got.Issue != IssueAbsent {
			t.Fatalf("got %+v", got)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(`{"require":{"v/t":"^1"}}`, composerLock(`{"name":"v/t","version":"1","replace":{"v/u":"self.version"}}`, ""))
	f.Add(`{"overrides":{"@":{"":"npm:"}},"dependencies":{"t":"npm:@"}}`, npmLock(`{}`, `"/node_modules/t":{},"a/":{},"packages/w":{"dependencies":{"t":"1"}}`))
	f.Fuzz(func(t *testing.T, manifest, lock string) {
		for _, eco := range []string{Composer, NPM} {
			if index, err := Parse(eco, []byte(manifest), []byte(lock)); err == nil {
				for name := range index.edges {
					index.For(name)
				}
			}
		}
	})
}
