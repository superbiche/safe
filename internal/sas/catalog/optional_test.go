package catalog

import (
	"slices"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/strictjson"
)

func npmOptionalVersions(raw []byte, requests []NPMOptional) []string {
	root, _ := strictjson.ParseObject(raw)
	return optionalPins(optionalSection(root), requests)
}

const (
	codexName    = "@openai/codex"
	codexLinux   = "@openai/codex-linux-x64"
	codexVersion = "0.180.0-linux-x64"
)

// codexManifest is the shape of the published @openai/codex 0.180.0 manifest.
const codexManifest = `{
	"name": "@openai/codex", "version": "0.180.0",
	"dist": {"tarball": "https://registry.npmjs.org/@openai/codex/-/codex-0.180.0.tgz", "integrity": "sha512-x"},
	"optionalDependencies": {
		"@openai/codex-linux-x64": "npm:@openai/codex@0.180.0-linux-x64",
		"@openai/codex-darwin-arm64": "npm:@openai/codex@0.180.0-darwin-arm64"
	}
}`

func TestNPMOptionalVersionsCodexAlias(t *testing.T) {
	if _, err := parseManifest([]byte(codexManifest), "linux/amd64"); err != nil {
		t.Fatal(err)
	}
	got := npmOptionalVersions([]byte(codexManifest), []NPMOptional{
		{Name: codexName, As: "@openai/codex-darwin-arm64"},
		{Name: codexName, As: "@openai/codex-win32-x64"}, // not listed
		{Name: codexName, As: codexLinux},
		{Name: codexLinux},                   // the key is an alias, not that package
		{Name: codexName},                    // the parent is not its own companion
		{Name: codexName, As: "constructor"}, // not listed
	})
	want := []string{"0.180.0-darwin-arm64", "", codexVersion, "", "", ""}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// Every request is answered on its own: a refused sibling changes nothing.
func TestNPMOptionalVersionsSiblings(t *testing.T) {
	raw := `{"dependencies": {"only-dep": "1.0.0"}, "devDependencies": {"only-dep": "1.0.0"},
		"peerDependencies": {"only-dep": "1.0.0"}, "optionalDependencies": {
		"plain": "1.2.3", "@s/scoped": "1.2.3-rc.1+build.5", "same": "npm:same@2.0.0", "short": "npm:other@3.0.0",
		"range": "^1.2.3", "number": 1, "null": null, "object": {"version": "1.0.0"}, "list": ["1.0.0"],
		"twice": "1.0.0", "Twice": "1.0.0", "": "1.0.0", " spaced": "1.0.0"}}`
	cases := []struct {
		request NPMOptional
		want    string
	}{
		{NPMOptional{Name: "plain"}, "1.2.3"},
		{NPMOptional{Name: "plain", As: "plain"}, "1.2.3"},
		{NPMOptional{Name: "@s/scoped"}, "1.2.3-rc.1+build.5"},
		{NPMOptional{Name: "same"}, "2.0.0"},
		{NPMOptional{Name: "other", As: "short"}, "3.0.0"},
		{NPMOptional{Name: "other", As: "plain"}, ""}, // a direct version is of the key's own package
		{NPMOptional{Name: "Other", As: "short"}, ""},
		{NPMOptional{Name: "short"}, ""},
		{NPMOptional{Name: "range"}, ""},
		{NPMOptional{Name: "number"}, ""},
		{NPMOptional{Name: "null"}, ""},
		{NPMOptional{Name: "object"}, ""},
		{NPMOptional{Name: "list"}, ""},
		{NPMOptional{Name: "twice"}, ""},
		{NPMOptional{Name: "Twice"}, ""},
		{NPMOptional{Name: "Plain"}, ""},
		{NPMOptional{Name: "only-dep"}, ""},
		{NPMOptional{}, ""},
		{NPMOptional{As: "plain"}, ""},
		{NPMOptional{Name: " spaced"}, ""},
		{NPMOptional{Name: "plain", As: " spaced"}, ""},
		{NPMOptional{Name: "../plain"}, ""},
		{NPMOptional{Name: "plain"}, "1.2.3"},
	}
	var requests []NPMOptional
	var want []string
	for _, c := range cases {
		requests, want = append(requests, c.request), append(want, c.want)
	}
	got := npmOptionalVersions([]byte(raw), requests)
	if len(got) != len(want) {
		t.Fatalf("%d answers for %d requests", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%+v: got %q, want %q", requests[i], got[i], want[i])
		}
	}
}

func TestNPMOptionalVersionsRefusedValues(t *testing.T) {
	versions := []string{"", "1", "1.2", "1.x", "*", "^1.2.3", "~1.2.3", ">=1.2.3", "=1.2.3", "v1.2.3", "1.2.3 || 2.0.0",
		"1.2.3 - 2.0.0", " 1.2.3", "1.2.3 ", `1.2.3\n`, "01.2.3", "1.2.3-", "1.2.3-01", "1.2.3+", "1.2.3@1.2.3",
		"9007199254740992.0.0", "latest", "1.2.3-" + strings.Repeat("a", 256)}
	values := slices.Clone(versions)
	for _, version := range versions {
		values = append(values, "npm:pkg@"+version)
	}
	values = append(values, "npm:pkg", "npm:1.2.3", "npm:@1.2.3", "npm:other@1.2.3", "npm:Pkg@1.2.3", "npm:@s/pkg@1.2.3",
		"NPM:pkg@1.2.3", " npm:pkg@1.2.3", "npm: pkg@1.2.3", "npm:pkg @1.2.3", "npm:npm:pkg@1.2.3", "npm://pkg@1.2.3",
		"npm:pkg%401.2.3", "pkg@1.2.3", "workspace:1.2.3", "jsr:pkg@1.2.3", "file:../pkg", "../pkg", "/pkg", "owner/pkg",
		"github:owner/pkg#1.2.3", "git+https://example.test/pkg.git#1.2.3", "https://registry.npmjs.org/pkg/-/pkg-1.2.3.tgz")
	requests := []NPMOptional{{Name: "pkg"}, {Name: "pkg", As: "alias"}, {Name: "good"}}
	for _, value := range values {
		raw := `{"optionalDependencies": {"pkg": "` + value + `", "alias": "` + value + `", "good": "1.0.0"}}`
		if got := npmOptionalVersions([]byte(raw), requests); !slices.Equal(got, []string{"", "", "1.0.0"}) {
			t.Errorf("%q: got %q", value, got)
		}
	}
}

func TestNPMOptionalVersionsRefusedDocuments(t *testing.T) {
	for _, raw := range []string{
		`{"optionalDependencies":{"pkg":"1.0.0","pKg":"2.0.0"}}`,
		``, `null`, `[]`, `"1.0.0"`, `{}`, `{`,
		`{"optionalDependencies": null}`,
		`{"optionalDependencies": []}`,
		`{"optionalDependencies": "pkg"}`,
		`{"optionaldependencies": {"pkg": "1.0.0"}}`,
		`{" optionalDependencies": {"pkg": "1.0.0"}}`,
		`{"dist": {"optionalDependencies": {"pkg": "1.0.0"}}}`,
		`{"optionalDependencies": {"pkg": "1.0.0"}, "OptionalDependencies": {}}`,
		`{"optionalDependencies": {"pkg": "1.0.0"}, "optionalDependencies": {"pkg": "1.0.0"}}`,
		`{"optionalDependencies": {"pkg": "1.0.0", "pkg": "1.0.0"}}`,
		`{"optionalDependencies": {"pkg": "1.0.0", "\u0070kg": "1.0.0"}}`,
		`{"optionalDependencies": {"pkg": "1.0.0"}} {}`,
	} {
		if got := npmOptionalVersions([]byte(raw), []NPMOptional{{Name: "pkg"}}); !slices.Equal(got, []string{""}) {
			t.Errorf("%s: got %q", raw, got)
		}
	}
	if got := npmOptionalVersions([]byte(codexManifest), nil); len(got) != 0 {
		t.Errorf("no request: got %q", got)
	}
}
