//go:build linux

package golang

import (
	"slices"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/projectlane"
)

func sum(letter string) string { return "h1:" + strings.Repeat(letter, 43) + "=" }

func modulesOf(t *testing.T, d document) (names []string, read contents) {
	t.Helper()
	d.Schema = 1
	read, err := d.read()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range read.modules {
		name := f.path + "@" + f.version
		if f.alias != "" {
			name += " for " + f.alias
		}
		if f.direct {
			name += " direct"
		}
		names = append(names, name)
	}
	return names, read
}

func TestTheModulesOfADocument(t *testing.T) {
	mod := `module own.test/m
go 1.21
require (
	a.test/x v1.0.0
	a.test/y v1.0.0 // indirect
	a.test/unhashed v1.0.0 // indirect
	a.test/z v1.0.0
	a.test/w v1.0.0
)
replace a.test/z => ./z
replace a.test/w => b.test/w v1.2.0
`
	sums := "a.test/x v1.0.0 " + sum("a") + "\na.test/y v1.0.0 " + sum("b") + "\na.test/unhashed v1.0.0/go.mod " + sum("c") +
		"\nb.test/w v1.2.0 " + sum("d") + "\na.test/old v0.1.0 " + sum("e") + "\n"
	d := document{Mods: []member{{Dir: ".", Mod: mod, Sum: sums}}}
	names, read := modulesOf(t, d)
	if want := []string{"a.test/x@v1.0.0 direct", "a.test/y@v1.0.0", "b.test/w@v1.2.0 for a.test/w direct"}; !slices.Equal(names, want) {
		t.Errorf("%q", names)
	}
	if !slices.Equal(read.local, []string{"a.test/z"}) || !slices.Equal(read.unbuilt, []string{"a.test/old@v0.1.0"}) {
		t.Errorf("%+v", read)
	}
	d.Whole = true
	if names, _ = modulesOf(t, d); !slices.Contains(names, "a.test/old@v0.1.0") || len(names) != 4 {
		t.Errorf("whole: %q", names)
	}
	d.Whole, d.Vendor = false, "# a.test/x v1.0.0\n## explicit\na.test/x\n# a.test/new v1.0.0\na.test/new\n"
	names, read = modulesOf(t, d)
	if want := []string{"a.test/new@v1.0.0", "a.test/x@v1.0.0 direct"}; !slices.Equal(names, want) || read.modules[0].hash != "vendored" {
		t.Errorf("vendored: %q %+v", names, read)
	}
	d.Vendor, d.Work = "", "replace \"a.test/x\" => \"c.test/x\" v1.0.0\n"
	if names, _ = modulesOf(t, d); slices.Contains(names, "a.test/x@v1.0.0 direct") {
		t.Errorf("a replacement of go.work wins: %q", names)
	}
}

func TestStartKeepsGoFromChangingWhatWasJudged(t *testing.T) {
	for text, want := range map[string]string{
		"build ./...":                 "build ./...",
		"build -mod=mod ./...":        "build -mod=readonly ./...",
		"-C sub test -mod mod -v ./x": "-C sub test -mod=readonly -v ./x",
		"run -mod=mod . -mod=mod":     "run -mod=readonly . -mod=mod",
	} {
		args := strings.Fields(text)
		c := &command{args: args, line: readLine(args)}
		if got := strings.Join(c.start(), " "); got != want {
			t.Errorf("%q: %q, not %q", text, got, want)
		}
	}
}

func TestGoGrammar(t *testing.T) {
	eco, _ := projectlane.EcosystemOf(ecosystem)
	for _, name := range []string{"golang.org/x/text", "github.com/BurntSushi/toml", "gopkg.in/yaml.v3", "example.com"} {
		if !eco.ValidName(name) {
			t.Errorf("%q is a module path", name)
		}
	}
	for _, name := range []string{"text", "", "a.test/../x", "a.test/x y", "-a.test/x", "a.test/x@v1", "a.test/x\n"} {
		if eco.ValidName(name) {
			t.Errorf("%q is none", name)
		}
	}
	for _, version := range []string{"v1.2.3", "v0.0.0-20200101000000-abcdefabcdef", "v2.0.0+incompatible", "v0.0.1-go1.21.0.linux-amd64"} {
		if !eco.ValidVersion(version) {
			t.Errorf("%q is a version", version)
		}
	}
	for _, version := range []string{"1.2.3", "v1", "latest", "v1.2.3/go.mod", ""} {
		if eco.ValidVersion(version) {
			t.Errorf("%q is none", version)
		}
	}
}

func TestTheRecordOfAVersion(t *testing.T) {
	if got := proxyRecords.Path("github.com/BurntSushi/toml", "v1.0.0"); got != "/github.com/!burnt!sushi/toml/@v/v1.0.0.info" {
		t.Error(got)
	}
	doc, err := proxyRecords.Parse(strings.NewReader(`{"Version":"v1.0.0","Time":"2020-01-01T00:00:00Z"}`), []string{"v1.0.0"})
	if err != nil || doc.Times["v1.0.0"] != "2020-01-01T00:00:00Z" || !doc.Listed["v1.0.0"] {
		t.Errorf("%+v %v", doc, err)
	}
	if doc, err := proxyRecords.Parse(strings.NewReader(`{"Version":"v1.0.1","Time":"2020-01-01T00:00:00Z"}`), []string{"v1.0.0"}); err != nil || doc.Listed["v1.0.0"] {
		t.Errorf("the record of another version: %+v %v", doc, err)
	}
	if _, err := proxyRecords.Parse(strings.NewReader("not found"), nil); err == nil {
		t.Error("an answer that is no record")
	}
}

func TestEveryVersionTheProxyLists(t *testing.T) {
	doc, err := proxyRecords.List(strings.NewReader("v1.0.0\nv1.1.0\n"))
	if err != nil || len(doc.Listed) != 2 || !doc.Listed["v1.1.0"] || proxyRecords.ListPath("github.com/BurntSushi/toml") != "/github.com/!burnt!sushi/toml/@v/list" {
		t.Errorf("%+v %v", doc, err)
	}
}
