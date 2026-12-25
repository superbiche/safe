//go:build linux

package golang

import (
	"slices"
	"strings"
	"testing"
)

func TestReadModfile(t *testing.T) {
	m, err := readModfile([]byte(`// a comment
module "example.test/own" // Deprecated: no

go 1.24.0
toolchain go1.24.3
godebug default=go1.21
tool example.test/cmd/gen

require example.test/one v1.0.0
require (
	example.test/two v2.0.0+incompatible // indirect
	"example.test/three" v0.0.0-20200101000000-abcdefabcdef // indirect; needed by x
	example.test/four v1.0.0 // not indirect
)
exclude example.test/one v0.9.0
retract [v1.0.0, v1.1.0] // bad
replace (
	example.test/one v1.0.0 => example.test/fork v1.0.1
	example.test/two => ../two
	example.test/three => ` + "`/abs/dir with space`" + `
)
`))
	if err != nil {
		t.Fatal(err)
	}
	if m.module != "example.test/own" || m.goVersion != "1.24.0" || m.toolchain != "go1.24.3" || m.minor() != 24 {
		t.Errorf("head: %+v", m)
	}
	var got []string
	for _, r := range m.requires {
		mark := ""
		if r.indirect {
			mark = " indirect"
		}
		with, replaced, local := resolved(r.module, m.replaces)
		if replaced {
			mark += " => " + with.path + " " + with.version
		}
		if local {
			mark += "(local)"
		}
		got = append(got, r.path+" "+r.version+mark)
	}
	want := []string{
		"example.test/one v1.0.0 => example.test/fork v1.0.1",
		"example.test/two v2.0.0+incompatible indirect => ../two (local)",
		"example.test/three v0.0.0-20200101000000-abcdefabcdef indirect => /abs/dir with space (local)",
		"example.test/four v1.0.0",
	}
	if !slices.Equal(got, want) {
		t.Errorf("requires:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestAModfileTheLaneDoesNotUnderstandIsNotRead(t *testing.T) {
	for _, text := range []string{
		"modules example.test/x v1.0.0",
		"require example.test/x",
		"require (\nexample.test/x v1.0.0",
		"require example.test/x v1.0.0 extra",
		"replace example.test/x v1.0.0",
		"replace example.test/x => example.test/y",
		"replace a b c => ./x",
		"/* no */ go 1.21",
		"require \"example.test/x v1.0.0",
		"require example.test/x ( v1.0.0",
	} {
		if _, err := readModfile([]byte(text)); err == nil {
			t.Errorf("%q was read", text)
		}
	}
}

func TestTheReplacementOfOneVersionWins(t *testing.T) {
	m, err := readModfile([]byte("replace a.test/x => ./all\nreplace a.test/x v1.0.0 => b.test/x v1.0.1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if with, _, local := resolved(module{"a.test/x", "v1.0.0"}, m.replaces); with.path != "b.test/x" || local {
		t.Errorf("the version's own replacement: %v", with)
	}
	if _, _, local := resolved(module{"a.test/x", "v1.1.0"}, m.replaces); !local {
		t.Error("the other versions take the general one")
	}
}

func TestReadSums(t *testing.T) {
	sums := map[module]string{}
	err := readSums([]byte("a.test/x v1.0.0 h1:one=\na.test/x v1.0.0/go.mod h1:two=\na.test/x v1.0.0 h1:one=\n\n"), sums)
	if err != nil || len(sums) != 1 || sums[module{"a.test/x", "v1.0.0"}] != "h1:one=" {
		t.Errorf("%v %v", sums, err)
	}
	for _, text := range []string{"a.test/x v1.0.0 h1:other=\n", "a.test/x v1.0.0\n"} {
		if readSums([]byte(text), sums) == nil {
			t.Errorf("%q was read", text)
		}
	}
}

func TestReadVendored(t *testing.T) {
	got, err := readVendored([]byte(`## workspace
# a.test/x v1.0.0
## explicit; go 1.21
a.test/x
a.test/x/sub
# a.test/none v1.0.0
## explicit
# a.test/y v1.0.0 => b.test/y v1.0.1
a.test/y
# a.test/z v1.0.0 => ./z
a.test/z
# a.test/w => b.test/w v2.0.0
`))
	if err != nil {
		t.Fatal(err)
	}
	if want := []module{{"a.test/x", "v1.0.0"}, {"b.test/y", "v1.0.1"}}; !slices.Equal(got, want) {
		t.Errorf("%v", got)
	}
}

func TestEscape(t *testing.T) {
	if got := escape("github.com/BurntSushi/toml"); got != "github.com/!burnt!sushi/toml" {
		t.Error(got)
	}
}
