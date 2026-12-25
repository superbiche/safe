package gate

import (
	"reflect"
	"strings"
	"testing"
)

func TestTheCommandIsFoundPastGlobalOptions(t *testing.T) {
	for _, c := range []struct {
		tool, line string
		at         int
		unknown    string
	}{
		{"pnpm", "add x", 0, ""},
		{"pnpm", "--filter app add x", 2, ""},
		{"pnpm", "--filter=app add x", 1, ""},
		{"pnpm", "--global false add x", 2, ""},
		{"pnpm", "--global add x", 1, ""},
		{"pnpm", "--config add x", 1, ""},
		{"pnpm", "--surprise add x", -1, "--surprise"},
		{"pnpm", "-- add x", 1, ""},
		{"pnpm", "--version", -1, ""},
		{"bun", "-e add", -1, ""},
		{"bun", "--cwd sub add x", -1, "--cwd"},
		{"yarn", "--cwd sub add x", 2, ""},
		{"go", "-C sub get x", -1, "-C"},
		{"pip", "--python 3.12 install x", 2, ""},
	} {
		if at, unknown := globalFlags[c.tool].Locate(strings.Fields(c.line)); at != c.at || unknown != c.unknown {
			t.Errorf("%s %s: %d %q", c.tool, c.line, at, unknown)
		}
	}
}

func TestASpecIsANameAndAnExactVersion(t *testing.T) {
	for _, c := range []struct {
		read func(string) string
		word string
		want string
	}{
		{NpmSpec, "x", "x"}, {NpmSpec, "x@1.0.0", "x@1.0.0"}, {NpmSpec, "x@latest", "x"}, {NpmSpec, "@s/x", "@s/x"},
		{NpmSpec, "@s/x@1.0.0", "@s/x@1.0.0"}, {NpmSpec, "a@npm:x@1.0.0", "x@1.0.0"}, {NpmSpec, "a@npm:@s/x@1.0.0", "@s/x@1.0.0"},
		{NpmSpec, "x:1.0.0", "x@1.0.0"}, {NpmSpec, "@s/x:1.0.0", "@s/x@1.0.0"}, {NpmSpec, "", ""},
		{PythonSpec, "x==1.0", "x@1.0"}, {PythonSpec, "x@1.0", "x@1.0"}, {PythonSpec, "x>=1", "x>=1"}, {PythonSpec, "x", "x"},
		{PythonSpec, "x[a,b]==1.0", "x@1.0"}, {PythonSpec, "x-y.z [a] ==1.0", "x-y.z@1.0"}, {PythonSpec, "x[a]", "x"}, {PythonSpec, "x[a]>=1", "x>=1"},
		{GoSpec, "m.example/x@v1.0.0", "m.example/x@v1.0.0"}, {GoSpec, "m.example/x@latest", "m.example/x"},
	} {
		if got := c.read(c.word); got != c.want {
			t.Errorf("%s: %s, not %s", c.word, got, c.want)
		}
	}
}

func TestTheSourcesOfACommandLine(t *testing.T) {
	for _, c := range []struct {
		family, line string
		want         Selectors
	}{
		{"npm", "--registry a --registry b --registry a/", Selectors{Registries: []string{"b", "a"}}},
		{"npm", "--tag=next --prefix sub --globalconfig g", Selectors{DistTag: "next", ProjectDir: "sub", GlobalConfig: "g"}},
		{"python", "-i a --extra-index-url=b --find-links c --no-index", Selectors{Registries: []string{"a", "b", "c", "local:no-index"}, FindLinks: true}},
		{"python", "-ia -fb", Selectors{Registries: []string{"a", "b"}, FindLinks: true}},
		{"cargo", "--index a --registry=b", Selectors{Registries: []string{"a", "b"}}},
		{"composer", "--repository a --repository-url=b -d sub", Selectors{Registries: []string{"a", "b"}, ProjectDir: "sub"}},
	} {
		if got := ReadSelectors(c.family, strings.Fields(c.line)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s %s: %+v", c.family, c.line, got)
		}
	}
}
