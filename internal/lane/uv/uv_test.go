//go:build linux

package uv

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/tomlread"
)

func TestReadLine(t *testing.T) {
	type want struct {
		verb, refused                                          string
		resolution, upgrades, adding, selection, operands, run []string
	}
	for text, w := range map[string]want{
		"sync --no-dev --group docs -q":     {verb: "sync", selection: []string{"--no-dev", "--group", "docs"}},
		"sync --all-packages --no-editable": {verb: "sync", selection: []string{"--all-packages", "--no-editable"}},
		"--project sub sync -Uq":            {verb: "sync", upgrades: []string{"--upgrade"}},
		"sync -Prequests":                   {verb: "sync", upgrades: []string{"--upgrade-package", "requests"}},
		"sync -P=requests --extra=x":        {verb: "sync", upgrades: []string{"--upgrade-package", "requests"}, selection: []string{"--extra", "x"}},
		"add --group docs a b==1":           {verb: "add", adding: []string{"--group", "docs"}, selection: []string{"--group", "docs"}, operands: []string{"a", "b==1"}},
		"add --extra security requests":     {verb: "add", adding: []string{"--extra", "security"}, operands: []string{"requests"}},
		"remove --package one -- a":         {verb: "remove", adding: []string{"--package", "one"}, operands: []string{"a"}},
		"lock --prerelease allow":           {verb: "lock", resolution: []string{"--prerelease", "allow"}},
		"run -m pytest -q --upgrade":        {verb: "run", run: []string{"pytest", "-q", "--upgrade"}},
		"run --extra dev -- pytest -x":      {verb: "run", selection: []string{"--extra", "dev"}, run: []string{"pytest", "-x"}},
		"sync --no-binary":                  {verb: "sync", refused: "the option --no-binary"},
		"sync --what":                       {verb: "sync", refused: "the option --what, which safe does not know"},
		"sync --quiet=1":                    {verb: "sync", refused: "a value for the option --quiet"},
		"lock --no-dev":                     {verb: "lock", refused: "the option --no-dev, which uv lock does not have"},
		"add x --rev":                       {verb: "add", operands: []string{"x"}, refused: "the option --rev without its value"},
		"run --isolated python":             {verb: "run", refused: "the option --isolated", run: []string{"python"}},
		"sync -qz":                          {verb: "sync", refused: "the option -z"},
	} {
		args := strings.Fields(text)
		l := readLine(args)
		got := want{l.verb, l.refused, l.resolution, l.upgrades, l.adding, l.selection, l.operands, nil}
		if l.verb == "run" {
			got.run = args[l.rest:]
		}
		if fmt.Sprint(got) != fmt.Sprint(w) {
			t.Errorf("%s:\n got %+v\nwant %+v", text, got, w)
		}
	}
}

func TestCovers(t *testing.T) {
	for text, want := range map[string]string{
		"sync": "sync", "-q sync": "sync", "--directory x add y": "add", "lock --upgrade": "lock", "run pytest": "run", "remove x": "remove",
		"pip install x": "", "tool run x": "", "venv": "", "": "", "--version": "", "build": "",
		"lock --check": "", "lock --locked": "", "sync --check": "", "sync -h": "", "add --frozen x": "", "remove --frozen x": "", "sync --frozen": "sync",
		"run --no-sync x": "", "run --no-project x": "", "run x --no-sync": "run", "run --script x.py": "", "add --script x.py y": "",
		"run --with x y": "run",
	} {
		if got := Covers(strings.Fields(text)); got != want {
			t.Errorf("uv %s: %q, not %q", text, got, want)
		}
	}
}

// Every option names commands of the lane, and one that has two readings has
// them for different commands.
func TestOptionsAreWhole(t *testing.T) {
	for name, readings := range options {
		seen := ""
		for _, o := range readings {
			if len(readings) > 1 && (o.verbs == "" || strings.ContainsAny(seen, o.verbs)) {
				t.Errorf("%s has two readings for one command", name)
			}
			seen += o.verbs
			if strings.Trim(o.verbs, "sadlr") != "" {
				t.Errorf("%s names a command that is none: %s", name, o.verbs)
			}
		}
	}
	for short, name := range letters {
		if options[name] == nil {
			t.Errorf("-%c is %s, which is no option", short, name)
		}
	}
	for old, name := range aliases {
		if options[name] == nil || options[old] != nil {
			t.Errorf("%s is no other name of %s", old, name)
		}
	}
}

func TestTheCallersVariables(t *testing.T) {
	env := map[string]string{"UV_FROZEN": "1", "UV_PYTHON": "3.12", "UV_NO_SYNC": "true", "UV_PROJECT": "sub"}
	l := readLine([]string{"run", "x"})
	l.environment(func(name string) string { return env[name] })
	if !l.frozen || !l.noSync || !l.idle() || l.python != "3.12" || l.project != "sub" {
		t.Errorf("%+v", l)
	}
	l = readLine([]string{"sync"})
	l.environment(func(name string) string { return map[string]string{"UV_FROZEN": "0", "UV_NO_SYNC": "1"}[name] })
	if l.frozen || l.noSync || l.idle() {
		t.Errorf("a variable that is off, or that sync does not read, counts: %+v", l)
	}
	env = map[string]string{"UV_DEV": "1", "UV_CONSTRAINT": "limits.txt", "UV_NO_BUILD": "1", "UV_NO_BUILD_PACKAGE": "a b"}
	for words, want := range map[string]string{
		"add x":            "[--dev] [--group dev] [--no-build --no-build-package a --no-build-package b] the environment variable UV_CONSTRAINT",
		"add --dev x":      "[--dev] [--group dev] [--no-build --no-build-package a --no-build-package b] the environment variable UV_CONSTRAINT",
		"remove x":         "[--dev] [] [--no-build --no-build-package a --no-build-package b] ",
		"sync --no-build":  "[] [] [--no-build --no-build-package a --no-build-package b] ",
		"run --no-dev cmd": "[] [--no-dev] [--no-build --no-build-package a --no-build-package b] ",
	} {
		l := readLine(strings.Fields(words))
		l.environment(func(name string) string { return env[name] })
		if got := fmt.Sprint(l.adding, " ", l.selection, " ", l.build, " ", l.refused); got != want {
			t.Errorf("%s: %s", words, got)
		}
	}
}

func TestRequirements(t *testing.T) {
	for text, want := range map[string]bool{
		"requests": true, "requests==2.32.0": true, "requests[socks]>=2,<3": true, "a.b_c ~= 1.0 ; python_version > '3'": true, "ruff@0.5.0": true,
		"./x": false, "/abs/x": false, "x @ https://example.org/x.whl": false, "git+https://example.org/x": false, "https://example.org/x.whl": false,
		"x@git+https://e/x": false, "x.whl/": false, "": false,
	} {
		if plainRequirement(text) != want {
			t.Errorf("%q: %v", text, !want)
		}
	}
	l := readLine([]string{"add", "Foo.Bar==1.2 ; python_version > '3'", "ruff@0.5.0", "b>=1", "c==1.*", "d==1,!=2"})
	want := []projectlane.NamedRoot{{Name: "foo-bar", Version: "1.2"}, {Name: "ruff", Version: "0.5.0"}, {Name: "b"}, {Name: "c"}, {Name: "d"}}
	if got := l.named(); !slices.Equal(got, want) {
		t.Errorf("%+v", got)
	}
}

func TestVersions(t *testing.T) {
	for _, pair := range [][2]string{{"1.0", "1"}, {"1.0.0-beta.1", "1b1"}, {"v1.2", "1.2.0"}, {"1.0-1", "1.0.post1"}, {"1.0.RC1", "1rc1"}, {"01.2", "1.2"},
		{"1!2.0", "1!2"}, {"1.0+ubuntu-1", "1+ubuntu.1"}, {"1.0.dev", "1.dev0"}, {"1.0rev3", "1.post3"}} {
		if !sameVersion(pair[0], pair[1]) {
			t.Errorf("%s is %s", pair[0], pair[1])
		}
	}
	for _, pair := range [][2]string{{"1.0", "1.0.1"}, {"1.0a1", "1.0b1"}, {"1!1", "1"}, {"1.0+a", "1.0"}, {"x", "x"}, {"1.0.post1", "1.0"}, {"", ""}} {
		if sameVersion(pair[0], pair[1]) {
			t.Errorf("%s is not %s", pair[0], pair[1])
		}
	}
}

func TestFileNames(t *testing.T) {
	for _, c := range []struct {
		file, name, version string
		wheel, want         bool
	}{
		{"acme_app-2.0.0-py3-none-any.whl", "acme-app", "2.0.0", true, true},
		{"acme_app-2.0.0-1-cp312-abi3-manylinux_2_17_x86_64.whl", "acme-app", "2.0.0", true, true},
		{"acme_app-2.0.0+cu121-cp312-cp312-linux_x86_64.whl", "acme-app", "2.0.0+cu121", true, true},
		{"acme_evil-2.0.0-py3-none-any.whl", "acme-app", "2.0.0", true, false},
		{"acme_app-2.0.1-py3-none-any.whl", "acme-app", "2.0.0", true, false},
		{"acme_app-2.0.0.tar.gz", "acme-app", "2.0.0", true, false},
		{"python-dateutil-2.8.2.tar.gz", "python-dateutil", "2.8.2", false, true},
		{"Zope.Interface-5.0-beta1.zip", "zope-interface", "5.0b1", false, true},
		{"acme-app-extra-2.0.0.tar.gz", "acme-app", "2.0.0", false, false},
		{"acme-app-2.0.0.exe", "acme-app", "2.0.0", false, false},
	} {
		if fits(c.file, c.wheel, c.name, c.version) != c.want {
			t.Errorf("%s for %s@%s: %v", c.file, c.name, c.version, !c.want)
		}
	}
}

const digestA, digestB = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

var published = "https://files.pythonhosted.org/packages/aa/bb/" + strings.Repeat("c", 60) + "/"

func lockText(entries ...string) string {
	return "version = 1\nrevision = 3\nrequires-python = \">=3.11\"\n" + strings.Join(entries, "")
}

func entry(name, version, source, more string) string {
	return fmt.Sprintf("\n[[package]]\nname = %q\nversion = %q\nsource = { %s }\n%s\n", name, version, source, more)
}

const pypiSource = `registry = "https://pypi.org/simple"`

func wheelOf(address, hash string) string {
	return fmt.Sprintf("wheels = [{ url = %q, hash = %q, upload-time = \"2026-01-02T03:04:05.678Z\" }]", address, hash)
}

func TestReadLock(t *testing.T) {
	lock, err := readLock([]byte(lockText(
		entry("demo", "0.1.0", `editable = "."`, "dependencies = [{ name = \"acme-app\" }]\n[package.optional-dependencies]\nmore = [{ name = \"extra\" }]\n[package.dev-dependencies]\ndev = [{ name = \"tool\" }, { name = \"acme-base\" }]"),
		entry("one", "1", `editable = "packages/one"`, "dependencies = [{ name = \"tool\", version = \"1.0\" }]"),
		entry("acme-app", "2.0.0", pypiSource, "dependencies = [{ name = \"acme-base\" }]\n"+wheelOf(published+"acme_app-2.0.0-py3-none-any.whl", digestA)),
		entry("acme-base", "1.0.0", pypiSource, wheelOf(published+"acme_base-1.0.0-py3-none-any.whl", digestB)),
		entry("extra", "1.0", pypiSource, ""), entry("tool", "1.0", pypiSource, ""), entry("tool", "2.0", pypiSource, ""),
	)))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, p := range lock.packages {
		got[p.spec()] = fmt.Sprint(p.dev, p.namedBy)
	}
	for spec, want := range map[string]string{"acme-app@2.0.0": "false []", "acme-base@1.0.0": "false []", "extra@1.0": "false []", "tool@1.0": "false [ packages/one]", "tool@2.0": "true []"} {
		if got[spec] != want {
			t.Errorf("%s: %s, not %s", spec, got[spec], want)
		}
	}
	if at := lock.packages[2].uploaded(); at.Year() != 2026 {
		t.Errorf("the upload time: %v", at)
	}
	for what, text := range map[string]string{
		"another version":    "version = 2\n",
		"no version":         entry("a", "1", pypiSource, ""),
		"a name of its own":  lockText(entry("Acme_App", "1", pypiSource, "")),
		"no source":          lockText("\n[[package]]\nname = \"a\"\nversion = \"1\"\n"),
		"two sources":        lockText(entry("a", "1", pypiSource+`, git = "https://e/x"`, "")),
		"an unknown source":  lockText(entry("a", "1", `oci = "x"`, "")),
		"the same twice":     lockText(entry("a", "1", pypiSource, ""), entry("a", "1", pypiSource, "")),
		"no package version": lockText("\n[[package]]\nname = \"a\"\nsource = { registry = \"https://pypi.org/simple\" }\n"),
		"no toml":            "version = 1\n[[package]\n",
	} {
		if _, err := readLock([]byte(text)); err == nil {
			t.Errorf("%s is read", what)
		}
	}
}

func TestArtifactsAreHeldToTheirIndex(t *testing.T) {
	one := func(source, more string) projectlane.Artifact {
		lock, err := readLock([]byte(lockText(entry("acme-app", "2.0.0", source, more))))
		if err != nil {
			t.Fatal(err)
		}
		return lock.packages[0].artifact()
	}
	good := one(pypiSource, wheelOf(published+"acme_app-2.0.0-py3-none-any.whl", digestA))
	if len(good.Unbound) != 0 || !strings.HasPrefix(good.Hash, "files-sha256:") || good.Source != "https://pypi.org/simple/acme-app/" {
		t.Errorf("%+v", good)
	}
	if other := one(pypiSource, wheelOf(published+"acme_app-2.0.0-py3-none-any.whl", digestB)); other.Hash == good.Hash {
		t.Error("another digest is the same artifact")
	}
	for what, address := range map[string]string{
		"another host":    "https://files.example/packages/aa/bb/" + strings.Repeat("c", 60) + "/acme_app-2.0.0-py3-none-any.whl",
		"another package": published + "evil-2.0.0-py3-none-any.whl",
		"another version": published + "acme_app-2.0.1-py3-none-any.whl",
		"another place":   "https://files.pythonhosted.org/acme_app-2.0.0-py3-none-any.whl",
		"plain http":      strings.Replace(published, "https", "http", 1) + "acme_app-2.0.0-py3-none-any.whl",
		"a user":          strings.Replace(published, "https://", "https://u:p@", 1) + "acme_app-2.0.0-py3-none-any.whl",
		"a query":         published + "acme_app-2.0.0-py3-none-any.whl?x=1",
	} {
		if a := one(pypiSource, wheelOf(address, digestA)); !slices.Contains(a.Unbound, projectlane.ReasonOriginNotCanonical) {
			t.Errorf("%s is held: %+v", what, a)
		}
	}
	if a := one(pypiSource, wheelOf(published+"acme_app-2.0.0-py3-none-any.whl", "md5:0")); a.Hash != "" {
		t.Errorf("a weak digest counts: %+v", a)
	}
	private := `registry = "https://packages.example:8443/pypi/simple"`
	if a := one(private, wheelOf("https://packages.example:8443/pypi/files/acme_app-2.0.0-py3-none-any.whl", digestA)); len(a.Unbound) != 0 || a.Hash == "" {
		t.Errorf("%+v", a)
	}
	if a := one(private, wheelOf("https://packages.example/pypi/files/acme_app-2.0.0-py3-none-any.whl", digestA)); len(a.Unbound) == 0 {
		t.Errorf("another port is the same index: %+v", a)
	}
	if a := one(`git = "https://e/x?rev=1#abc"`, ""); a.Kind != projectlane.KindUnknown {
		t.Errorf("%+v", a)
	}
	// The whole graph takes what this reader makes.
	if _, err := projectlane.NewGraph(ecosystem, []projectlane.Artifact{good}, projectlane.Hosts{}); err != nil {
		t.Error(err)
	}
}

func TestWhatIsNotJudgedSaysWhy(t *testing.T) {
	const mine, other = "https://packages.example/simple", "https://other.example/simple"
	lock, err := readLock([]byte(lockText(
		entry("acme-app", "1.0", pypiSource, ""),
		entry("acme-core", "1.0", `registry = "`+mine+`/"`, ""),
		entry("acme-new", "1.0", `registry = "`+mine+`/"`, ""),
		entry("stranger", "1.0", `registry = "`+other+`"`, ""),
	)))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, one := range lock.outside(
		func(p pkg) bool { return p.name == "acme-core" },
		func(index string) bool { return index == mine },
	) {
		for _, p := range one.packages {
			got[p.name] = one.what
		}
	}
	if len(got) != 2 || !strings.Contains(got["acme-new"], "not in its namespace") || !strings.Contains(got["stranger"], "neither PyPI nor one the operator registered") {
		t.Errorf("%q", got)
	}
}

func TestPins(t *testing.T) {
	for _, text := range []string{"3", "3.12", "3.12.4", "3.13t", "3.14.0rc2", "cpython@3.12", "cpython-3.12.4-linux-x86_64-gnu", "pypy3.10", ">=3.11,<3.14", "python3.12"} {
		if !pin.MatchString(text) {
			t.Errorf("%q is a version", text)
		}
	}
	for _, text := range []string{"/usr/bin/python3", "./python", "evil", "python", "env", "3.12/../x", "bin\\x", "3.12 x"} {
		if pin.MatchString(text) {
			t.Errorf("%q names a program", text)
		}
	}
	root := t.TempDir()
	deep := root + "/a/b"
	os.MkdirAll(deep, 0o755)
	os.WriteFile(root+"/.python-version", []byte("# why\n\n3.12\n3.11\n"), 0o644)
	if got, file := pinned(deep, root); got != "3.12" || file != root+"/.python-version" {
		t.Errorf("%q from %q", got, file)
	}
	if got, _ := pinned(deep, root+"/a"); got != "" {
		t.Errorf("a pin above the project counts: %q", got)
	}
}

func TestBuildRequirements(t *testing.T) {
	for text, want := range map[string]string{
		"": "setuptools >= 40.8.0, wheel",
		"[build-system]\nrequires = [\"hatchling\"]\nbuild-backend = \"hatchling.build\"\n[tool.hatch.build.hooks.custom]\ndependencies = [\"cython\"]": "cython, editables~=0.3, hatchling",
		"[build-system]\nrequires = [\"setuptools>=80\", \"wheel>0.1\"]\nbuild-backend = \"setuptools.build_meta\"":                                     "setuptools>=80, wheel>0.1",
		"[build-system]\nrequires = [\"uv_build>=0.11,<0.12\"]\nbuild-backend = \"uv_build\"":                                                           "uv_build>=0.11,<0.12",
		"[build-system]\nrequires = [\"maturin\"]\nbuild-backend = \"maturin\"":                                                                         "!",
		"[build-system]\nrequires = []\nbuild-backend = \"uv_build\"\nbackend-path = [\".\"]":                                                           "!",
		"[build-system]\nrequires = [\"x @ https://e/x.whl\"]\nbuild-backend = \"uv_build\"":                                                            "!",
		"[build-system]\nrequires = [\"Plug_in\"]\nbuild-backend = \"uv_build\"\n[tool.uv.sources]\nplug-in = {workspace = true}":                       "!",
	} {
		doc, err := tomlread.Parse([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		requires, why := manifest{doc}.buildRequirements()
		got := strings.Join(requires, ", ")
		if why != "" {
			got = "!"
		}
		if got != want {
			t.Errorf("%s\n got %s (%s)\nwant %s", text, got, why, want)
		}
	}
}

func TestSettings(t *testing.T) {
	doc, _ := tomlread.Parse([]byte("index-url = \"x\"\nno-binary = true\nfuture = 1\nkeyring-provider = \"subprocess\"\n"))
	if got := unknownSettings(doc); !slices.Equal(got, []string{"future", "no-binary"}) {
		t.Errorf("%v", got)
	}
	if got := indexVariable("my-index.1"); got != "MY_INDEX_1" {
		t.Error(got)
	}
	if idx, ok := namedIndex("corp=https://packages.example/simple"); !ok || idx.name != "corp" || idx.url != "https://packages.example/simple" {
		t.Errorf("namedIndex: %+v %v", idx, ok)
	}
	if _, ok := namedIndex("https://packages.example/simple?a=b"); ok {
		t.Error("plain URL parsed as named index")
	}
}

func TestAllowCredential(t *testing.T) {
	reg := func(address string) bool { return strings.HasPrefix(address, "https://packages.example/") }
	corpOwn := []index{{name: "corp", url: "https://packages.example/simple"}}
	otherOwn := []index{{name: "corp", url: "https://real.example/simple"}}
	corpExt := []index{{name: "corp", url: "https://packages.example/simple/"}}
	evilExt := []index{{name: "corp", url: "https://evil.example/simple"}}
	secondReg := []index{{name: "corp", url: "https://packages.example/other"}}

	for name, c := range map[string]struct {
		own, ext   []index
		unreadable bool
		want       bool
	}{
		"undefined anywhere":           {nil, nil, false, false},
		"operator index alone":         {corpOwn, nil, false, true},
		"operator index matched":       {corpOwn, corpExt, false, true},
		"operator index redirected":    {otherOwn, corpExt, false, false},
		"registered external":          {nil, corpExt, false, true},
		"unregistered external":        {nil, evilExt, false, false},
		"conflicting registered":       {nil, append(slices.Clone(corpExt), secondReg...), false, false},
		"unreadable alternate uv.toml": {corpOwn, nil, true, false},
	} {
		got, _ := allowCredential("CORP", c.own, c.ext, c.unreadable, reg)
		if got != c.want {
			t.Errorf("%s: got %v, want %v", name, got, c.want)
		}
	}
}

func TestPyPI(t *testing.T) {
	record := `{"info": {"name": "Acme.App", "version": "2.0"}, "urls": [
		{"upload_time_iso_8601": "2026-02-01T00:00:00.5Z"}, {"upload_time_iso_8601": "2026-03-01T00:00:00Z"}, {"upload_time_iso_8601": "2026-01-01T00:00:00Z"}]}`
	doc, err := pypi.Parse(strings.NewReader(record), []string{"2.0.0"})
	if err != nil || doc.Name != "acme-app" || doc.Times["2.0.0"] != "2026-03-01T00:00:00Z" || !doc.Listed["2.0.0"] {
		t.Errorf("%+v %v", doc, err)
	}
	if doc, _ := pypi.Parse(strings.NewReader(record), []string{"2.1"}); doc.Listed["2.1"] {
		t.Error("another release answers")
	}
	for _, bad := range []string{"", "[]", "{}", record + "x", strings.Replace(record, "2026-01-01T00:00:00Z", "soon", 1)} {
		if _, err := pypi.Parse(strings.NewReader(bad), []string{"2.0.0"}); err == nil {
			t.Errorf("%.40q is a record", bad)
		}
	}
	if got := pypi.Path("acme-app", "1!2+x"); got != "/pypi/acme-app/1%212+x/json" {
		t.Error(got)
	}
}

// environmentOf writes a small environment with one package, and returns its
// place and what the plan wants in it.
func environmentOf(t *testing.T) (tree string, wanted []installed) {
	t.Helper()
	tree = t.TempDir() + "/.venv"
	files := map[string]string{"acme/__init__.py": "x = 1\n", "../../../bin/acme": "#!/bin/sh\n", "acme-1.0.dist-info/METADATA": "Name: acme\n"}
	record := "acme-1.0.dist-info/RECORD,,\n"
	for name, text := range files {
		sum := sha256.Sum256([]byte(text))
		record += fmt.Sprintf("%s,sha256=%s,%d\n", name, base64.RawURLEncoding.EncodeToString(sum[:]), len(text))
		write(t, filepath.Join(tree, "lib/python3.14/site-packages", name), text)
	}
	write(t, tree+"/lib/python3.14/site-packages/acme-1.0.dist-info/RECORD", record)
	write(t, tree+"/pyvenv.cfg", "version_info = 3.14.11\n")
	write(t, tree+"/bin/activate", "")
	os.Symlink("/usr/bin/python3", tree+"/bin/python")
	os.Symlink("lib", tree+"/lib64")
	return tree, []installed{{name: "acme", version: "1.0"}}
}

func write(t *testing.T, name, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestTheEnvironmentIsHeldToThePlan(t *testing.T) {
	const site = "/lib/python3.14/site-packages/"
	for what, c := range map[string]struct {
		change func(tree string, wanted *[]installed)
		want   string
	}{
		"as it should be":     {func(string, *[]installed) {}, ""},
		"an edited file":      {func(tree string, _ *[]installed) { write(t, tree+site+"acme/__init__.py", "x = 2\n") }, projectlane.TreeWrongOrigin},
		"an edited program":   {func(tree string, _ *[]installed) { write(t, tree+"/bin/acme", "x") }, projectlane.TreeWrongOrigin},
		"a file of nobody":    {func(tree string, _ *[]installed) { write(t, tree+site+"evil.pth", "import os") }, projectlane.TreeNotInLockfile},
		"a newer shell":       {func(tree string, _ *[]installed) { write(t, tree+"/bin/activate.xsh", "") }, ""},
		"a program of nobody": {func(tree string, _ *[]installed) { write(t, tree+"/bin/evil", "x") }, projectlane.TreeNotInLockfile},
		"a compiled file":     {func(tree string, _ *[]installed) { write(t, tree+site+"acme/__pycache__/x.pyc", "x") }, projectlane.TreeNotInLockfile},
		"a missing file":      {func(tree string, _ *[]installed) { os.Remove(tree + site + "acme/__init__.py") }, projectlane.TreeMissing},
		"a link":              {func(tree string, _ *[]installed) { os.Symlink("/etc", tree+site+"etc") }, projectlane.TreeSymlink},
		"another version":     {func(_ string, w *[]installed) { (*w)[0].version = "1.1" }, projectlane.TreeWrongVersion},
		"a package too much":  {func(_ string, w *[]installed) { *w = nil }, projectlane.TreeNotInLockfile},
		"a package too few":   {func(_ string, w *[]installed) { *w = append(*w, installed{name: "b", version: "1"}) }, projectlane.TreeMissing},
		"a record that leaves": {func(tree string, _ *[]installed) {
			write(t, tree+site+"acme-1.0.dist-info/RECORD", "../../../../out,sha256=x,1\n")
		}, projectlane.TreeUnreadable},
		"a weak digest": {func(tree string, _ *[]installed) {
			raw, _ := os.ReadFile(tree + site + "acme-1.0.dist-info/RECORD")
			write(t, tree+site+"acme-1.0.dist-info/RECORD", strings.ReplaceAll(string(raw), "sha256=", "md5="))
		}, projectlane.TreeWrongOrigin},
	} {
		t.Run(what, func(t *testing.T) {
			tree, wanted := environmentOf(t)
			c.change(tree, &wanted)
			// The transaction names the tree by an open directory: a link.
			link := t.TempDir() + "/fd"
			os.Symlink(tree, link)
			cmd := &command{wanted: wanted, plan: &lockfile{}}
			report, err := cmd.treeCheck()(context.Background(), map[string]string{"": link})
			if err != nil {
				t.Fatal(err)
			}
			got := ""
			if len(report.Problems) > 0 {
				got = report.Problems[0].Problem
			}
			if got != c.want {
				t.Errorf("%q, not %q: %+v", got, c.want, report.Problems)
			}
		})
	}
	// Two wheels can bring one path: it is the file of either.
	tree, wanted := environmentOf(t)
	write(t, tree+site+"b-1.dist-info/RECORD", "b-1.dist-info/RECORD,,\nacme/__init__.py,sha256=AAAA,1\n")
	cmd := &command{wanted: append(wanted, installed{name: "b", version: "1"}), plan: &lockfile{}}
	if report, err := cmd.treeCheck()(context.Background(), map[string]string{"": tree}); err != nil || len(report.Problems) != 0 {
		t.Errorf("a shared file: %+v %v", report.Problems, err)
	}
}

func TestInstallLines(t *testing.T) {
	said := "Would install 3 packages\n + acme-app==2.0.0\n + dyn==9.9.9 (from file:///p/d%20x)\n + m1 @ file:///p/m1\n - gone==1\n"
	var got []string
	for _, m := range installLine.FindAllStringSubmatch(said, -1) {
		got = append(got, m[1]+"|"+m[2]+"|"+m[3]+m[4])
	}
	if want := []string{"acme-app|2.0.0|", "dyn|9.9.9|file:///p/d%20x", "m1||file:///p/m1"}; !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	if dir, ok := directoryOf("file:///p/d%20x"); !ok || dir != "/p/d x" {
		t.Errorf("%q", dir)
	}
	if _, ok := directoryOf("https://e/x"); ok {
		t.Error("an address is a directory")
	}
}

func TestUsableWheels(t *testing.T) {
	c := &command{rt: runtime{version: "3.12"}}
	arch := machines[goruntime.GOARCH]
	for name, want := range map[string]bool{
		"a-1-py3-none-any.whl": true, "a-1-py2.py3-none-any.whl": true, "a-1-cp312-cp312-manylinux_2_17_" + arch + ".whl": true,
		"a-1-cp39-abi3-manylinux_2_17_" + arch + ".manylinux2014_" + arch + ".whl": true, "a-1-cp311-cp311-manylinux_2_17_" + arch + ".whl": false,
		"a-1-cp312-cp312-win_amd64.whl": false, "a-1-py3-none-macosx_11_0_arm64.whl": false, "a-1-py2-none-any.whl": false, "a-1.whl": false,
	} {
		if got := len(c.usable(pkg{files: []file{{url: "https://e/" + name, wheel: true}}})) == 1; got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestFetchWheel(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/a.whl" {
			w.WriteHeader(404)
			return
		}
		w.Write([]byte("wheel"))
	}))
	defer server.Close()
	sum := sha256.Sum256([]byte("wheel"))
	dir := t.TempDir()
	if err := fetchWheel(context.Background(), server.Client(), file{url: server.URL + "/a.whl", hash: "sha256:" + hex.EncodeToString(sum[:])}, dir+"/a"); err != nil {
		t.Error(err)
	}
	for what, f := range map[string]file{"another digest": {url: server.URL + "/a.whl", hash: digestA}, "no file": {url: server.URL + "/b.whl", hash: digestA}} {
		if err := fetchWheel(context.Background(), server.Client(), f, dir+"/b"); err == nil {
			t.Errorf("%s is taken", what)
		}
		if _, err := os.Stat(dir + "/b"); err == nil {
			t.Errorf("%s stays", what)
		}
	}
}

// What the committed files had in the very same way is not something a change
// brought; the commit a git source stands at is not a part of it.
func TestWhatTheCommittedFilesHad(t *testing.T) {
	read := func(text string) manifest {
		doc, err := tomlread.Parse([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		return manifest{doc}
	}
	before := read("[tool.uv.sources]\na = { git = \"https://e/a\", rev = \"1\" }\nb = [{ url = \"https://e/b\", marker = \"x\" }, { path = \"b\" }]\n")
	for text, want := range map[string]bool{
		`a = { git = "https://e/a", rev = "1" }`:            true,
		`a = { rev = "1", git = "https://e/a" }`:            true,
		`a = { git = "https://e/a", rev = "2" }`:            false,
		`a = { git = "https://e/other", rev = "1" }`:        false,
		`c = { git = "https://e/a", rev = "1" }`:            false,
		`b = { path = "b" }`:                                true,
		`b = { url = "https://e/b" }`:                       false,
		`b = { url = "https://e/b", marker = "x" }`:         true,
		`a = { git = "https://e/a", rev = "1", tag = "x" }`: false,
	} {
		names, entries := read("[tool.uv.sources]\n" + text).sources()
		if got := before.hadSource(names[0], entries[0]); got != want {
			t.Errorf("%s: %v", text, got)
		}
	}
	if (manifest{}).hadSource("a", nil) {
		t.Error("a project without a committed file had a source")
	}

	locked := func(entries ...string) *lockfile {
		lock, err := readLock([]byte(lockText(entries...)))
		if err != nil {
			t.Fatal(err)
		}
		return lock
	}
	head := locked(entry("a", "1", `git = "https://e/a?rev=x#1111"`, ""), entry("b", "1", pypiSource, ""))
	for _, one := range []struct {
		entry string
		want  bool
	}{
		{entry("a", "2", `git = "https://e/a?rev=x#2222"`, ""), true},
		{entry("a", "1", `git = "https://e/a?rev=y#1111"`, ""), false},
		{entry("a", "1", pypiSource, ""), false},
		{entry("b", "2", pypiSource, ""), true},
		{entry("b", "1", `registry = "https://e/simple"`, ""), false},
		{entry("c", "1", pypiSource, ""), false},
	} {
		c := &command{headRead: true, headLock: head}
		if got := c.hadLocked(nil, locked(one.entry).packages[0]); got != one.want {
			t.Errorf("%s: %v", one.entry, got)
		}
		if (&command{headRead: true}).hadLocked(nil, locked(one.entry).packages[0]) {
			t.Errorf("%s was in a lockfile that is not there", one.entry)
		}
	}
	head = locked(entry("a", "1", pypiSource, ""), entry("b", "1", `editable = "packages/b"`, ""))
	c, r := &command{headRead: true, headLock: head}, &lane.Run{Project: "/p"}
	for _, one := range []struct {
		name, dir string
		want      bool
	}{{"b", "/p/packages/b", true}, {"b", "/p/b", false}, {"a", "/p/a", false}, {"c", "/p/packages/b", false}} {
		if got := c.hadLockedAt(r, one.name, one.dir); got != one.want {
			t.Errorf("%s in %s: %v", one.name, one.dir, got)
		}
	}
}

func TestSwitchesAreGivenOnce(t *testing.T) {
	got := syncWords([]string{"--no-install-local", "--no-dev"}, "--no-install-local", "--dry-run")
	if want := []string{"sync", "--frozen", "--no-install-local", "--no-dev", "--dry-run"}; !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	if got := syncWords(nil, "--no-install-local"); !slices.Equal(got, []string{"sync", "--frozen", "--no-install-local"}) {
		t.Errorf("%q", got)
	}
}

func TestCarriedCredentialsAreConcealed(t *testing.T) {
	dir := t.TempDir()
	stderr, err := os.CreateTemp(dir, "stderr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stderr.Close() })
	cache := dir + "/cache"
	os.MkdirAll(cache, 0o700)
	project := dir + "/project"
	os.MkdirAll(project, 0o700)
	h := &host.Host{
		Name:    "safe",
		Version: "1",
		Dir:     dir,
		Caller:  callerenv.Capture([]string{"PATH=/usr/bin:/bin", "UV_INDEX_CORP_PASSWORD=top-secret-value-42"}),
		Roots:   roots.Roots{Home: dir, Data: dir + "/data"},
		Stdout:  stderr,
		Stderr:  stderr,
	}
	r := &lane.Run{Gate: gate.New(h), Project: project}
	rt := runtime{run: r}
	rt.environment(cache, false, []string{"UV_INDEX_CORP_PASSWORD"})

	say(r, []byte("error: server rejected top-secret-value-42\n"))
	r.SayText("bind failed with top-secret-value-42\n")
	raw, err := os.ReadFile(stderr.Name())
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Contains(text, "top-secret-value-42") {
		t.Fatalf("carried credential leaked to output: %s", text)
	}
	if !strings.Contains(text, "[credential]") {
		t.Fatalf("expected concealed placeholder in output: %s", text)
	}
}

func TestEnclosingWorkspace(t *testing.T) {
	root := t.TempDir()
	member := root + "/packages/one"
	write(t, root+"/pyproject.toml", "[project]\nname = \"demo\"\n[tool.uv.workspace]\nmembers = [\"packages/*\"]\n")
	write(t, member+"/pyproject.toml", "[project]\nname = \"one\"\n")
	if got := enclosingWorkspace(member); got != root {
		t.Errorf("got %q, want %q", got, root)
	}
	if got := enclosingWorkspace(root); got != root {
		t.Errorf("got %q, want %q", got, root)
	}
	alone := t.TempDir()
	write(t, alone+"/pyproject.toml", "[project]\nname = \"alone\"\n")
	if got := enclosingWorkspace(alone); got != alone {
		t.Errorf("got %q, want %q", got, alone)
	}
}

// What uv 0.11 and 0.13 say when a build is all they lack.
func TestBuildMissing(t *testing.T) {
	const stopped = "\n  cause: Call to `flit_core.buildapi.prepare_metadata_for_build_editable` failed (exit status: 1)\n         [stderr]\n         SystemExit: " + stillSaid + "\n"
	for _, c := range []struct {
		said, name string
		missing    bool
	}{
		{"error: Failed to generate package metadata for `demo==0.1.0 @ editable+.`" + stopped, "demo", true},
		{"warning: The `tool.uv.dev-dependencies` field (used in `pyproject.toml`) is deprecated\nerror: Failed to build `My_Demo @ file:///p`" + stopped, "my-demo", true},
		{"error: Failed to build `outer @ file:///o`\n  cause: Failed to generate package metadata for `inner @ editable+i`" + stopped, "inner", true},
		{"error: something new" + stopped, "", true},
		{"error: Building source distributions for `demo` is disabled", "demo", true},
		{"error: Distribution `demo==1 @ editable+.` can't be installed because it is marked as `--no-build` but has no binary distribution", "demo", true},
		{"error: Failed to build `demo @ file:///p`\n  cause: another reason", "", false},
	} {
		if name, missing := buildMissing([]byte(c.said)); name != c.name || missing != c.missing {
			t.Errorf("%q: %q %v, not %q %v", c.said, name, missing, c.name, c.missing)
		}
	}
}

func TestWhatAManifestAsksFor(t *testing.T) {
	doc, err := tomlread.Parse([]byte(`[project]
dependencies = ["a>=1"]
[project.optional-dependencies]
more = ["b"]
[dependency-groups]
dev = ["c", {include-group = "test"}]
test = ["d ; python_version > '3'"]
[tool.uv]
dev-dependencies = ["e[x]"]
sources = {f = {path = "f"}}
`))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, text := range (manifest{doc}).asked() {
		names = append(names, requirementName(text))
	}
	slices.Sort(names)
	if got := strings.Join(names, " "); got != "a b c d e" {
		t.Error(got)
	}
	if len((manifest{}).asked()) != 0 {
		t.Error("an empty manifest asks for something")
	}
}
