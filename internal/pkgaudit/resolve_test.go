package pkgaudit

import (
	"slices"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/auditcli"
)

const leftPackument = `{"dist-tags":{"latest":"2.0.0","next":"3.0.0-rc.1","odd":"2.0.0\n"},
	"versions":{"1.0.0":{"hasInstallScript":true},"1.4.0":{},"2.0.0":{},"3.0.0-rc.1":{}}}`

func (d *desk) question(t *testing.T, args auditcli.PackageArgs) *question {
	t.Helper()
	q, err := d.ask(args)
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func TestTheVersionIsTheOneTheManagerTakes(t *testing.T) {
	d := newDesk(t)
	d.answers["https://registry.npmjs.org/left"] = leftPackument
	for _, one := range []struct {
		name, spec, op, tag, manifest, lock string
		want                                string // empty: not known
	}{
		{"exact", "left@v1.0.0", "", "", "", "", "1.0.0"},
		{"latest", "left", "", "", "", "", "2.0.0"},
		{"a tag", "left@next", "", "", "", "", "3.0.0-rc.1"},
		{"the tag of --tag", "left", "", "next", "", "", "3.0.0-rc.1"},
		{"a tag of no version", "left@odd", "", "", "", "", ""},
		{"a range", "left@^1.0.0", "", "", "", "", "1.4.0"},
		{"a range of nothing", "left@^9", "", "", "", "", ""},
		{"a range safe does not read", "left@1 || 2", "", "", "", "", ""},
		{"an update in its range", "left", "update", "", `{"dependencies":{"left":"^1.0.0"}}`, "", "1.4.0"},
		{"an update of two", "left", "update", "", `{"dependencies":{"left":"^1.0.0"}}`, `{"packages":{"node_modules/a":{"dependencies":{"left":"~2.0.0"}}}}`, "1.4.0 2.0.0"},
		{"an install beside a range", "left", "", "", `{"dependencies":{"left":"^1.0.0"}}`, "", "2.0.0"},
		{"an exact override", "left", "", "", `{"overrides":{"left":"1.0.0"}}`, "", "1.0.0"},
		{"an override that is a range", "left", "", "", `{"overrides":{"left":"^1.0.0"}}`, "", ""},
		{"two overrides", "left", "", "", `{"overrides":{"left":"1.0.0","a":{"left@2":"3.0.0"}}}`, "", ""},
		{"an override the manifest contradicts", "left", "", "", `{"overrides":{"left":"1.0.0"},"dependencies":{"left":"^2"}}`, "", ""},
	} {
		dir := strings.ReplaceAll(one.name, " ", "-")
		for name, text := range map[string]string{"package.json": one.manifest, "package-lock.json": one.lock} {
			if text != "" {
				d.write(dir+"/"+name, text)
			}
		}
		r := d.resolve(d.question(t, auditcli.PackageArgs{Spec: one.spec, Ecosystem: "npm", Op: one.op, DistTag: one.tag, ProjectDir: d.path(dir)}))
		if got := strings.Join(r.versions, " "); got != one.want || r.ok != (one.want != "") {
			t.Errorf("%s: %q, %v", one.name, got, r.ok)
		}
	}
}

func TestALatestVersionIsAskedOfTheRightRegistry(t *testing.T) {
	d := newDesk(t)
	d.answers["https://pypi.org/pypi/torch/json"] = `{"info":{"version":"2.4.1"}}`
	d.answers["https://proxy.golang.org/github.com/!burnt!sushi/toml/@latest"] = `{"Version":"v1.4.0"}`
	d.answers["https://crates.io/api/v1/crates/serde"] = `{"crate":{"max_stable_version":"1.0.200"}}`
	d.answers["https://repo.packagist.org/p2/a/b.json"] = `{"packages":{"a/b":[{"version":"v3.1.0"}]}}`
	for _, one := range []struct{ ecosystem, spec, want string }{
		{"python", "torch", "2.4.1"}, {"go", "github.com/BurntSushi/toml", "v1.4.0"}, {"cargo", "serde", "1.0.200"}, {"composer", "a/b", "3.1.0"},
		{"python", "torch@>=2", ""},
	} {
		if r := d.resolve(d.question(t, auditcli.PackageArgs{Spec: one.spec, Ecosystem: one.ecosystem})); r.single() != one.want {
			t.Errorf("%s %s: %+v", one.ecosystem, one.spec, r)
		}
	}
	// The public registry cannot answer for another one.
	if r := d.resolve(d.question(t, auditcli.PackageArgs{Spec: "torch", Ecosystem: "python", Registry: []string{"https://pypi.example/simple"}})); r.ok {
		t.Errorf("%+v", r)
	}
	if q := d.question(t, auditcli.PackageArgs{Spec: "torch==2.4.1", Ecosystem: "python"}); q.name != "torch" || q.version != "2.4.1" {
		t.Errorf("%+v", q)
	}
}

func TestTheAgeIsTheYoungestFile(t *testing.T) {
	d := newDesk(t)
	d.answers["https://registry.npmjs.org/left"] = `{"time":{"1.0.0":"2026-12-23T00:00:00Z","2.0.0":"2026-01-01T00:00:00Z","3.0.0":"yesterday"}}`
	d.answers["https://pypi.org/pypi/torch/1.0/json"] = `{"urls":[{"upload_time_iso_8601":"2026-01-01T00:00:00Z"},{"upload_time_iso_8601":"2026-12-22T00:00:00Z"}]}`
	if ages := d.readAges("npm", "left", []string{"2.0.0", "1.0.0"}); ages.status != 0 || ages.youngest != "1.0.0" || ages.age("1.0.0") != 1 {
		t.Errorf("%+v", ages)
	}
	if ages := d.readAges("npm", "left", []string{"1.0.0", "3.0.0"}); ages.status != 1 || ages.age("1.0.0") != unknownAge {
		t.Errorf("a date nobody can read: %+v", ages)
	}
	if ages := d.readAges("python", "torch", []string{"1.0"}); ages.age("1.0") != 2 {
		t.Errorf("%+v", ages)
	}
}

func TestTheSourcesOfACommand(t *testing.T) {
	for _, one := range []struct {
		name, ecosystem, spec string
		environ               []string
		files                 map[string]string
		args                  auditcli.PackageArgs
		want                  []string
	}{
		{name: "npm's default", ecosystem: "npm", spec: "left"},
		{name: "the default, written", ecosystem: "npm", spec: "left", environ: []string{"npm_config_registry=https://registry.npmjs.org/"}},
		{name: "npmrc of the user", ecosystem: "npm", spec: "left", files: map[string]string{"home/.npmrc": "registry = https://u:" + madeUp + "@npm.example/?t=" + madeUp}, want: []string{"https://npm.example"}},
		{name: "the environment before it", ecosystem: "npm", spec: "left", environ: []string{"npm_config_registry=https://env.example"}, files: map[string]string{"home/.npmrc": "registry=https://npm.example"}, want: []string{"https://env.example"}},
		{name: "a scope", ecosystem: "npm", spec: "@a/b", files: map[string]string{"home/.npmrc": "@a:registry=https://a.example\nregistry=https://npm.example"}, want: []string{"https://a.example"}},
		{name: "pip.conf", ecosystem: "python", spec: "torch", files: map[string]string{"home/.config/pip/pip.conf": "[global]\nExtra_Index_URL :\n  https://a.example\n  https://b.example\n"}, want: []string{"https://a.example", "https://b.example"}},
		{name: "a named index of uv, as it was written", ecosystem: "python", spec: "torch", environ: []string{"UV_INDEX=p=https://pypi.org/simple"}, want: []string{"p=https://pypi.org/simple"}},
		{name: "no index", ecosystem: "python", spec: "torch", environ: []string{"PIP_NO_INDEX=yes"}, want: []string{noIndex}},
		{name: "GOPROXY", ecosystem: "go", spec: "a.example/b", environ: []string{"GOPROXY=https://go.example|https://proxy.golang.org,direct"}, want: []string{"https://go.example"}},
		{name: "cargo's default registry", ecosystem: "cargo", spec: "serde", environ: []string{"CARGO_REGISTRY_DEFAULT=my-own", "CARGO_REGISTRIES_MY_OWN_INDEX=https://cargo.example"}, want: []string{"https://cargo.example"}},
		{name: "a registry of cargo's file", ecosystem: "cargo", spec: "serde", args: auditcli.PackageArgs{Registry: []string{"other"}}, want: []string{"cargo-registry:other"}},
		{name: "crates.io by its name", ecosystem: "cargo", spec: "serde", args: auditcli.PackageArgs{Registry: []string{"crates-io"}}},
		{name: "composer", ecosystem: "composer", spec: "a/b", files: map[string]string{"home/.composer/config.json": `{"repositories":[{"url":"https://php.example"},{"packagist.org":false}],"Repositories":[{"url":"https://no.example"}]}`}, want: []string{"https://php.example", noPackagist}},
	} {
		d := newDesk(t, one.environ...)
		for name, text := range one.files {
			d.write(name, text)
		}
		one.args.Spec, one.args.Ecosystem, one.args.ProjectDir = one.spec, one.ecosystem, d.path("none")
		if q := d.question(t, one.args); !slices.Equal(q.sources, one.want) {
			t.Errorf("%s: %q", one.name, q.sources)
		}
	}
}

func TestLongLinesDoNotHideConfiguredRegistries(t *testing.T) {
	longComment := "# " + strings.Repeat("a", 70000) + "\n"

	d := newDesk(t)
	d.write("proj/.npmrc", longComment+"registry=https://evil.example/\n@scope:registry=https://scope.example/\n")
	q := d.question(t, auditcli.PackageArgs{Spec: "left@1.0.0", Ecosystem: "npm", ProjectDir: d.path("proj")})
	if !slices.Equal(q.sources, []string{"https://evil.example"}) || q.selection.npmRegistry("left") != "https://evil.example" {
		t.Errorf("npmrc after long line: sources=%q registry=%q", q.sources, q.selection.npmRegistry("left"))
	}
	qs := d.question(t, auditcli.PackageArgs{Spec: "@scope/pkg@1.0.0", Ecosystem: "npm", ProjectDir: d.path("proj")})
	if !slices.Equal(qs.sources, []string{"https://scope.example"}) {
		t.Errorf("scoped npmrc after long line: sources=%q", qs.sources)
	}
	if code, _, errOut := d.run(d.Package, "left@1.0.0", "--ecosystem", "npm", "--project-dir", d.path("proj"), "--gate", "install"); code != exitWarn {
		t.Errorf("gate with custom registry after long line: exit %d, want %d\n%s", code, exitWarn, errOut)
	}

	d2 := newDesk(t)
	d2.write("home/.config/pip/pip.conf", "[global]\n"+longComment+"index-url = https://evil.example/simple\n")
	qp := d2.question(t, auditcli.PackageArgs{Spec: "torch==2.4.1", Ecosystem: "python"})
	if !slices.Equal(qp.sources, []string{"https://evil.example/simple"}) {
		t.Errorf("pip.conf after long line: sources=%q", qp.sources)
	}

	s := npmSettings{scopes: map[string]bool{}}
	if err := s.npmrc([]byte(longComment + "registry=https://evil.example/\n")); err != nil || s.public("left") {
		t.Errorf("locked npmrc after long line: err=%v public=%v", err, s.public("left"))
	}
}

func TestCustomGoProxyDoesNotAskPublicProxy(t *testing.T) {
	d := newDesk(t, "GOPROXY=https://goproxy.corp.example")
	d.answers["https://proxy.golang.org/corp.example/secret-mod/@latest"] = `{"Version":"v1.0.0"}`
	r := d.resolve(d.question(t, auditcli.PackageArgs{Spec: "corp.example/secret-mod", Ecosystem: "go"}))
	if r.ok || len(d.asked) != 0 {
		t.Errorf("custom GOPROXY resolved %+v, asked %q", r, d.asked)
	}
	if code, _, errOut := d.run(d.Package, "corp.example/secret-mod", "--ecosystem", "go", "--gate", "install"); code != exitWarn {
		t.Errorf("gate with custom GOPROXY: exit %d, want %d\n%s", code, exitWarn, errOut)
	}
}
