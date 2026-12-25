package pkgaudit

import (
	"io"
	"os"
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

func TestCredentialsInRegistryURLsNeverLeakToOutputFilesOrCurlArgv(t *testing.T) {
	const secret = "S3CR3T_P4SS_99"
	for _, one := range []struct{ raw, want string }{
		{"https://alice@corp.example:" + secret + "@npm.example/", "https://npm.example"},
		{"https://user:p@" + secret + "@npm.example/?tok=" + secret + "#frag", "https://npm.example"},
		{"@scope:registry=https://alice@corp.example:" + secret + "@npm.example/", "@scope:registry=https://npm.example"},
		{"myidx=https://alice@corp.example:" + secret + "@pypi.example/simple?tok=" + secret, "myidx=https://pypi.example/simple"},
		{"https://npm.example/@scope/pkg", "https://npm.example/@scope/pkg"},
	} {
		if got := canonicalSource(one.raw); got != one.want || strings.Contains(got, secret) {
			t.Errorf("canonicalSource(%q) = %q, want %q", one.raw, got, one.want)
		}
	}

	// effective-sources and package-audit must keep the secret out of stdout, stderr,
	// logs, receipts, check files, and curl argv (both npm resolution and python namesake probes).
	d := newDesk(t)
	rawReg := "https://alice@corp.example:" + secret + "@npm.example/"
	d.write("proj/.npmrc", "registry="+rawReg+"\n")
	var curlArgv [][]string
	origReq := d.request
	d.request = func(stderr io.Writer, args ...string) ([]byte, error) {
		curlArgv = append(curlArgv, slices.Clone(args))
		return origReq(stderr, args...)
	}
	d.answers[strings.TrimRight(rawReg, "/")+"/left"] = leftPackument
	code, out, errOut := d.run(d.Sources, "left@1.0.0", "--ecosystem", "npm", "--project-dir", d.path("proj"))
	if code != exitGO || strings.Contains(out, secret) || strings.Contains(errOut, secret) || out != "explicit:https://npm.example\n" {
		t.Errorf("effective-sources: exit %d out=%q err=%q", code, out, errOut)
	}
	d.lead.ResultOut = d.path("result.json")
	code, out, errOut = d.run(d.Package, "left", "--ecosystem", "npm", "--project-dir", d.path("proj"), "--json")
	if strings.Contains(out, secret) || strings.Contains(errOut, secret) {
		t.Errorf("package-audit --json leaked secret:\nout=%s\nerr=%s", out, errOut)
	}
	if !strings.Contains(out, `"2.0.0"`) {
		t.Errorf("resolveNpm through credentialed registry failed to resolve 2.0.0:\n%s", out)
	}
	for _, argv := range curlArgv {
		if strings.Contains(strings.Join(argv, " "), secret) {
			t.Errorf("curl argv leaked secret: %q", argv)
		}
	}
	// A scoped package URL with no credentials in its authority stays a plain curl argument.
	if urlMayCarryCredential("https://foo.example/@foo%2Fpkg") {
		t.Error("scoped package path treated as credentialed URL")
	}
	if !urlMayCarryCredential("https://alice@corp.example:pw@foo.example/@foo%2Fpkg") || !urlMayCarryCredential("https://foo.example/left?token=x") {
		t.Error("credentialed URL not detected")
	}
	// Check saved files, audit log, and result document.
	for _, file := range []string{"result.json", "data/audit/audit-log.jsonl", "config/run/install-known.json"} {
		if strings.Contains(d.read(file), secret) {
			t.Errorf("secret leaked into %s", file)
		}
	}
	entries, _ := os.ReadDir(d.path("data/audit/checks"))
	for _, entry := range entries {
		if strings.Contains(d.read("data/audit/checks/"+entry.Name()), secret) {
			t.Errorf("secret leaked into check file %s", entry.Name())
		}
	}

	// Python namesake probe against a credentialed extra index must also keep credentials out of curl argv.
	dPy := newDesk(t)
	dPy.private("python", "own-lib")
	extraIdx := "https://alice@corp.example:" + secret + "@other.example/simple"
	var pyCurlArgv [][]string
	origPyReq := dPy.request
	dPy.request = func(stderr io.Writer, args ...string) ([]byte, error) {
		pyCurlArgv = append(pyCurlArgv, slices.Clone(args))
		return origPyReq(stderr, args...)
	}
	dPy.answers[extraIdx+"/own-lib/"] = "404"
	dPy.answers["https://pypi.org/simple/own-lib/"] = "404"
	code, _, errOut = dPy.run(dPy.Package, "own-lib==1.0", "--ecosystem", "python", "--python-isolated",
		"--registry", "https://npm.example/r/simple "+extraIdx, "--gate", "install")
	if code != exitPrivate || strings.Contains(errOut, secret) {
		t.Errorf("python namesake probe: exit %d, want %d\n%s", code, exitPrivate, errOut)
	}
	for _, argv := range pyCurlArgv {
		if strings.Contains(strings.Join(argv, " "), secret) {
			t.Errorf("python namesake curl argv leaked secret: %q", argv)
		}
	}
	if len(pyCurlArgv) < 2 {
		t.Errorf("expected namesake probes for extra index and PyPI, got %d calls", len(pyCurlArgv))
	}

	// A credentialed URL passed directly as the spec must not leak into JSON, report, check files, or audit log.
	dSpec := newDesk(t)
	specURL := "https://alice@corp.example:" + secret + "@evil.example/pkg.tgz"
	_, out, errOut = dSpec.run(dSpec.Package, specURL, "--ecosystem", "npm", "--json")
	if strings.Contains(out, secret) || strings.Contains(errOut, secret) || strings.Contains(dSpec.read("data/audit/audit-log.jsonl"), secret) {
		t.Errorf("spec URL leaked secret:\nout=%s\nerr=%s\nlog=%s", out, errOut, dSpec.read("data/audit/audit-log.jsonl"))
	}
	specEntries, _ := os.ReadDir(dSpec.path("data/audit/checks"))
	for _, entry := range specEntries {
		if strings.Contains(entry.Name(), secret) || strings.Contains(dSpec.read("data/audit/checks/"+entry.Name()), secret) {
			t.Errorf("spec URL leaked secret into check file %s", entry.Name())
		}
	}
}
