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

	s := npmSettings{}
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

func TestNpmMemberDoesNotOverrideWorkspaceUserRegistry(t *testing.T) {
	for _, key := range []string{"registry", "@inner:registry"} {
		for _, ancestor := range []string{
			`{"workspaces":["packages/*"]}`,
			`{"workspaces":{"packages":["packages/*"]}}`,
			"not a manifest",
		} {
			d := newDesk(t)
			d.write("root/package.json", ancestor)
			d.write("root/packages/web/package.json", `{"name":"web"}`)
			d.write("root/packages/web/.npmrc", key+"="+publicNpm+"/\n")
			d.write("home/.npmrc", key+"=https://npm.corp.example/\n")
			q := d.question(t, auditcli.PackageArgs{Spec: "@inner/pkg", Ecosystem: "npm", ProjectDir: d.path("root/packages/web")})
			if !slices.Equal(q.sources, []string{"https://npm.corp.example"}) {
				t.Errorf("workspace %q, %s: got %q", ancestor, key, q.sources)
			}
		}
	}
}

func TestYarnClassicAdjacentSettings(t *testing.T) {
	d := newDesk(t)
	d.write("proj/.yarnrc", "network-timeout:600000\nyarn-offline-mirror:\"./cache\"\n\"@inner:registry\":\"https://npm.corp.example/\"\n")
	q := d.question(t, auditcli.PackageArgs{Spec: "left", Ecosystem: "npm", ProjectDir: d.path("proj")})
	if len(q.sources) != 0 {
		t.Errorf("irrelevant settings held a public name: %q", q.sources)
	}
	s, err := d.npmSettingsOf(d.path("proj"))
	if err != nil || !s.public("left") || s.public("@inner/pkg") {
		t.Fatalf("lock prefetch lost settings: %v %v", s, err)
	}
}

func TestNpmProjectAndUserSettings(t *testing.T) {
	const private = "https://npm.corp.example"
	for _, tt := range []struct {
		name, project, pkg, projectKey, userKey, want string
	}{
		{"default under home", "home/p", "left", "registry", "registry", publicNpm},
		{"same scope", "proj", "@open/pkg", "@open:registry", "@open:registry", publicNpm},
		{"independent scope", "proj", "@inner/pkg", "registry", "@inner:registry", private},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := newDesk(t)
			d.write(tt.project+"/package.json", "{}")
			d.write(tt.project+"/.npmrc", tt.projectKey+"="+publicNpm+"/\n")
			d.write("home/.npmrc", tt.userKey+"="+private+"/\n")
			q := d.question(t, auditcli.PackageArgs{Spec: tt.pkg, Ecosystem: "npm", ProjectDir: d.path(tt.project)})
			if got := q.selection.npmRegistry(q.name); got != tt.want || (len(q.sources) == 0) != (tt.want == publicNpm) {
				t.Fatalf("registry %q, sources %q, want %q", got, q.sources, tt.want)
			}
		})
	}
	for _, explicit := range []bool{false, true} {
		d := newDesk(t)
		d.write("home/package.json", "{}")
		d.write("home/.npmrc", "registry="+private+"/\n")
		d.write("other", "registry="+publicNpm+"/\n")
		args := auditcli.PackageArgs{Spec: "left", Ecosystem: "npm", ProjectDir: d.path("home")}
		if explicit {
			args.UserConfig = d.path("other")
		} else {
			d.host.Caller.Set("NPM_CONFIG_USERCONFIG", d.path("other"))
		}
		q := d.question(t, args)
		if !slices.Equal(q.sources, []string{private}) {
			t.Errorf("home project, explicit userconfig %v, got %q", explicit, q.sources)
		}
	}
}

func TestManagerConfigsRouteNpmScopesAndDefaults(t *testing.T) {
	for _, one := range []struct {
		name      string
		spec      string
		project   string // relative to desk dir; default "proj"
		environ   []string
		files     map[string]string
		args      auditcli.PackageArgs
		wantReg   string
		wantSrc   []string
		wantAudit int // 0 means don't run package-audit gate check
	}{
		{
			name: "pnpm-workspace.yaml classic registries scope",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"proj/pnpm-workspace.yaml": "packages:\n  - 'packages/*'\nregistries:\n  default: https://registry.npmjs.org/\n  '@inner': https://npm.corp.example/\n",
			},
			wantReg:   "https://npm.corp.example",
			wantSrc:   []string{"https://npm.corp.example"},
			wantAudit: exitWarn,
		},
		{
			name: "pnpm-workspace.yaml classic registries scope ending in default",
			spec: "@mydefault/pkg@1.0.0",
			files: map[string]string{
				"proj/pnpm-workspace.yaml": "registries:\n  '@mydefault': https://npm.corp.example/\n",
			},
			wantReg:   "https://npm.corp.example",
			wantSrc:   []string{"https://npm.corp.example"},
			wantAudit: exitWarn,
		},
		{
			name: "pnpm-workspace.yaml URL-keyed registries with scopes",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"proj/pnpm-workspace.yaml": "registries:\n  https://crates.example/index/:\n    ecosystem: cargo\n  https://npm.corp.example/:\n    scopes:\n      - '@inner'\n      - 'other'\n",
			},
			wantReg:   "https://npm.corp.example",
			wantSrc:   []string{"https://npm.corp.example"},
			wantAudit: exitWarn,
		},
		{
			name: "pnpm-workspace.yaml URL-keyed registries bare scope without @",
			spec: "@other/pkg@1.0.0",
			files: map[string]string{
				"proj/pnpm-workspace.yaml": "registries:\n  https://npm.corp.example/:\n    scopes:\n      - other\n",
			},
			wantReg: "https://npm.corp.example",
			wantSrc: []string{"https://npm.corp.example"},
		},
		{
			name: "pnpm-workspace.yaml URL-keyed registries default @",
			spec: "left@1.0.0",
			files: map[string]string{
				"proj/pnpm-workspace.yaml": "registries:\n  https://mirror.corp.example/:\n    scopes:\n      - '@'\n",
			},
			wantReg:   "https://mirror.corp.example",
			wantSrc:   []string{"https://mirror.corp.example"},
			wantAudit: exitWarn,
		},
		{
			name: "pnpm-workspace.yaml namedRegistries @scope",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"proj/pnpm-workspace.yaml": "namedRegistries:\n  '@inner': https://named.corp.example/\n  work: https://alias.corp.example/\n",
			},
			wantReg:   "https://named.corp.example",
			wantSrc:   []string{"https://named.corp.example"},
			wantAudit: exitWarn,
		},
		{
			name: "pnpm-workspace.yaml namedRegistries unscoped alias does not match @scope",
			spec: "@work/pkg@1.0.0",
			files: map[string]string{
				"proj/pnpm-workspace.yaml": "namedRegistries:\n  work: https://alias.corp.example/\n",
			},
			wantReg:   publicNpm,
			wantSrc:   nil,
			wantAudit: exitLocalApproval,
		},
		{
			name:    "pnpm-workspace.yaml ancestor workspace applies in nested package",
			spec:    "@inner/pkg@1.0.0",
			project: "proj/packages/web",
			files: map[string]string{
				"proj/pnpm-workspace.yaml":       "registries:\n  '@inner': https://workspace.corp.example/\n",
				"proj/packages/web/package.json": "{}",
			},
			wantReg:   "https://workspace.corp.example",
			wantSrc:   []string{"https://workspace.corp.example"},
			wantAudit: exitWarn,
		},
		{
			name: "pnpm home rc maps scope",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"home/.config/pnpm/rc": "@inner:registry=https://pnpmrc.corp.example/\n",
			},
			wantReg:   "https://pnpmrc.corp.example",
			wantSrc:   []string{"https://pnpmrc.corp.example"},
			wantAudit: exitWarn,
		},
		{
			name: ".yarnrc.yml npmScopes without leading @",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"proj/.yarnrc.yml": "npmScopes:\n  inner:\n    npmRegistryServer: \"https://yarn.corp.example/\"\n    npmAuthToken: \"" + madeUp + "\"\n",
			},
			wantReg:   "https://yarn.corp.example",
			wantSrc:   []string{"https://yarn.corp.example"},
			wantAudit: exitWarn,
		},
		{
			name: ".yarnrc.yml npmScopes with leading @",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"proj/.yarnrc.yml": "npmScopes:\n  '@inner':\n    npmRegistryServer: https://yarn.corp.example/\n",
			},
			wantReg: "https://yarn.corp.example",
			wantSrc: []string{"https://yarn.corp.example"},
		},
		{
			name: ".yarnrc.yml default yarnpkg registry stays public",
			spec: "left@1.0.0",
			files: map[string]string{
				"proj/.yarnrc.yml": "npmRegistryServer: \"https://registry.yarnpkg.com/\"\nnpmScopes:\n  inner:\n    npmRegistryServer: \"https://yarn.corp.example/\"\n  authed:\n    npmAuthToken: \"${TOKEN}\"\n",
			},
			wantReg:   publicNpm,
			wantSrc:   nil,
			wantAudit: exitLocalApproval,
		},
		{
			name: ".yarnrc.yml npmScopes auth-only entry leaves scope public",
			spec: "@authed/pkg@1.0.0",
			files: map[string]string{
				"proj/.yarnrc.yml": "npmScopes:\n  authed:\n    npmAuthToken: \"${TOKEN}\"\n",
			},
			wantReg:   publicNpm,
			wantSrc:   nil,
			wantAudit: exitLocalApproval,
		},
		{
			name: ".yarnrc.yml custom npmRegistryServer applies to unscoped packages",
			spec: "left@1.0.0",
			files: map[string]string{
				"proj/.yarnrc.yml": "npmRegistryServer: \"https://yarn-mirror.corp.example/\"\n",
			},
			wantReg:   "https://yarn-mirror.corp.example",
			wantSrc:   []string{"https://yarn-mirror.corp.example"},
			wantAudit: exitWarn,
		},
		{
			name: "bunfig.toml [install.scopes] table form",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"proj/bunfig.toml": "[install.scopes]\ninner = { url = \"https://bun.corp.example/\", token = \"$TOKEN\" }\n",
			},
			wantReg:   "https://bun.corp.example",
			wantSrc:   []string{"https://bun.corp.example"},
			wantAudit: exitWarn,
		},
		{
			name: "bunfig.toml [install.scopes] string form with leading @",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"proj/bunfig.toml": "[install.scopes]\n\"@inner\" = \"https://bun.corp.example/\"\n",
			},
			wantReg: "https://bun.corp.example",
			wantSrc: []string{"https://bun.corp.example"},
		},
		{
			name:    "bunfig.toml home XDG_CONFIG_HOME/.bunfig.toml",
			spec:    "@inner/pkg@1.0.0",
			environ: []string{"XDG_CONFIG_HOME={{DESK}}/xdg"},
			files: map[string]string{
				"xdg/.bunfig.toml": "[install.scopes]\ninner = \"https://xdg-bun.corp.example/\"\n",
			},
			wantReg:   "https://xdg-bun.corp.example",
			wantSrc:   []string{"https://xdg-bun.corp.example"},
			wantAudit: exitWarn,
		},
		{
			name: "bunfig.toml [install] default registry",
			spec: "left@1.0.0",
			files: map[string]string{
				"proj/bunfig.toml": "[install]\nregistry = { url = \"https://bun-default.corp.example/\", token = \"$TOKEN\" }\n",
			},
			wantReg:   "https://bun-default.corp.example",
			wantSrc:   []string{"https://bun-default.corp.example"},
			wantAudit: exitWarn,
		},
		{
			name: "unscoped and other-scope packages are unaffected by scoped manager configs",
			spec: "left@1.0.0",
			files: map[string]string{
				"proj/pnpm-workspace.yaml": "registries:\n  '@pnpm-only': https://pnpm.corp.example/\n",
				"proj/.yarnrc.yml":         "npmScopes:\n  yarn-only:\n    npmRegistryServer: https://yarn.corp.example/\n",
				"proj/bunfig.toml":         "[install.scopes]\nbun-only = \"https://bun.corp.example/\"\n",
			},
			wantReg:   publicNpm,
			wantSrc:   nil,
			wantAudit: exitLocalApproval,
		},
		{
			name: "unmapped scope is unaffected by other scopes in manager configs",
			spec: "@public/pkg@1.0.0",
			files: map[string]string{
				"proj/pnpm-workspace.yaml": "registries:\n  '@pnpm-only': https://pnpm.corp.example/\n",
				"proj/.yarnrc.yml":         "npmScopes:\n  yarn-only:\n    npmRegistryServer: https://yarn.corp.example/\n",
				"proj/bunfig.toml":         "[install.scopes]\nbun-only = \"https://bun.corp.example/\"\n",
			},
			wantReg:   publicNpm,
			wantSrc:   nil,
			wantAudit: exitLocalApproval,
		},
		{
			name: "precedence: CLI scoped flag beats manager file",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"proj/pnpm-workspace.yaml": "registries:\n  '@inner': https://pnpm.corp.example/\n",
			},
			args:    auditcli.PackageArgs{Registry: []string{"@inner:registry=https://cli.corp.example/"}},
			wantReg: "https://cli.corp.example",
			wantSrc: []string{"@inner:registry=https://cli.corp.example"},
		},
		{
			name: "precedence: CLI scoped public flag beats manager file",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"proj/pnpm-workspace.yaml": "registries:\n  '@inner': https://pnpm.corp.example/\n",
			},
			args:    auditcli.PackageArgs{Registry: []string{"@inner:registry=https://registry.npmjs.org/"}},
			wantReg: publicNpm,
			wantSrc: []string{"@inner:registry=https://registry.npmjs.org"},
		},
		{
			name:    "precedence: env scoped var beats manager file",
			spec:    "@inner/pkg@1.0.0",
			environ: []string{"npm_config_@inner:registry=https://env.corp.example/"},
			files: map[string]string{
				"proj/.yarnrc.yml": "npmScopes:\n  inner:\n    npmRegistryServer: https://yarn.corp.example/\n",
			},
			wantReg: "https://env.corp.example",
			wantSrc: []string{"https://env.corp.example"},
		},
		{
			name: "precedence: .npmrc custom scoped registry beats manager file",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"proj/.npmrc":      "@inner:registry=https://npmrc.corp.example/\n",
				"proj/bunfig.toml": "[install.scopes]\ninner = \"https://bun.corp.example/\"\n",
			},
			wantReg: "https://npmrc.corp.example",
			wantSrc: []string{"https://npmrc.corp.example"},
		},
		{
			name: "precedence: public .npmrc entry never hides private manager scope (consistent with locked.go)",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"proj/.npmrc":              "@inner:registry=https://registry.npmjs.org/\n",
				"proj/pnpm-workspace.yaml": "registries:\n  '@inner': https://pnpm.corp.example/\n",
			},
			wantReg:   "https://pnpm.corp.example",
			wantSrc:   []string{"https://pnpm.corp.example"},
			wantAudit: exitWarn,
		},
		{
			name: "precedence: public home .npmrc default never hides private manager default",
			spec: "left@1.0.0",
			files: map[string]string{
				"home/.npmrc":      "registry=https://registry.npmjs.org/\n",
				"proj/.yarnrc.yml": "npmRegistryServer: https://yarn.corp.example/\n",
			},
			wantReg:   "https://yarn.corp.example",
			wantSrc:   []string{"https://yarn.corp.example"},
			wantAudit: exitWarn,
		},
		{
			name: "precedence: manager scoped registry beats general CLI --registry",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"proj/bunfig.toml": "[install.scopes]\ninner = \"https://bun.corp.example/\"\n",
			},
			args:    auditcli.PackageArgs{Registry: []string{"https://cli-general.example/"}},
			wantReg: "https://bun.corp.example",
			wantSrc: []string{"https://cli-general.example", "https://bun.corp.example"},
		},
		{
			name: "precedence: general CLI --registry beats manager default registry",
			spec: "left@1.0.0",
			files: map[string]string{
				"proj/.yarnrc.yml": "npmRegistryServer: https://yarn.corp.example/\n",
			},
			args:    auditcli.PackageArgs{Registry: []string{"https://cli-general.example/"}},
			wantReg: "https://cli-general.example",
			wantSrc: []string{"https://cli-general.example"},
		},
		{
			name:    "precedence: env general registry beats manager default registry",
			spec:    "left@1.0.0",
			environ: []string{"npm_config_registry=https://env-general.example/"},
			files: map[string]string{
				"proj/bunfig.toml": "[install]\nregistry = \"https://bun.corp.example/\"\n",
			},
			wantReg: "https://env-general.example",
			wantSrc: []string{"https://env-general.example"},
		},
		{
			name:    "precedence: closer project manager file beats parent and home",
			spec:    "@inner/pkg@1.0.0",
			project: "proj/packages/app",
			files: map[string]string{
				"home/.yarnrc.yml":              "npmScopes:\n  inner:\n    npmRegistryServer: https://home.corp.example/\n",
				"proj/pnpm-workspace.yaml":      "registries:\n  '@inner': https://parent.corp.example/\n",
				"proj/packages/app/bunfig.toml": "[install.scopes]\ninner = \"https://child.corp.example/\"\n",
			},
			wantReg: "https://child.corp.example",
			wantSrc: []string{"https://child.corp.example"},
		},
		{
			name: "precedence: installer chooses its own manager file first in the same dir",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"proj/pnpm-workspace.yaml": "registries:\n  '@inner': https://pnpm.corp.example/\n",
				"proj/bunfig.toml":         "[install.scopes]\ninner = \"https://bun.corp.example/\"\n",
				"proj/.yarnrc.yml":         "npmScopes:\n  inner:\n    npmRegistryServer: https://yarn.corp.example/\n",
			},
			args:    auditcli.PackageArgs{Installer: "bun"},
			wantReg: "https://bun.corp.example",
			wantSrc: []string{"https://bun.corp.example"},
		},
		{
			name: "precedence: public scope in manager file overrides custom default in .npmrc",
			spec: "@open/pkg@1.0.0",
			files: map[string]string{
				"proj/.npmrc":              "registry=https://mirror.corp.example/\n",
				"proj/pnpm-workspace.yaml": "registries:\n  '@open': https://registry.npmjs.org/\n",
			},
			wantReg:   publicNpm,
			wantSrc:   nil,
			wantAudit: exitLocalApproval,
		},
		{
			name: "malformed pnpm-workspace.yaml fails closed",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"proj/pnpm-workspace.yaml": "registries: {\n",
			},
			wantReg:   "unreadable:pnpm-workspace.yaml",
			wantSrc:   []string{"unreadable:pnpm-workspace.yaml"},
			wantAudit: exitWarn,
		},
		{
			name: "malformed .yarnrc.yml fails closed",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"proj/.yarnrc.yml": "npmScopes: &x\n",
			},
			wantReg:   "unreadable:.yarnrc.yml",
			wantSrc:   []string{"unreadable:.yarnrc.yml"},
			wantAudit: exitWarn,
		},
		{
			name: "malformed bunfig.toml fails closed",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"proj/bunfig.toml": "[install.scopes]\ninner = { token = \"$TOKEN\" }\n",
			},
			wantReg:   "unreadable:bunfig.toml",
			wantSrc:   []string{"unreadable:bunfig.toml"},
			wantAudit: exitWarn,
		},
		{
			name: "Yarn Classic also reads an ancestor home with a userconfig override",
			spec: "@inner/pkg@1.0.0", project: "home/p",
			args:    auditcli.PackageArgs{Installer: "yarn"},
			environ: []string{"npm_config_userconfig={{DESK}}/alt.npmrc"},
			files: map[string]string{
				"home/.npmrc": "@inner:registry=https://npm.corp.example/\n",
				"alt.npmrc":   "registry=https://registry.npmjs.org/\n",
			},
			wantReg: "https://npm.corp.example", wantSrc: []string{"https://npm.corp.example"}, wantAudit: exitWarn,
		},
		{
			name:    "Yarn Classic adjacent colon and value",
			spec:    "left@1.0.0",
			files:   map[string]string{"proj/.yarnrc": "registry:\"https://npm.corp.example/\"\n"},
			wantReg: "https://npm.corp.example", wantSrc: []string{"https://npm.corp.example"}, wantAudit: exitWarn,
		},
		{
			name: "npm project override does not hide a different manager",
			spec: "left@1.0.0",
			files: map[string]string{
				"proj/package.json": "{}",
				"proj/.npmrc":       "registry=https://registry.npmjs.org/\n",
				"home/.npmrc":       "registry=https://user.corp.example/\n",
				"home/.yarnrc":      "registry \"https://npm.corp.example/\"\n",
			},
			wantReg: "https://npm.corp.example", wantSrc: []string{"https://npm.corp.example"}, wantAudit: exitWarn,
		},
		{
			name: "project override still checks malformed user file",
			spec: "left@1.0.0",
			files: map[string]string{
				"proj/package.json": "{}",
				"proj/.npmrc":       "registry=https://registry.npmjs.org/\n",
				"home/.npmrc":       "registry=\"https://user.corp.example/\n",
			},
			wantReg: "unreadable:.npmrc", wantSrc: []string{"unreadable:.npmrc"}, wantAudit: exitWarn,
		},
		{
			name: "Yarn Classic colon separated scalar and quoted scope",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"home/.yarnrc": "registry: \"https://registry.yarnpkg.com\"\n\"@inner:registry\": \"https://npm.corp.example/\" # pinned\n",
			},
			wantReg: "https://npm.corp.example", wantSrc: []string{"https://npm.corp.example"}, wantAudit: exitWarn,
		},
		{
			name: "Yarn Classic scalar in a standard home file",
			spec: "left@1.0.0",
			files: map[string]string{
				"home/.yarnrc": "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\nlastUpdateCheck 123456\nregistry: \"https://registry.yarnpkg.com/\"\n",
			},
			wantReg: publicNpm,
		},
		{
			name: "Yarn Classic .yarnrc default registry",
			spec: "left@1.0.0",
			files: map[string]string{
				"proj/.yarnrc": "# Yarn Classic config\nyarn-path \".yarn/releases/yarn-1.22.19.cjs\"\nsave-prefix \"\"\nregistry \"https://yarn1.corp.example/\" # corp mirror\nlastUpdateCheck 1600000000000\n",
			},
			wantReg:   "https://yarn1.corp.example",
			wantSrc:   []string{"https://yarn1.corp.example"},
			wantAudit: exitWarn,
		},
		{
			name: "Yarn Classic .yarnrc scoped registry",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"proj/.yarnrc": "\"@inner:registry\" \"https://yarn1-scope.corp.example/\"\n\"//yarn1-scope.corp.example/:_authToken\" \"" + madeUp + "\"\n",
			},
			wantReg:   "https://yarn1-scope.corp.example",
			wantSrc:   []string{"https://yarn1-scope.corp.example"},
			wantAudit: exitWarn,
		},
		{
			name: "Yarn Classic .yarnrc single-quoted and unquoted entries",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"proj/.yarnrc": "registry https://default.corp.example/\n'@inner:registry' 'https://single.corp.example/'\n",
			},
			wantReg: "https://single.corp.example",
			wantSrc: []string{"https://single.corp.example"},
		},
		{
			name: "Yarn Classic .yarnrc default yarnpkg registry stays public",
			spec: "left@1.0.0",
			files: map[string]string{
				"proj/.yarnrc": "registry \"https://registry.yarnpkg.com/\"\n\"@inner:registry\" \"https://yarn1-scope.corp.example/\"\n",
			},
			wantReg:   publicNpm,
			wantSrc:   nil,
			wantAudit: exitLocalApproval,
		},
		{
			name: "Yarn Classic .yarnrc last assignment in same file wins",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"proj/.yarnrc": "\"@inner:registry\" \"https://first.corp.example/\"\n\"@inner:registry\" \"https://second.corp.example/\"\n",
			},
			wantReg: "https://second.corp.example",
			wantSrc: []string{"https://second.corp.example"},
		},
		{
			name:    "Yarn Classic .yarnrc ancestor applies in nested package",
			spec:    "@inner/pkg@1.0.0",
			project: "proj/packages/web",
			files: map[string]string{
				"proj/.yarnrc":                   "\"@inner:registry\" \"https://ancestor-yarn1.corp.example/\"\n",
				"proj/packages/web/package.json": "{}",
			},
			wantReg:   "https://ancestor-yarn1.corp.example",
			wantSrc:   []string{"https://ancestor-yarn1.corp.example"},
			wantAudit: exitWarn,
		},
		{
			name: "Yarn Classic .yarnrc in home directory",
			spec: "left@1.0.0",
			files: map[string]string{
				"home/.yarnrc": "registry \"https://home-yarn1.corp.example/\"\n",
			},
			wantReg:   "https://home-yarn1.corp.example",
			wantSrc:   []string{"https://home-yarn1.corp.example"},
			wantAudit: exitWarn,
		},
		{
			name: "Yarn Classic .yarnrc precedence: .yarnrc.yml beats .yarnrc in same dir",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"proj/.yarnrc.yml": "npmScopes:\n  inner:\n    npmRegistryServer: https://berry.corp.example/\n",
				"proj/.yarnrc":     "\"@inner:registry\" \"https://classic.corp.example/\"\n",
			},
			args:    auditcli.PackageArgs{Installer: "yarn"},
			wantReg: "https://berry.corp.example",
			wantSrc: []string{"https://berry.corp.example"},
		},
		{
			name:    "Yarn Classic .yarnrc precedence: closer .yarnrc beats parent .yarnrc.yml and parent .npmrc",
			spec:    "@inner/pkg@1.0.0",
			project: "proj/packages/web",
			files: map[string]string{
				"proj/.npmrc":               "@inner:registry=https://parent-npmrc.corp.example/\n",
				"proj/.yarnrc.yml":          "npmScopes:\n  inner:\n    npmRegistryServer: https://parent-berry.corp.example/\n",
				"proj/packages/web/.yarnrc": "\"@inner:registry\" \"https://child-classic.corp.example/\"\n",
			},
			wantReg: "https://child-classic.corp.example",
			wantSrc: []string{"https://child-classic.corp.example"},
		},
		{
			name: "Yarn Classic .yarnrc precedence: yarn installer prefers .yarnrc over .npmrc in same dir",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"proj/.npmrc":  "@inner:registry=https://npmrc.corp.example/\n",
				"proj/.yarnrc": "\"@inner:registry\" \"https://classic.corp.example/\"\n",
			},
			args:    auditcli.PackageArgs{Installer: "yarn"},
			wantReg: "https://classic.corp.example",
			wantSrc: []string{"https://classic.corp.example"},
		},
		{
			name: "Yarn Classic .yarnrc precedence: default installer prefers .npmrc over .yarnrc in same dir",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"proj/.npmrc":  "@inner:registry=https://npmrc.corp.example/\n",
				"proj/.yarnrc": "\"@inner:registry\" \"https://classic.corp.example/\"\n",
			},
			wantReg: "https://npmrc.corp.example",
			wantSrc: []string{"https://npmrc.corp.example"},
		},
		{
			name: "Yarn Classic .yarnrc precedence: public .npmrc never hides private .yarnrc",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"proj/.npmrc":  "@inner:registry=https://registry.npmjs.org/\n",
				"proj/.yarnrc": "\"@inner:registry\" \"https://classic.corp.example/\"\n",
			},
			wantReg:   "https://classic.corp.example",
			wantSrc:   []string{"https://classic.corp.example"},
			wantAudit: exitWarn,
		},
		{
			name: "malformed .yarnrc unterminated quote fails closed",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"proj/.yarnrc": "registry \"https://yarn1.corp.example/\n",
			},
			wantReg:   "unreadable:.yarnrc",
			wantSrc:   []string{"unreadable:.yarnrc"},
			wantAudit: exitWarn,
		},
		{
			name: "malformed .yarnrc YAML block fails closed",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"proj/.yarnrc": "npmScopes:\n  inner:\n    npmRegistryServer: https://yarn1.corp.example/\n",
			},
			wantReg:   "unreadable:.yarnrc",
			wantSrc:   []string{"unreadable:.yarnrc"},
			wantAudit: exitWarn,
		},
		{
			name: "malformed .yarnrc empty registry value fails closed",
			spec: "left@1.0.0",
			files: map[string]string{
				"proj/.yarnrc": "registry \"\"\n",
			},
			wantReg:   "unreadable:.yarnrc",
			wantSrc:   []string{"unreadable:.yarnrc"},
			wantAudit: exitWarn,
		},
		{
			name: "malformed .yarnrc npmrc equals syntax fails closed",
			spec: "left@1.0.0",
			files: map[string]string{
				"proj/.yarnrc": "registry=https://yarn1.corp.example/\n",
			},
			wantReg:   "unreadable:.yarnrc",
			wantSrc:   []string{"unreadable:.yarnrc"},
			wantAudit: exitWarn,
		},
		{
			name:    "ancestor .npmrc scoped registry applies in nested workspace package",
			spec:    "@inner/pkg@1.0.0",
			project: "proj/packages/web",
			files: map[string]string{
				"proj/.npmrc":                    "@inner:registry=https://workspace.corp.example/\n",
				"proj/packages/web/package.json": "{}",
			},
			wantReg:   "https://workspace.corp.example",
			wantSrc:   []string{"https://workspace.corp.example"},
			wantAudit: exitWarn,
		},
		{
			name:    "ancestor .npmrc default registry applies in nested workspace package",
			spec:    "left@1.0.0",
			project: "proj/packages/web",
			files: map[string]string{
				"proj/.npmrc":                    "registry=https://workspace-default.corp.example/\n",
				"proj/packages/web/package.json": "{}",
			},
			wantReg:   "https://workspace-default.corp.example",
			wantSrc:   []string{"https://workspace-default.corp.example"},
			wantAudit: exitWarn,
		},
		{
			name:    "ancestor .npmrc precedence: closer non-public .npmrc beats ancestor .npmrc",
			spec:    "@inner/pkg@1.0.0",
			project: "proj/packages/web",
			files: map[string]string{
				"proj/.npmrc":              "@inner:registry=https://root.corp.example/\n",
				"proj/packages/web/.npmrc": "@inner:registry=https://web.corp.example/\n",
			},
			wantReg: "https://web.corp.example",
			wantSrc: []string{"https://web.corp.example"},
		},
		{
			name:    "ancestor .npmrc precedence: public child .npmrc never hides private ancestor .npmrc",
			spec:    "@inner/pkg@1.0.0",
			project: "proj/packages/web",
			files: map[string]string{
				"proj/.npmrc":              "@inner:registry=https://root.corp.example/\n",
				"proj/packages/web/.npmrc": "@inner:registry=https://registry.npmjs.org/\n",
			},
			wantReg:   "https://root.corp.example",
			wantSrc:   []string{"https://root.corp.example"},
			wantAudit: exitWarn,
		},
		{
			name:    "ancestor .npmrc beats userconfig and globalconfig",
			spec:    "left@1.0.0",
			project: "proj/packages/web",
			environ: []string{
				"npm_config_userconfig={{DESK}}/user.npmrc",
				"npm_config_globalconfig={{DESK}}/global.npmrc",
			},
			files: map[string]string{
				"proj/.npmrc":  "registry=https://ancestor.corp.example/\n",
				"user.npmrc":   "registry=https://user.corp.example/\n",
				"global.npmrc": "registry=https://global.corp.example/\n",
			},
			wantReg: "https://ancestor.corp.example",
			wantSrc: []string{"https://ancestor.corp.example"},
		},
		{
			name:    "userconfig replaces home .npmrc even when project is inside home",
			spec:    "left@1.0.0",
			project: "home/work/proj",
			environ: []string{"npm_config_userconfig={{DESK}}/alt.npmrc"},
			files: map[string]string{
				"home/.npmrc": "registry=https://home.corp.example/\n",
				"alt.npmrc":   "registry=https://alt.corp.example/\n",
			},
			wantReg: "https://alt.corp.example",
			wantSrc: []string{"https://alt.corp.example"},
		},
		{
			name: "empty registry= in .npmrc fails closed",
			spec: "left@1.0.0",
			files: map[string]string{
				"proj/.npmrc": "registry=\n",
			},
			wantReg:   "unreadable:.npmrc",
			wantSrc:   []string{"unreadable:.npmrc"},
			wantAudit: exitWarn,
		},
		{
			name: "empty scoped registry= in .npmrc fails closed",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"proj/.npmrc": "@inner:registry=\n",
			},
			wantReg:   "unreadable:.npmrc",
			wantSrc:   []string{"unreadable:.npmrc"},
			wantAudit: exitWarn,
		},
		{
			name: "malformed .yarnrc npmrc equals with space after = fails closed",
			spec: "left@1.0.0",
			files: map[string]string{
				"proj/.yarnrc": "registry= https://yarn1.corp.example/\n",
			},
			wantReg:   "unreadable:.yarnrc",
			wantSrc:   []string{"unreadable:.yarnrc"},
			wantAudit: exitWarn,
		},
		{
			name: "malformed .yarnrc scoped npmrc equals with space after = fails closed",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"proj/.yarnrc": "@inner:registry= https://yarn1.corp.example/\n",
			},
			wantReg:   "unreadable:.yarnrc",
			wantSrc:   []string{"unreadable:.yarnrc"},
			wantAudit: exitWarn,
		},
		{
			name: "malformed .npmrc unterminated quote on public registry fails closed",
			spec: "left@1.0.0",
			files: map[string]string{
				"proj/.npmrc": "registry=\"https://registry.npmjs.org/\n",
			},
			wantReg:   "unreadable:.npmrc",
			wantSrc:   []string{"unreadable:.npmrc"},
			wantAudit: exitWarn,
		},
		{
			name: "malformed .npmrc mismatched quote on scoped registry fails closed",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"proj/.npmrc": "@inner:registry=\"https://registry.npmjs.org/'\n",
			},
			wantReg:   "unreadable:.npmrc",
			wantSrc:   []string{"unreadable:.npmrc"},
			wantAudit: exitWarn,
		},
		{
			name: "NUL byte in .npmrc fails closed",
			spec: "left@1.0.0",
			files: map[string]string{
				"proj/.npmrc": "registry=https://registry.npmjs.org/\x00\n",
			},
			wantReg:   "unreadable:.npmrc",
			wantSrc:   []string{"unreadable:.npmrc"},
			wantAudit: exitWarn,
		},
		{
			name: "NUL byte in .yarnrc fails closed",
			spec: "left@1.0.0",
			files: map[string]string{
				"proj/.yarnrc": "registry \"https://registry.yarnpkg.com/\"\x00\n",
			},
			wantReg:   "unreadable:.yarnrc",
			wantSrc:   []string{"unreadable:.yarnrc"},
			wantAudit: exitWarn,
		},
		{
			name: "empty and comment-only .npmrc and .yarnrc stay public",
			spec: "left@1.0.0",
			files: map[string]string{
				"proj/.npmrc":  "# empty npmrc\n; comment\n\n",
				"proj/.yarnrc": "# empty yarnrc\n\n",
				"home/.npmrc":  "",
			},
			wantReg:   publicNpm,
			wantSrc:   nil,
			wantAudit: exitLocalApproval,
		},
		{
			name: "standing npm credentials and non-registry settings stay public and do not leak",
			spec: "left@1.0.0",
			files: map[string]string{
				"home/.npmrc":  "//registry.npmjs.org/:_authToken=" + madeUp + "\n//npm.corp.example/:_authToken=${CORP_TOKEN}\ninit-author-name=O'Brien\nignore-scripts=true\nsave-exact\n",
				"proj/.yarnrc": "\"//npm.corp.example/:_authToken\" \"" + madeUp + "\"\nyarn-path \".yarn/releases/yarn-1.22.19.cjs\"\n",
			},
			wantReg:   publicNpm,
			wantSrc:   nil,
			wantAudit: exitLocalApproval,
		},
		{
			name: "UTF-8 BOM in .npmrc and .yarnrc is stripped before parsing",
			spec: "@inner/pkg@1.0.0",
			files: map[string]string{
				"proj/.npmrc":  "\xef\xbb\xbfregistry=\"https://bom-default.corp.example/\"\n",
				"proj/.yarnrc": "\xef\xbb\xbf\"@inner:registry\" \"https://bom-scope.corp.example/\"\n",
			},
			wantReg:   "https://bom-scope.corp.example",
			wantSrc:   []string{"https://bom-scope.corp.example"},
			wantAudit: exitWarn,
		},
		{
			name: "Yarn Classic .yarnrc credentialed registry URL is stripped from sources and output",
			spec: "left@1.0.0",
			files: map[string]string{
				"proj/.yarnrc": "registry \"https://alice@corp.example:" + madeUp + "@yarn1.corp.example/?tok=" + madeUp + "\"\n",
			},
			wantReg:   "https://alice@corp.example:" + madeUp + "@yarn1.corp.example/?tok=" + madeUp,
			wantSrc:   []string{"https://yarn1.corp.example"},
			wantAudit: exitWarn,
		},
	} {
		t.Run(one.name, func(t *testing.T) {
			d := newDesk(t, one.environ...)
			if len(one.environ) > 0 {
				for _, kv := range one.environ {
					if strings.Contains(kv, "{{DESK}}") {
						k, v, _ := strings.Cut(kv, "=")
						d.host.Caller.Set(k, strings.ReplaceAll(v, "{{DESK}}", d.host.Dir))
					}
				}
			}
			for name, text := range one.files {
				d.write(name, text)
			}
			proj := one.project
			if proj == "" {
				proj = "proj"
			}
			args := one.args
			args.Spec, args.Ecosystem, args.ProjectDir = one.spec, "npm", d.path(proj)
			q := d.question(t, args)
			if got := q.selection.npmRegistry(q.name); got != one.wantReg {
				t.Errorf("npmRegistry(%q) = %q, want %q", q.name, got, one.wantReg)
			}
			if !slices.Equal(q.sources, one.wantSrc) {
				t.Errorf("sources = %q, want %q", q.sources, one.wantSrc)
			}
			if one.wantAudit != 0 {
				cliArgs := []string{one.spec, "--ecosystem", "npm", "--project-dir", d.path(proj), "--gate", "install"}
				if one.args.Installer != "" {
					cliArgs = append(cliArgs, "--installer", one.args.Installer)
				}
				code, out, errOut := d.run(d.Package, cliArgs...)
				if code != one.wantAudit {
					t.Errorf("package-audit exit %d, want %d\nout=%s\nerr=%s", code, one.wantAudit, out, errOut)
				}
				if strings.Contains(out, madeUp) || strings.Contains(errOut, madeUp) {
					t.Errorf("secret leaked into output:\nout=%s\nerr=%s", out, errOut)
				}
			}
		})
	}

	// Unversioned scoped package resolves from the manager-configured private
	// registry and never queries registry.npmjs.org; unreadable config makes no
	// network request at all.
	d := newDesk(t)
	d.write("proj/pnpm-workspace.yaml", "registries:\n  '@inner': https://npm.corp.example/\n")
	d.answers["https://npm.corp.example/@inner%2Fpkg"] = leftPackument
	d.answers["https://registry.npmjs.org/@inner%2Fpkg"] = leftPackument
	r := d.resolve(d.question(t, auditcli.PackageArgs{Spec: "@inner/pkg", Ecosystem: "npm", ProjectDir: d.path("proj")}))
	if !r.ok || r.single() != "2.0.0" || r.source != "https://npm.corp.example" {
		t.Errorf("resolve from pnpm-workspace.yaml: %+v", r)
	}
	for _, asked := range d.asked {
		if strings.Contains(asked, "registry.npmjs.org") {
			t.Errorf("private scope queried public npm registry: %s", asked)
		}
	}

	// Unversioned scoped package in nested workspace resolves from ancestor .npmrc
	// and Yarn Classic .yarnrc without touching registry.npmjs.org.
	dAnc := newDesk(t)
	dAnc.write("proj/.npmrc", "@inner:registry=https://anc.corp.example/\n")
	dAnc.write("proj/packages/web/package.json", "{}")
	dAnc.answers["https://anc.corp.example/@inner%2Fpkg"] = leftPackument
	dAnc.answers["https://registry.npmjs.org/@inner%2Fpkg"] = leftPackument
	rAnc := dAnc.resolve(dAnc.question(t, auditcli.PackageArgs{Spec: "@inner/pkg", Ecosystem: "npm", ProjectDir: dAnc.path("proj/packages/web")}))
	if !rAnc.ok || rAnc.single() != "2.0.0" || rAnc.source != "https://anc.corp.example" {
		t.Errorf("resolve from ancestor .npmrc: %+v", rAnc)
	}
	for _, asked := range dAnc.asked {
		if strings.Contains(asked, "registry.npmjs.org") {
			t.Errorf("ancestor .npmrc private scope queried public npm registry: %s", asked)
		}
	}

	dYarn1 := newDesk(t)
	dYarn1.write("proj/.yarnrc", "\"@inner:registry\" \"https://yarn1.corp.example/\"\n")
	dYarn1.answers["https://yarn1.corp.example/@inner%2Fpkg"] = leftPackument
	dYarn1.answers["https://registry.npmjs.org/@inner%2Fpkg"] = leftPackument
	rYarn1 := dYarn1.resolve(dYarn1.question(t, auditcli.PackageArgs{Spec: "@inner/pkg", Ecosystem: "npm", ProjectDir: dYarn1.path("proj")}))
	if !rYarn1.ok || rYarn1.single() != "2.0.0" || rYarn1.source != "https://yarn1.corp.example" {
		t.Errorf("resolve from .yarnrc: %+v", rYarn1)
	}
	for _, asked := range dYarn1.asked {
		if strings.Contains(asked, "registry.npmjs.org") {
			t.Errorf(".yarnrc private scope queried public npm registry: %s", asked)
		}
	}

	dBad := newDesk(t)
	dBad.write("proj/pnpm-workspace.yaml", "registries: {\n")
	dBad.answers["https://registry.npmjs.org/@inner%2Fpkg"] = leftPackument
	rBad := dBad.resolve(dBad.question(t, auditcli.PackageArgs{Spec: "@inner/pkg", Ecosystem: "npm", ProjectDir: dBad.path("proj")}))
	if rBad.ok || len(dBad.asked) != 0 {
		t.Errorf("malformed pnpm-workspace.yaml resolved %+v or made network calls %q", rBad, dBad.asked)
	}

	// Registered private namespaces still route through the private lane even
	// when a manager config file is present or malformed.
	dPriv := managers(t, map[string]string{"npm": "echo https://npm.example/r/"})
	dPriv.private("npm", "@own/*")
	dPriv.write("proj/pnpm-workspace.yaml", "registries: {\n")
	if code, _, errOut := dPriv.run(dPriv.Package, "@own/x@1.0.0", "--ecosystem", "npm", "--project-dir", dPriv.path("proj"), "--gate", "install"); code != exitPrivate {
		t.Errorf("registered private namespace with malformed pnpm-workspace.yaml: exit %d, want %d\n%s", code, exitPrivate, errOut)
	}
}

func TestUnreadableNpmrcAndYarnrcFailClosed(t *testing.T) {
	// A directory named .npmrc or .yarnrc fails os.ReadFile with EISDIR even
	// when tests run as root.
	for _, one := range []struct {
		name      string
		spec      string
		dirPath   string // directory created in place of the config file
		project   string
		userCfg   string
		globalCfg string
		wantBase  string
	}{
		{
			name:     "project .npmrc is a directory",
			spec:     "left@1.0.0",
			dirPath:  "proj/.npmrc",
			project:  "proj",
			wantBase: ".npmrc",
		},
		{
			name:     "ancestor .npmrc is a directory",
			spec:     "@inner/pkg@1.0.0",
			dirPath:  "proj/.npmrc",
			project:  "proj/packages/web",
			wantBase: ".npmrc",
		},
		{
			name:     "home .npmrc is a directory",
			spec:     "left@1.0.0",
			dirPath:  "home/.npmrc",
			project:  "proj",
			wantBase: ".npmrc",
		},
		{
			name:     "userconfig .npmrc is a directory",
			spec:     "left@1.0.0",
			dirPath:  "alt.npmrc",
			project:  "proj",
			userCfg:  "alt.npmrc",
			wantBase: "alt.npmrc",
		},
		{
			name:      "globalconfig .npmrc is a directory",
			spec:      "left@1.0.0",
			dirPath:   "global.npmrc",
			project:   "proj",
			globalCfg: "global.npmrc",
			wantBase:  "global.npmrc",
		},
		{
			name:     "project .yarnrc is a directory",
			spec:     "@inner/pkg@1.0.0",
			dirPath:  "proj/.yarnrc",
			project:  "proj",
			wantBase: ".yarnrc",
		},
	} {
		t.Run(one.name, func(t *testing.T) {
			d := newDesk(t)
			if err := os.MkdirAll(d.path(one.project), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(d.path(one.dirPath), 0o755); err != nil {
				t.Fatal(err)
			}
			args := auditcli.PackageArgs{Spec: one.spec, Ecosystem: "npm", ProjectDir: d.path(one.project)}
			if one.userCfg != "" {
				args.UserConfig = d.path(one.userCfg)
			}
			if one.globalCfg != "" {
				args.GlobalConfig = d.path(one.globalCfg)
			}
			q := d.question(t, args)
			want := "unreadable:" + one.wantBase
			if got := q.selection.npmRegistry(q.name); got != want {
				t.Errorf("npmRegistry(%q) = %q, want %q", q.name, got, want)
			}
			if !slices.Equal(q.sources, []string{want}) {
				t.Errorf("sources = %q, want [%q]", q.sources, want)
			}
			// Resolution makes no network request when a config file cannot be read.
			d.answers["https://registry.npmjs.org/"+strings.ReplaceAll(q.name, "/", "%2F")] = leftPackument
			unversioned := args
			unversioned.Spec = q.name
			if r := d.resolve(d.question(t, unversioned)); r.ok || len(d.asked) != 0 {
				t.Errorf("unreadable %s resolved %+v or made network calls %q", one.wantBase, r, d.asked)
			}
			// Gate fails closed with exitWarn, never GO.
			cliArgs := []string{one.spec, "--ecosystem", "npm", "--project-dir", d.path(one.project), "--gate", "install"}
			if one.userCfg != "" {
				cliArgs = append(cliArgs, "--npm-userconfig", d.path(one.userCfg))
			}
			if one.globalCfg != "" {
				cliArgs = append(cliArgs, "--npm-globalconfig", d.path(one.globalCfg))
			}
			code, out, errOut := d.run(d.Package, cliArgs...)
			if code != exitWarn {
				t.Errorf("package-audit exit %d, want %d\n%s", code, exitWarn, errOut)
			}
			location := map[string]string{
				"proj/.npmrc": "project/.npmrc", "home/.npmrc": "~/.npmrc",
				"proj/.yarnrc": "project/.yarnrc", "alt.npmrc": "userconfig", "global.npmrc": "globalconfig",
			}[one.dirPath]
			if one.project == "proj/packages/web" {
				location = "project/../../.npmrc"
			}
			if !strings.Contains(errOut, location) || strings.Contains(out+errOut, "trust this source") ||
				strings.Contains(out+errOut, d.host.Dir) || !strings.Contains(errOut, "retry") {
				t.Errorf("missing repair hint or unsafe diagnostic for %s\n%s", location, out+errOut)
			}
		})
	}

	t.Run("chmod 000 .npmrc fails closed (EACCES)", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses DAC read permissions")
		}
		d := newDesk(t)
		p := d.write("proj/.npmrc", "registry=https://secret.corp.example/\n")
		if err := os.Chmod(p, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(p, 0o600) })

		q := d.question(t, auditcli.PackageArgs{Spec: "left@1.0.0", Ecosystem: "npm", ProjectDir: d.path("proj")})
		if got := q.selection.npmRegistry(q.name); got != "unreadable:.npmrc" {
			t.Errorf("npmRegistry = %q, want unreadable:.npmrc", got)
		}
		if !slices.Equal(q.sources, []string{"unreadable:.npmrc"}) {
			t.Errorf("sources = %q, want [unreadable:.npmrc]", q.sources)
		}
		d.answers["https://registry.npmjs.org/left"] = leftPackument
		if r := d.resolve(d.question(t, auditcli.PackageArgs{Spec: "left", Ecosystem: "npm", ProjectDir: d.path("proj")})); r.ok || len(d.asked) != 0 {
			t.Errorf("EACCES .npmrc resolved %+v or made network calls %q", r, d.asked)
		}
		if code, _, errOut := d.run(d.Package, "left@1.0.0", "--ecosystem", "npm", "--project-dir", d.path("proj"), "--gate", "install"); code != exitWarn {
			t.Errorf("package-audit exit %d, want %d\n%s", code, exitWarn, errOut)
		}
	})

	t.Run("registered private namespace still routes through private lane when .npmrc is unreadable", func(t *testing.T) {
		dPriv := managers(t, map[string]string{"npm": "echo https://npm.example/r/"})
		dPriv.private("npm", "@own/*")
		if err := os.MkdirAll(dPriv.path("proj/.npmrc"), 0o755); err != nil {
			t.Fatal(err)
		}
		if code, _, errOut := dPriv.run(dPriv.Package, "@own/x@1.0.0", "--ecosystem", "npm", "--project-dir", dPriv.path("proj"), "--gate", "install"); code != exitPrivate {
			t.Errorf("registered private namespace with unreadable .npmrc: exit %d, want %d\n%s", code, exitPrivate, errOut)
		}
	})
}
