//go:build linux

package gate

import (
	"os"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/host"
)

func TestWhatAGoCommandDownloadsIsAudited(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		line, audited string
		scanned       bool
	}{
		{"install h.example/a@v1.0.0 h.example/b@latest", "h.example/a@v1.0.0 h.example/b", false},
		{"install -tags x --ldflags -p h.example/a@v1", "h.example/a@v1", false},
		{"install -mod readonly h.example/a@v1", "h.example/a@v1", false},
		{"install ./cmd/x", "", false},
		{"install", "", false},
		{"install -unknown h.example/a@v1 h.example/b@v1", "h.example/a@v1 h.example/b@v1", false},
		{"run h.example/a@v1 h.example/b@v1", "h.example/a@v1", false},
		{"run -exec x -race h.example/a@v1", "h.example/a@v1", false},
		{"run . h.example/a@v1", "", false},
		{"run main.go", "", false},
		{"get h.example/a@v1 h.example/b", "h.example/a@v1 h.example/b", false},
		{"get -u -t -tool h.example/a@upgrade", "h.example/a", false},
		{"get h.example/a/...@v1", "h.example/a@v1", false},
		{"get -u ./... h.example/a@none go@1.26.1 toolchain@none", "", false},
		{"get", "", false},
		{"mod download -x h.example/a@v1.2.3", "h.example/a@v1.2.3", false},
		{"mod download -json h.example/a@v1 h.example/b", "h.example/a@v1", true},
		{"mod download", "", true},
		{"mod tidy", "", true},
		{"mod vendor", "", false},
		{"mod tidy -C sub", "", false},
		{"mod download -C sub", "", false},
		{"mod", "", false},
		{"build ./...", "", true},
		{"test -run h.example/a@v1", "", true},
		{"build -C sub ./...", "", false},
		{"vet ./...", "", false},
		{"list -m all", "", false},
		{"version", "", false},
	} {
		m := newMachine(t)
		m.file("work/go.mod", "module x\n")
		m.file("work/sub/x.go", "package x\n")
		code, audited, scanned, _ := m.run("go", c.line)
		if code != 0 || strings.Join(audited, " ") != c.audited || scanned != c.scanned {
			t.Errorf("go %s: %d audited %q scanned %v\n%s", c.line, code, audited, scanned, m.read("stderr"))
		}
	}
	m := newMachine(t)
	if code, _, _, _ := m.run("go", "run -unknown x h.example/a@v1"); code != host.Policy || !strings.Contains(m.read("stderr"), "past unrecognized flag '-unknown'") {
		t.Error(code, m.read("stderr"))
	}
}

// A test run whose modules are all on this machine installs nothing.
func TestAGoBuildThatFetchesNothingIsNotRefused(t *testing.T) {
	t.Parallel()
	const (
		sums    = "h.example/Mod v1.0.0 h1:x=\nh.example/Mod v1.0.0/go.mod h1:x=\nh.example/other v2.0.0/go.mod h1:x=\n"
		finding = `{"audit_totals":{"critical":1,"by_ecosystem":{"go":{"critical":1}}},"cve_scan":{"findings":[{"id":"%"}]},"tool_status":{},"ecosystem_audits":{}}`
	)
	for _, c := range []struct {
		name, line, id string
		prepare        func(m *machine)
		env            string
		code           int
	}{
		{"unpacked", "test ./...", "GO-1", func(m *machine) { m.file("cache/h.example/!mod@v1.0.0/x.go", "") }, "", 0},
		{"packed", "build", "GO-1", func(m *machine) { m.file("cache/cache/download/h.example/!mod/@v/v1.0.0.zip", "") }, "", 0},
		{"absent", "test", "GO-1", func(m *machine) {}, "", 102},
		{"malware", "test", "MAL-1", func(m *machine) { m.file("cache/h.example/!mod@v1.0.0/x.go", "") }, "", 102},
		{"no result", "test", "", func(m *machine) { m.file("cache/h.example/!mod@v1.0.0/x.go", "") }, "", 100},
		{"go may add modules", "test -mod=mod", "GO-1", func(m *machine) { m.file("cache/h.example/!mod@v1.0.0/x.go", "") }, "", 102},
		{"so may the environment", "test", "GO-1", func(m *machine) { m.file("cache/h.example/!mod@v1.0.0/x.go", "") }, `"GOFLAGS":"-mod=mod",`, 102},
		{"another go.mod", "test -modfile other.mod", "GO-1", func(m *machine) { m.file("cache/h.example/!mod@v1.0.0/x.go", "") }, "", 102},
		{"files put over others", "test -overlay o.json", "GO-1", func(m *machine) { m.file("cache/h.example/!mod@v1.0.0/x.go", "") }, "", 102},
		{"workspace", "test", "GO-1", func(m *machine) { m.file("cache/h.example/!mod@v1.0.0/x.go", "") }, `"GOWORK":"/x/go.work",`, 102},
		{"vendor", "test", "GO-1", func(m *machine) { m.file("work/vendor/modules.txt", "") }, "", 0},
		{"vendor not used", "test -mod=readonly", "GO-1", func(m *machine) { m.file("work/vendor/modules.txt", "") }, "", 102},
		{"download", "mod download", "GO-1", func(m *machine) { m.file("cache/h.example/!mod@v1.0.0/x.go", "") }, "", 102},
	} {
		m := newMachine(t)
		m.file("work/go.mod", "module x\n\ngo 1.22\n")
		m.file("work/go.sum", sums)
		c.prepare(m)
		m.program("tools/go", "#!/bin/sh\n[ \"$GOTOOLCHAIN\" = local ] && echo '{"+c.env+`"GOMOD":"`+m.root+`/work/go.mod","GOMODCACHE":"`+m.root+"/cache\"}'\n")
		m.file("status", "0\n")
		if c.id != "" {
			m.file("document", strings.Replace(finding, "%", c.id, 1))
		}
		null, _ := os.Open(os.DevNull)
		stderr, _ := os.Create(m.root + "/stderr")
		g := newGate(m.root, "PATH="+m.root+"/tools:/usr/bin:/bin").In(m.root+"/work", nil)
		g.Host.Stdin, g.Host.Stdout, g.Host.Stderr = null, null, stderr
		code := g.Dispatch("go", strings.Fields(c.line))
		said := m.read("stderr")
		if code != c.code || (code == 0) != strings.Contains(said, "installs nothing, every module of the project is already on this machine: the project scan is a report. Its 1 critical finding(s) do not gate the command.") {
			t.Errorf("%s: %d %s", c.name, code, said)
		}
	}
}

func TestWhatACargoCommandInstallsIsAudited(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		line, audited string
		scanned       bool
	}{
		{"install ripgrep --version 14.1.1", "ripgrep@14.1.1", false},
		{"install --vers=1 a b", "a@1 b@1", false},
		{"install a@1.0.0 -j 4 -F x --bin b --locked", "a@1.0.0", false},
		{"install -- a", "a", false},
		{"+nightly install a", "a", false},
		{"--color never install a", "a", false},
		{"install --git https://h.example/x a", "", false},
		{"install --path .", "", false},
		{"build", "", true},
		{"+stable b", "", true},
		{"t", "", true},
		{"update -p a", "", true},
		{"build --manifest-path sub/Cargo.toml", "", false},
		{"fmt", "", false},
	} {
		m := newMachine(t)
		m.file("work/Cargo.toml", "")
		m.file("work/sub/x.rs", "")
		code, audited, scanned, _ := m.run("cargo", c.line)
		if code != 0 || strings.Join(audited, " ") != c.audited || scanned != c.scanned {
			t.Errorf("cargo %s: %d audited %q scanned %v\n%s", c.line, code, audited, scanned, m.read("stderr"))
		}
	}
	m := newMachine(t)
	for _, line := range []string{"install a --config source.x=1", "--config=x install a"} {
		if code, _, _, _ := m.run("cargo", line); code != host.Policy || m.read("calls") != "" {
			t.Errorf("cargo %s: %d", line, code)
		}
	}
}

func TestWhatAComposerCommandInstallsIsAudited(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		line, audited, scanned string
	}{
		{"require v/a:^1.0 v/b=2 v/c", "v/a@^1.0 v/b@2 v/c", "work"},
		{"require --dev --repository x v/a -- v/b", "v/a v/b", "work"},
		{"REQUIRE v/a", "v/a", "work"},
		{"install", "", "work"},
		{"update v/a", "", "work"},
		{"reinstall v/a", "", "work"},
		{"-n --ansi false install", "", "work"},
		{"install -d sub", "", "sub"},
		{"install -dsub", "", "sub"},
		{"--working-dir=sub install --working-dir=other", "", "sub"},
		{"install -d absent", "", ""},
		{"create-project v/a dir 1.0 --require=v/b:2 --require v/c", "v/a@1.0 v/b@2 v/c", ""},
		{"create-project v/a:1.0 dir 0", "v/a@1.0", ""},
		{"create-project --require v/b", "v/b", "work"},
		{"create-project", "", "work"},
		{"global require v/a", "v/a", "home/.composer"},
		{"global -d ROOT/work/sub update", "", "home/.composer sub"},
		{"global reinstall", "", "home/.composer"},
		{"global show", "", ""},
		{"init", "", ""},
		{"my-script", "", ""},
		{"run-script require", "", ""},
		{"--version", "", ""},
	} {
		m := newMachine(t)
		// The auditor says where it is started.
		m.program("bin/safe-audit", strings.Replace(auditor, "root=${0%/bin/*}\n", "root=${0%/bin/*}\necho \"in $PWD\" >>\"$root/calls\"\n", 1))
		m.file("work/composer.json", "{}")
		m.file("work/sub/composer.json", "{}")
		m.file("home/.composer/composer.json", "{}")
		code, audited, _, _ := m.run("composer", strings.ReplaceAll(c.line, "ROOT", m.root), "HOME="+m.root+"/home")
		var scanned []string
		where := ""
		for _, call := range strings.Split(m.read("calls"), "\n") {
			if dir, ok := strings.CutPrefix(call, "in "+m.root+"/"); ok {
				where = strings.TrimPrefix(dir, "work/")
			} else if strings.HasPrefix(call, "repo-audit . ") {
				scanned = append(scanned, where)
			}
		}
		if code != 0 || strings.Join(audited, " ") != c.audited || strings.Join(scanned, " ") != c.scanned {
			t.Errorf("composer %s: %d audited %q scanned %q\n%s", c.line, code, audited, scanned, m.read("stderr"))
		}
	}
}

func TestAComposerCommandThatCannotBeReadIsRefused(t *testing.T) {
	t.Parallel()
	for line, why := range map[string]string{
		"i":                                   "composer i — spell it canonically (composer install)",
		"upgr v/a":                            "(composer update) or, if 'upgr' is a project script, run it via composer run-script upgr",
		"req v/a":                             "(composer require)",
		"glob require v/a":                    "(composer global <command>)",
		"global re v/a":                       "composer global re — spell it canonically (composer global require)",
		"creat v/a":                           "(composer create-project)",
		"--unknown x install":                 "cannot find the subcommand past unrecognized flag '--unknown'",
		"-dsub install":                       "past unrecognized flag '-dsub'",
		"global --unknown install":            "cannot find the nested command past unrecognized flag",
		"require --dev":                       "specify at least one package explicitly",
		"global require":                      "composer global require — specify at least one package",
		"global -d sub install":               "--working-dir must be an absolute path",
		"create-project v/a -s dev":           "--stability/-s makes",
		"--stability=dev create-project v/a":  "--stability/-s makes",
		"--require=v/b create-project v/a":    "a --require before the subcommand",
		"create-project -nd dir v/a":          "bundled short option '-nd'",
		"create-project":                      "name the <vendor/package> to create from",
		"create-project --require v/a":        "no Composer project here",
		"global create-project --require=v/a": "no Composer project here",
		"global install -d ROOT/locked":       "cannot enter the selected project",
		"install -d ROOT/locked":              "cannot enter the --working-dir project",
	} {
		m := newMachine(t)
		os.MkdirAll(m.root+"/locked", 0o600)
		code, _, _, _ := m.run("composer", strings.ReplaceAll(line, "ROOT", m.root), "HOME="+m.root+"/home")
		if said := m.read("stderr"); code != host.Policy || !strings.Contains(said, why) || strings.Count(said, "\n") != 1 {
			t.Errorf("composer %s: %d %s", line, code, said)
		}
	}
	m := newMachine(t)
	if code, _, _, _ := m.run("composer", "global install"); code != host.Policy || !strings.Contains(m.read("stderr"), "set COMPOSER_HOME") {
		t.Error(code, m.read("stderr"))
	}
}

func TestTheCommandsThatAskAboutPrivatePackages(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ tool, line, asked string }{
		{"go", "run .", "private-go --gate install --project-dir . -- run ."},
		{"go", "install ./cmd/x", "private-go --gate install --project-dir . -- install ./cmd/x"},
		{"go", "vet ./...", "private-go --gate install --project-dir . -- vet ./..."},
		{"go", "list -m all", "private-go --gate install --project-dir . -- list -m all"},
		{"go", "mod vendor", "private-go --gate install --project-dir . -- mod vendor"},
		{"go", "mod tidy", "private-go --gate install --project-dir . -- mod tidy"},
		{"go", "build ./...", "private-go --gate install --project-dir . -- build ./..."},
		{"go", "version", ""},
		{"pip", "install -r a.txt --constraint=b.txt -rc.txt x==1", "private-python-project --gate install -- a.txt b.txt c.txt"},
		{"uv", "pip install -r a.txt", "private-python-project --gate install -- a.txt"},
		{"pip", "install x==1", ""},
		{"composer", "install", ""},
		{"cargo", "build", ""},
		{"pnpm", "install", "private-npm-project --gate install --tool pnpm --class install --project-dir . -- install"},
		{"yarn", "", "private-npm-project --gate install --tool yarn --class install --project-dir . --"},
		{"bun", "install --cwd sub", ""},
	} {
		m := newMachine(t)
		for _, name := range []string{"go.mod", "composer.json", "composer.lock", "package.json", "Cargo.toml", "a.txt", "b.txt", "c.txt", "sub/x"} {
			m.file("work/"+name, "")
		}
		m.file("config/run/private-registries.json", "{}")
		if code, _, _, _ := m.run(c.tool, c.line); code != 0 {
			t.Errorf("%s %s: %d %s", c.tool, c.line, code, m.read("stderr"))
		}
		asked := ""
		for _, call := range strings.Split(m.read("calls"), "\n") {
			if _, question, ok := strings.Cut(call, " private-"); ok {
				asked = "private-" + question
			}
		}
		if !strings.HasPrefix(asked, c.asked) || (c.asked == "") != (asked == "") {
			t.Errorf("%s %s asked %q", c.tool, c.line, asked)
		}
	}
}
