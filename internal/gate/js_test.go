//go:build linux

package gate

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/host"
)

// run gates a command line without its delegate, in the directory work of the
// machine. The auditor answers 0 to everything.
func (m *machine) run(tool, line string, environ ...string) (code int, audited []string, scanned bool, g *Gate) {
	m.Helper()
	return m.runWords(tool, strings.Fields(line), environ...)
}

func (m *machine) runWords(tool string, args []string, environ ...string) (code int, audited []string, scanned bool, g *Gate) {
	m.Helper()
	os.Remove(m.root + "/turn")
	os.Remove(m.root + "/calls")
	m.file("status", strings.Repeat("0\n", 9))
	m.file("document", `{"audit_totals":{"critical":0,"by_ecosystem":{}},"tool_status":{},"ecosystem_audits":{}}`)
	os.MkdirAll(m.root+"/work", 0o755)
	stderr, err := os.Create(m.root + "/stderr")
	if err != nil {
		m.Fatal(err)
	}
	defer stderr.Close()
	null, _ := os.Open(os.DevNull)
	defer null.Close()
	g = newGate(m.root, environ...).In(m.root+"/work", nil)
	g.Host.Stdin, g.Host.Stdout, g.Host.Stderr = null, null, stderr
	code = g.Dispatch(tool, args)
	for _, call := range strings.Split(m.read("calls"), "\n") {
		scanned = scanned || strings.Contains(call, "repo-audit ")
		if _, rest, ok := strings.Cut(call, "package-audit "); ok {
			spec, _, _ := strings.Cut(rest, " --")
			audited = append(audited, spec)
		}
	}
	return code, audited, scanned, g
}

func TestEveryPackageOfAJavaScriptCommandIsAudited(t *testing.T) {
	t.Parallel()
	const nothing = ""
	for _, c := range []struct{ line, audited string }{
		{"pnpm add a b@1.0.0 @s/c@2", "a b@1.0.0 @s/c@2"},
		{"pnpm add -D a --save-prefix ~ b", "a b"},
		{"pnpm -C sub add a", "a"},
		{"pnpm add --dir sub a", "a"},
		{"pnpm add -g a", "a"},
		{"pnpm add alias@npm:real@1.0.0", "real@1.0.0"},
		// -w is a switch: the word after it is a package.
		{"pnpm add -w evil", "evil"},
		{"pnpm add --unknown evil", "evil"},
		{"pnpm add --filter pkg evil", "evil"},
		{"pnpm add --filter=pkg -- evil", "evil"},
		{"pnpm recursive add evil", "evil"},
		{"pnpm m add evil", "evil"},
		{"pnpm multi --filter x add evil", "evil"},
		{"pnpm with 10.0.0 add evil", "pnpm@10.0.0 evil"},
		{"pnpm with 10.0.0 recursive add evil", "pnpm@10.0.0 evil"},
		{"pnpm with --silent current add evil", "evil"},
		{"pnpm with 10", "pnpm@10"},
		{"pnpm self-update", "pnpm"},
		{"pnpm self-update 10.0.0", "pnpm@10.0.0"},
		{"pnpm self-update --registry https://r.example next-11", "pnpm@next-11"},
		{"pnpm add --no-proxy x evil", "evil"},
		{"pnpm add -g a,evil@1.0.0", "a evil@1.0.0"},
		// Release 12 takes the package that holds Yarn since 2, not "yarn".
		{"pnpm add yarn", "yarn @yarnpkg/cli-dist"},
		{"pnpm add yarn@1.22.22", "yarn@1.22.22"},
		{"pnpm add yarn@4", "@yarnpkg/cli-dist@4"},
		{"pnpm dlx yarn@4 install", "@yarnpkg/cli-dist@4"},
		{"pnpm add yarn@npm:yarn@1.22.22", "yarn@1.22.22"},
		{"pnpm dlx -C sub -r --filter x --yes tool", "tool"},
		{"pnpm create --registry https://r.example vite", "create-vite"},
		{"pnpm update a", "a"},
		{"pnpm up a", "a"},
		{"pnpm dlx tool@1 --flag", "tool@1"},
		{"pnpm --silent dlx --package a@1 tool", "a@1"},
		{"pnpx tool@1 add x", "tool@1"},
		{"pnpx --package=a@1 tool", "a@1"},
		{"pnpm create vite@5 app", "create-vite@5"},
		{"pnpm create @s", "@s/create"},
		{"pnpm create @s/create-x@1", "@s/create-x@1"},
		{"pnpm create create-x", "create-x"},
		{"pnpm run add", nothing},
		{"pnpm exec add x", nothing},
		{"pnpm remove a", nothing},
		{"pnpm", nothing},
		// pnpm links these and fetches nothing.
		{"pnpm add --workspace a", nothing},
		{"pnpm add --workspace --no-workspace a", "a"},

		{"yarn add a b@1.0.0", "a b@1.0.0"},
		{"yarn --cwd sub add a", "a"},
		{"yarn global add a", "a"},
		{"yarn global --prefix=x add evil", "evil"},
		{"yarn global list", nothing},
		{"yarn workspace pkg add evil", "evil"},
		{"yarn workspace pkg run add", nothing},
		{"yarn workspaces foreach -A --include x add evil", "evil"},
		{"yarn workspaces foreach -A --include dlx dlx evil", "evil"},
		{"yarn workspace pkg workspaces foreach add evil", "evil"},
		{"yarn workspace pkg global add evil", "evil"},
		{"yarn workspaces foreach -A run add", nothing},
		{"yarn workspaces list", nothing},
		{"yarn upgrade-interactive", nothing},
		{"yarn up a", "a"},
		{"yarn dlx -p a@1 tool", "a@1"},
		{"yarn dlx -q tool@1", "tool@1"},
		{"yarn create vite app", "create-vite"},
		{"yarn create create-x", "create-create-x"},
		{"yarn run add", nothing},
		// Yarn 1: a switch of add and install, and an option of upgrade.
		{"yarn add -S evil", "evil"},
		{"yarn add -P evil", "evil"},
		{"yarn upgrade -S @s a", "a"},
		{"yarn upgrade --pattern x -L a", "a"},
		{"yarn --production --prefix p add evil", "evil"},
		{"yarn set version 4.5.0", "@yarnpkg/cli-dist@4.5.0"},
		{"yarn set version stable --yarn-path", "@yarnpkg/cli-dist"},
		{"yarn set version canary", "@yarnpkg/cli-dist@canary"},
		{"yarn set version classic", "yarn"},
		{"yarn set version 1.22.22", "yarn@1.22.22"},
		{"yarn set version ./yarn.cjs", nothing},
		{"yarn set version self", nothing},
		{"yarn set resolution x", nothing},
		{"yarn policies set-version", "yarn"},
		{"yarn policies set-version 1.22.0", "yarn@1.22.0"},

		{"bun add a", "a"},
		{"bun a evil", "evil"},
		{"bun i evil", "evil"},
		{"bun add -g a", "a"},
		{"bun add --cwd sub a", "a"},
		{"bun x tool@1 x", "tool@1"},
		{"bun x --bun -p a@1 tool", "a@1"},
		{"bun create --no-git vite app", "create-vite"},
		{"bun c @s/x@2", "@s/create-x@2"},
		{"bun create user/repo", "user/repo"},
		{"bun create ./Button.tsx", nothing},
		{"bun run add", nothing},
		{"bun -e add", nothing},
		{"bun add --libc glibc --env-file x a", "a"},
		// bun takes the catalog's name after "=" only.
		{"bun add --catalog evil", "evil"},
		{"bun x --registry https://r.example --trust tool", "tool"},

		{"vp add a", "a"},
		{"vp dlx tool@1", "tool@1"},
		{"vp build a", nothing},
		{"vp -C sub add a", "a"},
		{"vp i evil", "evil"},
		{"vp create vite:application --directory x", "create-vite"},
		{"vp create vite:monorepo", nothing},
		{"vp create", nothing},
		{"vp create vite@5 -- --template vue", "create-vite@5"},
		{"vp create nitro", "create-nitro-app"},
		{"vp create svelte@1", "sv@1"},
		{"vp create @tanstack/start", "@tanstack/cli"},
		{"vp create @s", "@s/create"},
		{"vp create @s:web", "@s/create"},
		{"vp create @s/x@2", "@s/create-x@2"},
		{"vp create @s/create-x", "@s/create-x"},
		{"vp create ./here", nothing},
		// No package has this name, and the auditor says so.
		{"vp create github:user/repo", "github@user/repo"},
		{"vp upgrade", "vite-plus"},
		{"vp upgrade 1.12.0", "vite-plus@1.12.0"},
		{"vp upgrade --tag next", "vite-plus@next"},
		{"vp upgrade --check", nothing},
		{"vp env install pnpm@10 22", "pnpm@10"},
		{"vp env use yarn@4.5.0 node@22", "@yarnpkg/cli-dist@4.5.0"},
		{"vp env list", nothing},
		{"vp env exec --node lts --package-manager pnpm@10 pnpm add evil", "pnpm@10 evil"},
		{"vp env run node x", nothing},
		{"vpx tool@1", "tool@1"},
		{"vpx -s -p a@1 tool", "a@1"},
		{"vpx ./seed.ts", nothing},
		{"vpx seed.ts", nothing},
	} {
		m := newMachine(t)
		tool, line, _ := strings.Cut(c.line, " ")
		code, audited, _, _ := m.run(tool, line)
		if code != 0 || strings.Join(audited, " ") != c.audited {
			t.Errorf("%s: %d %q\n%s", c.line, code, audited, m.read("stderr"))
		}
	}
}

func TestACommandThatInstallsTheProjectScansIt(t *testing.T) {
	t.Parallel()
	for line, scanned := range map[string]bool{
		"pnpm install": true, "pnpm ci": true, "pnpm fetch": true, "pnpm deploy out": true, "pnpm dedupe": true, "pnpm add a": true,
		"pnpm recursive install": true, "pnpm run build": true, "pnpm add -g a": false, "pnpm list": false,
		"yarn": true, "yarn install": true, "yarn --version": false, "yarn --help": false, "yarn -v": false, "yarn --frozen-lockfile": true,
		"yarn workspaces focus": true, "yarn workspaces foreach -A add a": true, "yarn upgrade-interactive": true, "yarn run x": false,
		"yarn dlx x": false, "yarn global add a": false,
		"bun install": true, "bun ci": true, "bun add -g a": false, "bun run x": false,
		"vp install": true, "vp dedupe": true, "vp check": false, "vp pm ci": true, "vp pm list": false, "vp migrate": true,
	} {
		m := newMachine(t)
		m.file("work/package.json", "{}")
		tool, rest, _ := strings.Cut(line, " ")
		var environ []string
		if line == "pnpm run build" {
			environ = []string{"pnpm_config_verify_deps_before_run=install"}
		}
		code, _, got, _ := m.run(tool, rest, environ...)
		if code != 0 || got != scanned {
			t.Errorf("%s: %d scanned %v\n%s", line, code, got, m.read("stderr"))
		}
	}
}

func TestBunMustReadTheProjectsOwnConfiguration(t *testing.T) {
	t.Parallel()
	for line, code := range map[string]int{
		"add --config=x.toml a": host.Policy, "add -c=x.toml a": host.Policy, "--config=x.toml install": host.Policy,
		"x --config=x.toml a": host.Policy, "create --config=x.toml a": host.Policy,
		"run --config=x.toml script": 0, "add a -- --config=x.toml": 0,
	} {
		m := newMachine(t)
		if got, _, _, _ := m.run("bun", line); got != code {
			t.Errorf("%s: %d", line, got)
		}
	}
	for _, line := range []string{"add a", "x a", "create a"} {
		m := newMachine(t)
		if m.run("bun", line); !strings.Contains(m.read("calls"), " --installer bun") {
			t.Errorf("%s: %s", line, m.read("calls"))
		}
	}
}

func TestTheSourcesAndTheProjectOfAPnpmCommand(t *testing.T) {
	t.Parallel()
	s := jsTools["pnpm"].selectors(strings.Fields("--config.registry=https://a.example/ -C sub add --config.@s:registry=https://b.example/ x -- --config.registry=https://c.example/"))
	if s.ProjectDir != "sub" || !slices.Equal(s.Registries, []string{"https://a.example", "@s:registry=https://b.example"}) {
		t.Errorf("%+v", s)
	}
}

// pnpm would install what is out of date before a script, with no audit.
func TestPnpmInstallsNothingOnItsOwn(t *testing.T) {
	t.Parallel()
	const lower, upper = "pnpm_config_verify_deps_before_run", "PNPM_CONFIG_VERIFY_DEPS_BEFORE_RUN"
	for _, c := range []struct {
		line, environ, gets string
		scanned             bool
	}{
		{"run build", "", "warn", false},
		{"exec tool", lower + "=error", "error", false},
		{"build", upper + "=false", "false", false},
		{"run build", upper + "=install", "install", true},
		{"--verify-deps-before-run=install run build", "", "", true},
		{"run --config.verify-deps-before-run build", lower + "=false", "false", true},
		{"--verify-deps-before-run=false run build", lower + "=install", "warn", false},
		// Here the option is the tool's.
		{"exec tool --verify-deps-before-run=false", "", "warn", false},
		{"run build -- --verify-deps-before-run=install", "", "warn", false},
	} {
		m := newMachine(t)
		m.file("work/package.json", "{}")
		var environ []string
		if c.environ != "" {
			environ = []string{c.environ}
		}
		code, audited, scanned, g := m.run("pnpm", c.line, environ...)
		gets := or(g.Host.Caller.Get(lower), g.Host.Caller.Get(upper))
		if code != 0 || len(audited) > 0 || scanned != c.scanned || gets != c.gets {
			t.Errorf("%s %s: %d %q scanned %v, pnpm gets %q", c.environ, c.line, code, audited, scanned, gets)
		}
	}
}

func TestPnpmTakesPackagesOfOtherRegistries(t *testing.T) {
	t.Parallel()
	const index = "registries:\n  https://crates.example/index/:\n    ecosystem: cargo\n"
	for _, c := range []struct{ line, workspace, spec, ecosystem, registry string }{
		{"add crate:a", "", "a", "cargo", ""},
		{"add crate:a@^1.2", "", "a@^1.2", "cargo", ""},
		{"add -D tool@crate:a@1.0.0", "", "a@1.0.0", "cargo", ""},
		{"add a@crate:1.0.0", "", "a@1.0.0", "cargo", ""},
		{"dlx crate:a word", "", "a", "cargo", ""},
		{"dlx --package=crate:a@1 a word", "", "a@1", "cargo", ""},
		{"add pkg:cargo/a@1.0.0", index, "a@1.0.0", "cargo", "https://crates.example/index"},
		{"add crate:a", index, "a", "cargo", "https://crates.example/index"},
		{"add crate:a", "registries: &x\n", "a", "cargo", "unreadable:pnpm-workspace.yaml"},
		{"add pypi:a", index, "a", "python", ""},
		{"add pypi:a==1.0", "", "a@1.0", "python", ""},
		{"add PKG:PyPI/a@1.0", "", "a@1.0", "python", ""},
		{"add pkg:npm/%40s/a@1.0.0", index, "@s/a@1.0.0", "npm", ""},
		// It can name another registry: the auditor resolves no such thing.
		{"add pkg:npm/a@1.0.0?repository_url=https://r.example", "", "pkg:npm/a@1.0.0?repository_url=https@//r.example", "npm", ""},
	} {
		m := newMachine(t)
		if c.workspace != "" {
			m.file("work/pnpm-workspace.yaml", c.workspace)
		}
		code, audited, _, _ := m.run("pnpm", c.line)
		call := ""
		for line := range strings.Lines(m.read("calls")) {
			if strings.Contains(line, "package-audit") {
				call = line
			}
		}
		if code != 0 || !slices.Equal(audited, []string{c.spec}) || !strings.Contains(call, "--ecosystem "+c.ecosystem) ||
			(c.registry != "") != strings.Contains(call, "--registry") || !strings.Contains(call, c.registry) {
			t.Errorf("%s with %q: %d %q", c.line, c.workspace, code, call)
		}
	}
}

// pnpm would add @types/a beside a, with no audit.
func TestPnpmAddsNoTypesOnItsOwn(t *testing.T) {
	t.Parallel()
	for line, code := range map[string]int{
		"add a": 0, "add --save-types=false a": 0, "add --no-save-types a": 0, "add a -- --save-types": 0,
		"add --save-types a": host.Policy, "add -g a --save-types=true": host.Policy, "add --config.save-types a": host.Policy, "add --config.saveTypes=true a": host.Policy,
	} {
		m := newMachine(t)
		got, audited, _, g := m.run("pnpm", line, "PNPM_CONFIG_SAVE_TYPES=true")
		if got != code || code != 0 && len(audited) > 0 {
			t.Errorf("%s: %d %q", line, got, audited)
		}
		for _, name := range []string{"pnpm_config_save_types", "PNPM_CONFIG_SAVE_TYPES"} {
			if code == 0 && g.Host.Caller.Get(name) != "false" {
				t.Errorf("%s: pnpm gets %s=%q", line, name, g.Host.Caller.Get(name))
			}
		}
	}
}

func TestACatalogEntryIsAuditedAsTheVersionItNames(t *testing.T) {
	t.Parallel()
	const workspace = `packages: ["*"]
catalog:
  # the default one
  a: ^1.0.0
  "@s/b": '2.0.0' # exact
  flow: {x: 1}
catalogs:
  old:
    a: 0.9.0
  "new":
      a: npm:other@3.0.0
other:
  a: 9.0.0
`
	// What is not found keeps the word, which names no version of a registry.
	const manifest = `{"workspaces":{"packages":["*"],"catalog":{"a":"^1.0.0"},"catalogs":{"old":{"a":"0.9.0"}}}}`
	for _, c := range []struct{ tool, root, member, word, audited string }{
		{"pnpm", workspace, "", "a@catalog:", "a@^1.0.0"},
		{"pnpm", workspace, "", "a@catalog:default", "a@^1.0.0"},
		{"pnpm", workspace, "", "@s/b@catalog:", "@s/b@2.0.0"},
		{"pnpm", workspace, "", "a@catalog:old", "a@0.9.0"},
		{"pnpm", workspace, "", "a@catalog:new", "other@3.0.0"},
		{"pnpm", workspace, "", "missing@catalog:", "missing@catalog"},
		{"pnpm", workspace, "", "flow@catalog:", "flow@catalog"},
		{"pnpm", "", "", "a@catalog:", "a@catalog"},
		{"pnpm", "catalog:\r\n  a: 1.0.0\r\n", "", "a@catalog:", "a@1.0.0"},
		{"pnpm", "catalog: {a: 1.0.0}\n", "", "a@catalog:", "a@1.0.0"},
		{"pnpm", "x: &v 1.0.0\ncatalog:\n  a: *v\n", "", "a@catalog:", "a@catalog"},
		{"pnpm", "catalog:\n  a: https://x.example/a.tgz\n", "", "a@catalog:", "a@catalog"},
		{"bun", manifest, "{}", "a@catalog:", "a@^1.0.0"},
		{"bun", manifest, "{}", "a@catalog:old", "a@0.9.0"},
		// Which manifest is the root is not certain, and the two differ.
		{"bun", manifest, `{"catalog":{"a":"5.0.0"}}`, "a@catalog:", "a@catalog"},
		{"bun", manifest, "{ // comment\n}", "a@catalog:", "a@catalog"},
		{"bun", `{"catalog":{"a":"1.0.0"}}`, "", "a@catalog:", "a@catalog"},
		{"bun", `{"workspaces":{"catalog":{"a":"1.0.0"}},"catalog":{"a":"2.0.0"}}`, "", "a@catalog:", "a@catalog"},
	} {
		m := newMachine(t)
		name := "pnpm-workspace.yaml"
		if c.tool == "bun" {
			name = "package.json"
		}
		if c.root != "" {
			m.file(name, c.root)
		}
		if c.member != "" {
			m.file("work/package.json", c.member)
		}
		if _, audited, _, _ := m.run(c.tool, "add "+c.word); !slices.Equal(audited, []string{c.audited}) {
			t.Errorf("%s add %s: %q\n%s", c.tool, c.word, audited, m.read("stderr"))
		}
	}
}

func TestAToolWithoutAGateNeverRuns(t *testing.T) {
	t.Parallel()
	m := newMachine(t)
	code, audited, scanned, _ := m.run("gem", "install evil")
	if code != 100 || len(audited) > 0 || scanned || !strings.Contains(m.read("stderr"), "no routing table for 'gem'") {
		t.Errorf("%d %q %v %s", code, audited, scanned, m.read("stderr"))
	}
}
