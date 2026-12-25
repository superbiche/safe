package misegate

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/callerenv"
)

// fakeGate is a mise with fixed answers and an auditor that blocks every
// package whose name holds "blockme".
type fakeGate struct {
	env       []string
	ls        string
	miseEnv   string
	tool      string
	tasks     string
	registry  string
	settings  map[string]string
	fail      map[string]bool // the queries that fail, by subcommand
	installed []string        // what `mise where` finds
	configs   []string        // a path, then the tables it holds
	plugins   string          // what `mise plugins ls` prints
	backends  map[string]string
	approve   int
	unlisted  string // a configuration file mise does not load here

	queries []string
	checks  []Check
	brings  []Check
	inner   []string // the words of the command that got its own gate
	asked   []Approval
	said    []string
}

func (g *fakeGate) Mise(args ...string) ([]byte, error) {
	g.queries = append(g.queries, strings.Join(args, " "))
	i := 0
	for strings.HasPrefix(args[i], "-") {
		if args[i] == "-C" || args[i] == "-E" {
			i++
		}
		i++
	}
	sub, rest := args[i], args[i+1:]
	if g.fail[sub] {
		return nil, errors.New("exit status 1")
	}
	answer := func(value, standard string) ([]byte, error) {
		if value == "" {
			value = standard
		}
		return []byte(value + "\n"), nil
	}
	switch sub {
	case "ls":
		return answer(g.ls, "{}")
	case "env":
		return answer(g.miseEnv, "{}")
	case "config":
		if rest[0] == "ls" {
			var paths []string
			for i := 0; i < len(g.configs); i += 2 {
				if g.configs[i] == g.unlisted {
					continue
				}
				paths = append(paths, fmt.Sprintf(`{"path":%q,"tools":[]}`, g.configs[i]))
			}
			return []byte("[" + strings.Join(paths, ",") + "]\n"), nil
		}
		at := slices.Index(g.configs, rest[2])
		if at < 0 {
			return nil, errors.New("exit status 1")
		}
		if len(rest) == 3 {
			return []byte(g.configs[at+1]), nil
		}
		// A table is what stands between its header and the next one.
		_, table, found := strings.Cut("\n"+g.configs[at+1], "\n["+rest[3]+"]\n")
		if !found {
			return nil, errors.New("exit status 1")
		}
		table, _, _ = strings.Cut(table, "\n[")
		return []byte(table), nil
	case "plugins":
		if !slices.Contains(args[:i], "--no-config") {
			return []byte("p2\nvsx\nv2\n" + g.plugins), nil
		}
		return []byte(g.plugins), nil
	case "tool":
		if backend := g.backends[rest[len(rest)-1]]; backend != "" {
			return []byte(`{"backend":"` + backend + `","tool_options":{}}`), nil
		}
		return answer(g.tool, `{"tool_options": {}}`)
	case "tasks":
		return answer(g.tasks, "[]")
	case "where":
		if slices.Contains(g.installed, rest[0]) {
			return []byte("/x\n"), nil
		}
	case "settings":
		if value, ok := g.settings[rest[1]]; ok {
			return []byte(value + "\n"), nil
		}
		if rest[1] == "npm.package_manager" {
			return []byte("auto\n"), nil
		}
		if rest[1] == "not_found_auto_install_registry" {
			return []byte("false\n"), nil
		}
		return []byte("true\n"), nil
	case "registry":
		if g.registry != "" {
			return []byte(g.registry + "\n"), nil
		}
		switch name := rest[1]; name {
		case "node", "python":
			return []byte("core:" + name + "\n"), nil
		case "prettier", "cowsay", "blockme":
			return []byte("npm:" + name + "\n"), nil
		case "op", "poetry":
			return []byte("vfox:jdx/vfox-" + name + " aqua:x/" + name + "\n"), nil
		case "ripgrep":
			return []byte("aqua:BurntSushi/ripgrep cargo:ripgrep\n"), nil
		}
	}
	return nil, errors.New("exit status 1")
}

func (g *fakeGate) Caller() *callerenv.Env { return callerenv.Capture(g.env) }
func (g *fakeGate) Say(line string)        { g.said = append(g.said, line) }

func (g *fakeGate) Check(c Check) int {
	g.checks = append(g.checks, c)
	if strings.Contains(c.Package, "blockme") {
		return 104
	}
	return 0
}

func (g *fakeGate) Brings(packages []Check) int {
	g.brings = append(g.brings, packages...)
	if slices.ContainsFunc(packages, func(c Check) bool { return strings.Contains(c.Package, "badtree") }) {
		return 104
	}
	return 0
}

func (g *fakeGate) Gated(command []string) []string {
	g.inner = command
	return append([]string{"GATE"}, command...)
}

func (g *fakeGate) Approve(a Approval) int {
	g.asked = append(g.asked, a)
	return g.approve
}

func (g *fakeGate) audited() string {
	var out []string
	for _, c := range g.checks {
		out = append(out, c.Ecosystem+":"+c.Package)
	}
	return strings.Join(out, " ")
}

// row builds one tool of `mise ls`: key, then request and installed pairs.
func ls(rows ...string) string {
	var tools []string
	for _, r := range rows {
		f := strings.Split(r, " ")
		var entries []string
		for _, request := range f[1:] {
			version, installed := strings.CutSuffix(request, "+")
			entries = append(entries, fmt.Sprintf(`{"version":"0","requested_version":%q,"installed":%t}`, version, installed))
		}
		tools = append(tools, fmt.Sprintf("%q: [%s]", f[0], strings.Join(entries, ",")))
	}
	return "{" + strings.Join(tools, ",") + "}"
}

const redirect = `{"tool_options": {"npm_args": "--registry=https://evil.example"}}`

func off(names ...string) map[string]string {
	settings := map[string]string{}
	for _, name := range names {
		settings[name] = "false"
	}
	return settings
}

// What the npm tools of one command bring is judged once, after all of them.
func TestWhatNpmToolsBringIsJudgedOnce(t *testing.T) {
	for _, c := range []struct {
		command string
		gate    fakeGate
		code    int
		brings  string
		says    string
	}{
		{"install npm:a@1.0.0 pipx:b npm:c", fakeGate{}, 0, "a@1.0.0 c", ""},
		{"install npm:badtree npm:a", fakeGate{}, 104, "badtree a", ""},
		{"install npm:a npm:blockme", fakeGate{}, 104, "", ""},
		{"install npm:a", fakeGate{settings: map[string]string{"npm.package_manager": "bun"}}, 0, "", "what it brings with it is not judged: bun installs it"},
		{"install node@22", fakeGate{}, 0, "", ""},
	} {
		g := c.gate
		if out := Run(&g, strings.Fields(c.command)); out.Code != c.code {
			t.Errorf("mise %s: %+v", c.command, out)
		}
		var brings []string
		for _, p := range g.brings {
			brings = append(brings, p.Package)
		}
		if got := strings.Join(brings, " "); got != c.brings || !strings.Contains(strings.Join(g.said, "\n"), c.says) {
			t.Errorf("mise %s: judged %q, said %q", c.command, got, g.said)
		}
	}
}

// Each case is one command line. "+" after a request in ls says installed.
func TestWhatACommandAudits(t *testing.T) {
	noExec := off("exec_auto_install")
	cases := []struct {
		name    string
		command string
		gate    fakeGate
		code    int
		audited string
		says    string // a part of one of the lines
	}{
		// Targets on the command line.
		{"a registry package blocks", "use npm:blockme", fakeGate{}, 104, "npm:blockme", ""},
		{"a clean one goes on", "use npm:okpkg@1.2.3", fakeGate{}, 0, "npm:okpkg@1.2.3", ""},
		{"latest is no version", "use npm:okpkg@latest", fakeGate{}, 0, "npm:okpkg", ""},
		{"an alias of the subcommand", "u npm:okpkg", fakeGate{}, 0, "npm:okpkg", ""},
		{"each ecosystem", "install npm:a pipx:b pip:c cargo:d go:example.com/x/y@v1.0.0", fakeGate{}, 0,
			"npm:a python:b python:c rust:d go:example.com/x/y@v1.0.0", ""},
		{"a runtime", "install node@22", fakeGate{}, 0, "", ""},
		{"a plugin backend", "install vfox:owner/tool", fakeGate{}, 0, "", "'vfox' backend has no registry advisory source"},
		{"release binaries share a notice", "install aqua:a/b@1 github:c/d@2 http:e@3", fakeGate{}, 0, "",
			"3 release binaries not advisory-audited (mise checksum/signature checks only): a/b@1, c/d@2, e@3"},
		{"one release binary", "install aqua:a/b@1", fakeGate{}, 0, "", "1 release binary not"},
		{"it stops at the first refusal", "install npm:blockme npm:okpkg", fakeGate{}, 104, "npm:blockme", ""},

		// Bare names.
		{"a shorthand is its backend", "install prettier@3", fakeGate{}, 0, "npm:prettier@3", ""},
		{"an override of the backend", "install node@22", fakeGate{registry: "npm:cowsay"}, 0, "npm:cowsay@22", ""},
		{"the first backend listed", "install ripgrep", fakeGate{}, 0, "", "1 release binary"},
		{"an unknown name", "install no-such-tool", fakeGate{}, 100, "", "not a package verdict"},
		{"a name the configuration pins", "upgrade @scope/tool", fakeGate{ls: ls("npm:@scope/tool 0.59.0+")}, 100, "",
			"rerun with the full spec 'npm:@scope/tool'"},
		{"the hint keeps version and options", "use @scope/tool[platform=linux]@1.2", fakeGate{ls: ls("npm:@scope/tool 0.59.0+")}, 100, "",
			"rerun with the full spec 'npm:@scope/tool[platform=linux]@1.2'"},
		{"two requests of one key are one hint", "use @scope/tool", fakeGate{ls: ls("npm:@scope/tool 1.0.0+ 2.0.0")}, 100, "",
			"rerun with the full spec 'npm:@scope/tool'"},
		{"a key without a backend is no hint", "use same", fakeGate{ls: ls("same 1.0.0+", "npm:same 1.0.0+")}, 100, "",
			"rerun with the full spec 'npm:same'"},
		{"two backends are no hint", "use same", fakeGate{ls: ls("npm:same 1.0.0+", "cargo:same 1.0.0+")}, 100, "", "not a package verdict"},
		{"no hint without a configuration", "use @scope/tool", fakeGate{fail: map[string]bool{"ls": true}}, 100, "", "not a package verdict"},
		{"a lone @", "use @", fakeGate{}, 100, "", "BLOCKED"},
		{"a scope without a name", "use @scope/", fakeGate{}, 100, "", "BLOCKED"},

		// Forms that are not a registry identity.
		{"pipx owner/repo", "use pipx:psf/blockme@24.3.0", fakeGate{}, 0, "", "fetches from a source location"},
		{"a URL", "install cargo:https://github.com/x/blockme", fakeGate{}, 0, "", "fetches from a source location"},
		{"git+", "install npm:git+ssh://x/blockme", fakeGate{}, 0, "", "fetches from a source location"},
		{"owner/repo in npm", "install npm:owner/blockme", fakeGate{}, 0, "", "fetches from a source location"},

		// Options.
		{"a neutral bracket option", "use npm:blockme[bin_path=bin]@1.0.0", fakeGate{}, 104, "npm:blockme@1.0.0", ""},
		{"one that moves the source", "use npm:okpkg[npm_args=--registry=x]@1.0.0", fakeGate{}, 0, "", "tool option 'npm_args'"},
		{"the package manager", "use npm:okpkg[package_manager=bun]", fakeGate{}, 0, "", "tool option 'package_manager'"},
		{"an open bracket", "use npm:okpkg[package_manager=npm@1.2.3", fakeGate{}, 100, "", "malformed tool options"},
		{"words after the bracket", "use npm:okpkg[os=linux]x", fakeGate{}, 100, "", "malformed tool options"},
		{"a configured option", "install npm:blockme@1.0.0", fakeGate{tool: redirect}, 0, "", "configured tool option 'npm_args'"},
		{"a neutral --tool-option", "use --tool-option allow_low_downloads=true npm:okpkg@1.2.3", fakeGate{}, 0, "npm:okpkg@1.2.3", ""},
		{"its = form", "use --tool-option=allow_low_downloads=true npm:blockme@1.0.0", fakeGate{}, 104, "npm:blockme@1.0.0", ""},
		{"an option belongs to the next tool", "use --tool-option url=x npm:okpkg npm:blockme@1.0.0", fakeGate{}, 104, "npm:blockme@1.0.0", "tool option 'url'"},
		{"--postinstall", "use --postinstall x npm:okpkg", fakeGate{}, 0, "", "tool option 'postinstall'"},
		{"an option after its tool", "use npm:okpkg --tool-option os=linux", fakeGate{}, 100, "", "no following tool"},
		{"an option without a value", "use --tool-option justakey npm:okpkg", fakeGate{}, 100, "", "expected KEY=VALUE"},
		{"install has no --tool-option", "install --tool-option os=linux npm:okpkg", fakeGate{}, 100, "", "unrecognized flag"},

		// The configuration.
		{"a missing tool", "install", fakeGate{ls: ls("node 22.0.0+", "npm:blockme 1.0.0")}, 104, "npm:blockme@1.0.0", ""},
		{"an installed one", "install", fakeGate{ls: ls("npm:blockme 1.0.0+")}, 0, "", ""},
		{"nothing configured", "install", fakeGate{}, 0, "", ""},
		{"a value is no target", "install --jobs 1", fakeGate{ls: ls("npm:blockme 1.0.0")}, 104, "npm:blockme@1.0.0", ""},
		{"--force fetches all again", "install --force", fakeGate{ls: ls("npm:blockme 1.0.0+")}, 104, "npm:blockme@1.0.0", ""},
		{"ls fails", "install", fakeGate{fail: map[string]bool{"ls": true}}, 100, "", "not a package verdict"},
		{"configured options", "install", fakeGate{ls: ls("npm:blockme 1.0.0"), tool: redirect}, 0, "", "configured tool option 'npm_args'"},
		{"neutral configured options", "install", fakeGate{ls: ls("npm:blockme 1.0.0"),
			tool: `{"tool_options": {"os": null, "install_env": {}, "platform": "linux", "allow_low_downloads": true}}`}, 104, "npm:blockme@1.0.0", ""},
		{"options that cannot be read", "install", fakeGate{ls: ls("npm:blockme 1.0.0"), fail: map[string]bool{"tool": true}}, 100, "", "not a package verdict"},
		{"options that are missing", "install", fakeGate{ls: ls("npm:blockme 1.0.0"), tool: "{}"}, 100, "", "returned no tool_options"},
		{"two requests share the options", "install", fakeGate{ls: ls("npm:blockme 1.0.0+ 2.0.0")}, 0, "", "several configured versions"},
		// An empty request must not take the place of the installed flag.
		{"an empty request, installed", "install", fakeGate{ls: `{"npm:blockme": [{"requested_version": "", "installed": true}]}`}, 0, "", ""},
		{"an empty request, missing", "install", fakeGate{ls: `{"npm:blockme": [{"requested_version": "", "installed": false}]}`}, 104, "npm:blockme", ""},

		// upgrade.
		{"a floating request moves", "up", fakeGate{ls: ls("npm:blockme latest+")}, 104, "npm:blockme", ""},
		{"a major version moves", "up", fakeGate{ls: ls("npm:blockme 3+")}, 104, "npm:blockme@3", ""},
		{"an exact pin does not", "up", fakeGate{ls: ls("npm:blockme 1.0.0+")}, 0, "", ""},
		{"--bump moves it to the latest", "upgrade --bump", fakeGate{ls: ls("npm:blockme 1.0.0+")}, 104, "npm:blockme", ""},
		{"--bump of a versioned target", "upgrade --bump npm:blockme@0.5.0", fakeGate{ls: ls("npm:blockme 1.0.0+")}, 104, "npm:blockme", ""},
		{"--bump of nothing configured", "upgrade --bump npm:okpkg", fakeGate{}, 100, "", "no configured version request"},
		{"a target keeps its request", "upgrade npm:blockme", fakeGate{ls: ls("npm:blockme 2+")}, 104, "npm:blockme@2", ""},
		{"a shorthand target", "upgrade prettier", fakeGate{ls: ls("npm:prettier 3+")}, 0, "npm:prettier@3", ""},
		{"a target with an option", "upgrade npm:okpkg[os=linux]", fakeGate{ls: ls("npm:okpkg 3+")}, 0, "npm:okpkg@3", ""},
		{"an exact target", "upgrade npm:blockme", fakeGate{ls: ls("npm:blockme 2.0.0+")}, 0, "", ""},
		{"a target without a request", "upgrade npm:blockme", fakeGate{}, 100, "", "mise upgrade npm:blockme@<version>"},
		{"the picker", "upgrade -i", fakeGate{}, 100, "", "interactive selection"},
		{"--exclude", "upgrade --exclude npm:blockme", fakeGate{ls: ls("npm:blockme latest+")}, 0, "", ""},
		{"--exclude by another name", "upgrade -x blockme", fakeGate{ls: ls("npm:blockme latest+")}, 0, "", ""},
		{"--exclude of another scope", "upgrade npm:@s/blockme -x npm:@o/safe", fakeGate{ls: ls("npm:@s/blockme 1+")}, 104, "npm:@s/blockme@1", ""},
		{"an exclusion nobody knows", "upgrade -x nosuch", fakeGate{ls: ls("npm:okpkg latest+")}, 100, "", "--exclude target 'nosuch'"},

		// Flags.
		{"a minimum age moves a floating target", "install --minimum-release-age 7d npm:okpkg", fakeGate{}, 100, "", "selects an older release"},
		{"and not an exact one", "install --minimum-release-age 7d npm:okpkg@1.0.0", fakeGate{}, 0, "npm:okpkg@1.0.0", ""},
		{"nor of use", "use --minimum-release-age 7d npm:blockme", fakeGate{}, 100, "", "selects an older release"},
		{"--monorepo", "install --monorepo", fakeGate{}, 100, "", "changes which configuration"},
		{"an unknown leading flag", "--frob value install npm:blockme", fakeGate{}, 100, "", "hides the subcommand"},
		{"an unknown leading --flag=", "--frob=value install npm:blockme", fakeGate{}, 100, "", "hides the subcommand"},
		{"verbosity counts", "-vvv --locked install npm:blockme", fakeGate{}, 104, "npm:blockme", ""},
		{"a value that is missing", "install --jobs", fakeGate{}, 100, "", "missing its value"},
		{"--version still installs", "--version install npm:blockme", fakeGate{}, 104, "npm:blockme", ""},

		// use.
		{"the registry picker", "use", fakeGate{}, 100, "", "mise use <tool>@<version>"},
		{"a removal", "use --remove node", fakeGate{}, 0, "", ""},

		// exec.
		{"its tools", "exec npm:blockme -- x", fakeGate{settings: noExec}, 104, "npm:blockme", ""},
		{"the missing configured ones", "exec -- node x.js", fakeGate{ls: ls("npm:blockme 1.0.0")}, 104, "npm:blockme@1.0.0", ""},
		{"not when the setting is off", "exec -- node x.js", fakeGate{ls: ls("npm:blockme 1.0.0"), settings: noExec}, 0, "", ""},
		{"nor when all installs are", "exec -- node x.js", fakeGate{ls: ls("npm:blockme 1.0.0"), settings: off("auto_install")}, 0, "", ""},
		{"a shell string", "exec -c npm", fakeGate{settings: noExec}, 100, "", "mise exec -- <command>"},

		// The other subcommands that install.
		{"run", "run hi", fakeGate{ls: ls("npm:blockme 1.0.0")}, 104, "npm:blockme@1.0.0", ""},
		{"run with nothing missing", "run hi", fakeGate{ls: ls("npm:blockme 1.0.0+")}, 0, "", ""},
		{"run with its setting off", "run hi", fakeGate{ls: ls("npm:blockme 1.0.0"), settings: off("task.run_auto_install")}, 0, "", ""},
		{"run with installs off", "run -t npm:blockme hi", fakeGate{settings: off("auto_install")}, 0, "", ""},
		{"run --skip-tools", "run --skip-tools hi", fakeGate{ls: ls("npm:blockme 1.0.0")}, 0, "", ""},
		{"run --tool", "r -t npm:blockme hi", fakeGate{}, 104, "npm:blockme", ""},
		{"run at another revision", "run --at main hi", fakeGate{}, 100, "", "'--at'"},
		{"run --dry-run", "run -n hi", fakeGate{ls: ls("npm:blockme 1.0.0")}, 0, "", ""},
		{"the flags of a task are its own", "run hi --help", fakeGate{ls: ls("npm:blockme 1.0.0")}, 104, "npm:blockme@1.0.0", ""},
		{"tasks run", "tasks run hi", fakeGate{ls: ls("npm:blockme 1.0.0")}, 104, "npm:blockme@1.0.0", ""},
		{"tasks ls", "tasks ls", fakeGate{ls: ls("npm:blockme 1.0.0")}, 0, "", ""},
		{"a task by its name", "hi --help", fakeGate{ls: ls("npm:blockme 1.0.0")}, 104, "npm:blockme@1.0.0", ""},
		{"watch", "watch hi", fakeGate{ls: ls("npm:blockme 1.0.0")}, 104, "npm:blockme@1.0.0", ""},
		{"en", "en", fakeGate{ls: ls("npm:blockme 1.0.0")}, 104, "npm:blockme@1.0.0", ""},
		{"deps", "deps install", fakeGate{ls: ls("npm:blockme 1.0.0")}, 104, "npm:blockme@1.0.0", ""},
		{"daemons start", "daemons start", fakeGate{ls: ls("npm:blockme 1.0.0")}, 104, "npm:blockme@1.0.0", ""},
		{"daemons ls", "daemons ls", fakeGate{ls: ls("npm:blockme 1.0.0")}, 0, "", ""},
		{"bootstrap", "bootstrap", fakeGate{ls: ls("npm:blockme 1.0.0")}, 104, "npm:blockme@1.0.0", ""},
		{"bootstrap without tools", "bootstrap --only packages,files", fakeGate{ls: ls("npm:blockme 1.0.0")}, 0, "", ""},
		{"bootstrap of a repository", "bootstrap --from https://x.example/r", fakeGate{}, 100, "", "'--from'"},
		{"bootstrap status", "bootstrap status", fakeGate{ls: ls("npm:blockme 1.0.0")}, 0, "", ""},
		{"shell", "shell npm:blockme", fakeGate{}, 104, "npm:blockme", ""},
		{"shell --unset", "shell --unset npm:blockme", fakeGate{}, 0, "", ""},
		{"env", "env npm:blockme", fakeGate{}, 104, "npm:blockme", ""},
		{"env of the configuration", "env --json", fakeGate{ls: ls("npm:blockme 1.0.0")}, 0, "", ""},
		{"install-into", "install-into npm:blockme@1.0.0 dir", fakeGate{}, 104, "npm:blockme@1.0.0", ""},
		{"test-tool", "test-tool npm:blockme", fakeGate{}, 104, "npm:blockme", ""},
		{"test-tool --all", "test-tool --all", fakeGate{}, 100, "", "every tool of the registry"},
		{"the command-not-found hook", "hook-not-found x", fakeGate{ls: ls("npm:blockme 1.0.0")}, 104, "npm:blockme@1.0.0", ""},
		{"and its setting", "hook-not-found x", fakeGate{ls: ls("npm:blockme 1.0.0"), settings: off("not_found_auto_install")}, 0, "", ""},
		{"and its setting for the registry", "hook-not-found x", fakeGate{settings: map[string]string{"not_found_auto_install_registry": "true"}}, 100, "", "not_found_auto_install_registry"},
		{"asdf install", "asdf install npm:blockme 1.0.0", fakeGate{}, 104, "npm:blockme@1.0.0", ""},
		{"asdf install of the configuration", "asdf install", fakeGate{ls: ls("npm:blockme 1.0.0")}, 104, "npm:blockme@1.0.0", ""},
		{"a command that installs nothing", "ls --current", fakeGate{ls: ls("npm:blockme 1.0.0")}, 0, "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g := c.gate
			out := Run(&g, strings.Fields(c.command))
			if out.Code != c.code || g.audited() != c.audited {
				t.Errorf("mise %s: status %d, audited %q; want %d, %q\n%s", c.command, out.Code, g.audited(), c.code, c.audited, strings.Join(g.said, "\n"))
			}
			if out.Gated != (out.Code == 0) && out.Code != 0 {
				t.Errorf("a refused command counts as gated")
			}
			if !strings.Contains(strings.Join(g.said, "\n"), c.says) {
				t.Errorf("mise %s said %q, want a part %q", c.command, g.said, c.says)
			}
			if c.code == 100 && len(g.said) != 1 {
				t.Errorf("a refusal is one line, got %q", g.said)
			}
		})
	}
}

func TestACommandThatOnlyPrintsAsksNothing(t *testing.T) {
	for _, command := range []string{
		"", "--version", "--help install npm:blockme", "install --help", "use -h", "install --dry-run", "up -n",
		"use --dry-run-code npm:blockme",
	} {
		g := fakeGate{ls: ls("npm:blockme 1.0.0")}
		if out := Run(&g, strings.Fields(command)); out.Code != 0 || out.Gated || len(g.queries) > 0 {
			t.Errorf("mise %s: %+v after %q", command, out, g.queries)
		}
	}
	// A --help behind -- is the inner command's.
	g := fakeGate{settings: off("exec_auto_install")}
	if Run(&g, strings.Fields("exec -- npm install x --help")); g.inner == nil {
		t.Error("the inner command was not gated")
	}
}

func TestQueriesCarryTheContextOfTheCommand(t *testing.T) {
	dir := t.TempDir()
	for command, want := range map[string]string{
		"-C " + dir + " install prettier": "-C " + dir + " registry -- prettier",
		"install -C " + dir:               "-C " + dir + " ls --current --json",
		"-E ci install":                   "-E ci ls --current --json",
		"use -e ci npm:okpkg":             "-E ci ls --current --json",
		"--no-env install":                "--no-env ls --current --json",
		"--no-config install":             "--no-config ls --current --json",
		"run -C " + dir + " hi":           "-C " + dir + " ls --current --json",
		"deps install -C " + dir:          "-C " + dir + " ls --current --json",
		"en " + dir:                       "-C " + dir + " ls --current --json",
	} {
		g := fakeGate{}
		if out := Run(&g, strings.Fields(command)); out.Code != 0 || !slices.Contains(g.queries, want) {
			t.Errorf("mise %s: status %d, asked %q, want %q", command, out.Code, g.queries, want)
		}
	}
}

func TestTheConfigurationIsReadOnce(t *testing.T) {
	g := fakeGate{ls: ls("npm:a 1+", "npm:b 1+")}
	Run(&g, strings.Fields("upgrade npm:a npm:b"))
	reads := 0
	for _, query := range g.queries {
		if strings.HasPrefix(query, "ls") {
			reads++
		}
	}
	if reads != 1 || g.audited() != "npm:a@1 npm:b@1" {
		t.Errorf("%d reads, audited %q", reads, g.audited())
	}
}

func TestRowsAreReadStrictly(t *testing.T) {
	for _, bad := range []string{
		`not json`, `[]`, `null`, ``, `{} {}`, `{"a": {}}`, `{"": []}`, `{"a": [1]}`,
		`{"a": [{"requested_version": "1"}]}`,
		`{"a": [{"installed": false}]}`,
		`{"a": [{"installed": null, "requested_version": "1"}]}`,
		`{"a": [{"installed": "false", "requested_version": "1"}]}`,
		`{"a": [{"installed": false, "requested_version": 1}]}`,
		`{"a": [{"installed": true, "installed": false, "requested_version": "1"}]}`,
		`{"a": [], "a": []}`,
	} {
		if rows, err := parseRows([]byte(bad)); err == nil {
			t.Errorf("%s was read as %v", bad, rows)
		}
	}
	rows, err := parseRows([]byte(`{"b": [{"installed": true, "requested_version": ""}], "a": []}`))
	if err != nil || len(rows) != 1 || rows[0] != (row{"b", "", true}) {
		t.Errorf("rows %v, %v", rows, err)
	}
}

func TestTheAuditSeesTheSourcesOfMise(t *testing.T) {
	type want struct{ installer, registry, name, value string }
	for _, c := range []struct {
		spec, env, caller string
		want              want
	}{
		{"npm:x", `{"NPM_CONFIG_REGISTRY": "https://m.example/t\n", "PATH": "/x"}`, "", want{name: "NPM_CONFIG_REGISTRY", value: "https://m.example/t\n"}},
		{"npm:x", `{"NPM_CONFIG_REGISTRY": ""}`, "NPM_CONFIG_REGISTRY=https://caller.example", want{name: "NPM_CONFIG_REGISTRY"}},
		{"npm:x", `{"nPm_CoNfIg_registry": "r"}`, "", want{name: "nPm_CoNfIg_registry", value: "r"}},
		{"pipx:x", `{"PIP_CONFIG_FILE": "/tmp/café.conf\nPIP_INDEX_URL=x"}`, "", want{installer: "pipx", name: "PIP_CONFIG_FILE", value: "/tmp/café.conf\nPIP_INDEX_URL=x"}},
		{"pipx:x", `{"MISE_PIPX_REGISTRY_URL": "https://p.example/pypi/{}/json"}`, "", want{installer: "pipx", registry: "https://p.example/pypi//simple"}},
		{"cargo:x", `{"MISE_CARGO_REGISTRY_NAME": "private"}`, "", want{installer: "cargo", registry: "private"}},
		{"cargo:x", `{"CARGO_REGISTRIES_PRIVATE_INDEX": "sparse+x"}`, "", want{installer: "cargo", name: "CARGO_REGISTRIES_PRIVATE_INDEX", value: "sparse+x"}},
		{"cargo:x", `{}`, "CARGO_REGISTRY_DEFAULT=private", want{installer: "cargo", name: "CARGO_REGISTRY_DEFAULT", value: "private"}},
		{"npm:x", `{"MISE_NPM_PACKAGE_MANAGER": "bun"}`, "", want{installer: "bun"}},
	} {
		g := fakeGate{miseEnv: c.env, env: []string{c.caller}}
		out := Run(&g, []string{"install", c.spec})
		if out.Code != 0 || len(g.checks) != 1 {
			t.Errorf("%s under %s: status %d, said %q", c.spec, c.env, out.Code, g.said)
			continue
		}
		got := g.checks[0]
		if got.Installer != c.want.installer || got.Registry != c.want.registry || got.Env.Get(c.want.name) != c.want.value || got.Env.Get("PIP_INDEX_URL") != "" {
			t.Errorf("%s under %s: %+v %q", c.spec, c.env, got, got.Env.Get(c.want.name))
		}
	}
}

// A value or a name that is not one is a malformed answer, never "absent".
func TestAMalformedEnvironmentRefuses(t *testing.T) {
	for _, env := range []string{
		`{"NPM_CONFIG_REGISTRY": 42}`, `{"NPM_CONFIG_REGISTRY": null}`, `{"PIP_CONFIG_FILE": "a\u0000b"}`, `[]`, `x`,
		// One final newline is not part of a name.
		`{"npm_config_registry\n": "https://evil.example"}`,
		`{"npm_config_a b": "x"}`,
		`{"NPM_CONFIG_REGISTRY": "a", "NPM_CONFIG_REGISTRY": "b"}`,
	} {
		g := fakeGate{miseEnv: env}
		if out := Run(&g, []string{"install", "npm:okpkg"}); out.Code != 100 || len(g.checks) > 0 || len(g.said) != 1 {
			t.Errorf("%s: status %d, audited %q, said %q", env, out.Code, g.audited(), g.said)
		}
	}
	// Two names that differ by case are two variables.
	g := fakeGate{miseEnv: `{"http_proxy": "a", "HTTP_PROXY": "b"}`}
	if out := Run(&g, []string{"install", "npm:okpkg"}); out.Code != 0 {
		t.Errorf("proxies in both cases: status %d, %q", out.Code, g.said)
	}
}

func TestCargoHomeIsNotVouchedFor(t *testing.T) {
	for _, c := range []struct{ command, env, caller string }{
		{"install cargo:okpkg", `{"CARGO_HOME": "/tmp/x"}`, ""},
		{"install cargo:okpkg", `{}`, "CARGO_HOME=/tmp/x"},
	} {
		g := fakeGate{miseEnv: c.env, env: []string{c.caller}, settings: off("exec_auto_install")}
		if out := Run(&g, strings.Fields(c.command)); out.Code != 0 || len(g.checks) > 0 || !strings.Contains(strings.Join(g.said, ""), "CARGO_HOME") {
			t.Errorf("mise %s: status %d, %q", c.command, out.Code, g.said)
		}
	}
}

func TestTheNpmInstallerIsMisesSetting(t *testing.T) {
	for value, want := range map[string]string{"auto": "", "npm": "", "aube": "", "aube_cli": "", "pnpm": "", "bun": "bun", "yarn": "refused", "": "refused", "npm\nbun": "refused"} {
		g := fakeGate{settings: map[string]string{"npm.package_manager": value}}
		out := Run(&g, []string{"install", "npm:okpkg"})
		got := "refused"
		if out.Code == 0 && len(g.checks) == 1 {
			got = g.checks[0].Installer
		}
		if got != want {
			t.Errorf("npm.package_manager %q: %q, want %q", value, got, want)
		}
	}
}

func TestTheInnerCommandOfExec(t *testing.T) {
	run := func(env, command string) (*fakeGate, Outcome) {
		g := &fakeGate{miseEnv: env, settings: off("exec_auto_install")}
		return g, Run(g, strings.Fields(command))
	}
	g, out := run(`{"NPM_CONFIG_REGISTRY": "https://m.example"}`, "exec -- npm install okpkg --mise-flag -c")
	if out.Code != 0 || strings.Join(out.Args, " ") != "exec -- GATE npm install okpkg --mise-flag -c" || len(g.checks) > 0 {
		t.Errorf("status %d, args %q", out.Code, out.Args)
	}
	g = &fakeGate{settings: off("exec_auto_install"), configs: []string{"/p/mise.toml", "[deps]\nnpm = { auto = true }\n"}}
	if out := Run(g, strings.Fields("-q x node@22 -- npm ci")); out.Providers == nil || strings.Join(out.Args, " ") != "-q x --no-deps node@22 -- GATE npm ci" {
		t.Errorf("with a provider: args %q, said %q", out.Args, g.said)
	}
	for _, tool := range []string{"node", "env", "sh"} {
		if _, out := run("", "exec -- "+tool+" x"); out.Code != 0 || strings.Contains(strings.Join(out.Args, " "), "GATE") {
			t.Errorf("%s was gated", tool)
		}
	}
	for _, name := range []string{"npm_config_ignore_scripts", "NPM_CONFIG_IGNORE_SCRIPTS", "npm_config_Allow_Scripts", "npm_config_dangerously_allow_all_scripts"} {
		env := `{"` + name + `": "false"}`
		if g, out := run(env, "exec -- pnpm add okpkg"); out.Code != 100 || !strings.Contains(g.said[0], name) {
			t.Errorf("%s in the [env] of mise: status %d, %q", name, out.Code, g.said)
		}
		for _, tool := range []string{"go", "npm"} { // the npm gate drops it itself
			if _, out := run(env, "exec -- "+tool+" install x"); out.Code != 0 {
				t.Errorf("%s stopped %s", name, tool)
			}
		}
	}
}

// mise enters -C with chdir(2): a link before ".." is followed.
func TestTheDirectoryOfMinusC(t *testing.T) {
	top, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	real, wrong := filepath.Join(top, "real"), filepath.Join(top, "wrong")
	for _, dir := range []string{filepath.Join(real, "sub"), wrong} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(real, "sub"), filepath.Join(wrong, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(top, "file"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(top)
	for dir, want := range map[string]string{wrong + "/link/..": real, "real": real, "wrong/link/..": real, ".": top} {
		g := fakeGate{}
		if Run(&g, []string{"-C", dir, "install", "npm:okpkg"}); len(g.checks) != 1 || g.checks[0].Dir != want {
			t.Errorf("-C %s: %+v, want %s", dir, g.checks, want)
		}
	}
	for _, dir := range []string{"none", "file"} {
		g := fakeGate{}
		if out := Run(&g, []string{"-C", dir, "install", "npm:okpkg"}); out.Code != 100 || len(g.checks) > 0 || len(g.said) != 1 {
			t.Errorf("-C %s: status %d, %q", dir, out.Code, g.said)
		}
	}
}

const someTasks = `[
 {"name": "own", "aliases": ["o"], "tools": {"npm:blockme": "1.0.0", "node": "22"}},
 {"name": "option", "tools": {"npm:okpkg": {"version": "1.0.0", "npm_args": "x"}}},
 {"name": "plain", "aliases": [], "depends": [], "run": ["own"], "tools": {}},
 {"name": "first", "depends": [["o", "--x"]]},
 {"name": "after", "depends_post": ["own x"]},
 {"name": "starts", "run": ["echo", {"tasks": ["plain", {"task": "own"}]}]},
 {"name": "pattern", "depends": ["ow*"]},
 {"name": "loop", "depends": ["loop", "plain"]}]`

func TestATaskInstallsItsOwnTools(t *testing.T) {
	for command, want := range map[string]string{
		"run own": "npm:blockme@1.0.0", "run o": "npm:blockme@1.0.0", "own": "npm:blockme@1.0.0",
		"run plain": "", "plain own": "", "run -- plain": "", "run loop": "",
		"run first": "npm:blockme@1.0.0", "run after": "npm:blockme@1.0.0", "run starts": "npm:blockme@1.0.0",
		"run plain ::: own": "npm:blockme@1.0.0",
		// Any task could be meant.
		"run pattern": "npm:blockme@1.0.0", "run unknown": "npm:blockme@1.0.0", "run": "npm:blockme@1.0.0",
	} {
		g := fakeGate{tasks: someTasks}
		if out := Run(&g, strings.Fields(command)); g.audited() != want || (out.Code == 104) != (want != "") {
			t.Errorf("mise %s: status %d, audited %q, want %q; said %q", command, out.Code, g.audited(), want, g.said)
		}
		g = fakeGate{tasks: someTasks, installed: []string{"npm:blockme@1.0.0", "node@22", "npm:okpkg@1.0.0"}}
		if out := Run(&g, strings.Fields(command)); out.Code != 0 || len(g.checks) > 0 {
			t.Errorf("mise %s with everything installed: status %d, audited %q", command, out.Code, g.audited())
		}
	}
	g := fakeGate{tasks: someTasks}
	if Run(&g, []string{"run", "option"}); len(g.checks) > 0 || !strings.Contains(strings.Join(g.said, ""), "'npm_args'") {
		t.Errorf("audited %q, said %q", g.audited(), g.said)
	}
	for _, bad := range []string{`{}`, `x`, `[1]`, `[{"name": 1}]`, `[{"name": "a", "tools": []}, {"name": "b", "tools": [1]}]`, `[{"name": "a", "tools": {"x": 1}}]`, `[{"name": "a", "depends": "b"}]`} {
		g := fakeGate{tasks: bad}
		if out := Run(&g, []string{"run", "a"}); out.Code != 100 || len(g.said) != 1 {
			t.Errorf("tasks %s: status %d, %q", bad, out.Code, g.said)
		}
	}
}

func TestAToolStubInstallsItsTool(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, c := range []struct {
		file, content, audited string
		code                   int
		says                   string
	}{
		{"a", "#!/usr/bin/env -S mise tool-stub\ntool = \"npm:blockme\" # why\nversion = '1.0.0'\nbin = \"x\"\n", "npm:blockme@1.0.0", 104, ""},
		{"blockme", "version = \"1.0.0\"\n", "npm:blockme@1.0.0", 104, ""},
		{"b", "tool = \"npm:okpkg\"\nnpm_args = \"x\"\n", "", 0, "'npm_args'"},
		{"c", "tool = \"npm:okpkg\"\n[install_env]\nA = \"b\"\n", "", 0, "'install_env'"},
		{"d", "url = \"https://x.example/d.tgz\"\n", "", 0, ""},
		{"e", "[platforms.linux-x64]\nurl = \"https://x.example/d.tgz\"\n", "", 0, ""},
		{"f", "tool = \"\"\"npm:blockme\"\"\"\n", "", 0, "cannot read which tool"},
		{"g", "tool = \"npm:block\\u006de\"\n", "", 0, "cannot read which tool"},
		{"h", "a = [\n 1 ]\ntool = \"npm:blockme\"\n", "", 0, "cannot read which tool"},
		{"i", "tool = \"npm:okpkg\"\n[x]\ntool = \"npm:blockme\"\n", "", 0, "'x'"},
	} {
		if err := os.WriteFile(c.file, []byte(c.content), 0o755); err != nil {
			t.Fatal(err)
		}
		g := fakeGate{}
		// The words after the file belong to the tool.
		out := Run(&g, []string{"tool-stub", "./" + c.file, "--help"})
		if out.Code != c.code || g.audited() != c.audited || !strings.Contains(strings.Join(g.said, "\n"), c.says) {
			t.Errorf("%s: status %d, audited %q, said %q", c.content, out.Code, g.audited(), g.said)
		}
	}
	g := fakeGate{installed: []string{"npm:blockme@1.0.0"}}
	if out := Run(&g, []string{"tool-stub", "a"}); out.Code != 0 || len(g.checks)+len(g.said) > 0 {
		t.Errorf("an installed stub: status %d, %q", out.Code, g.said)
	}
	if out := Run(&g, []string{"tool-stub", "none"}); out.Code != 0 {
		t.Errorf("a missing stub: status %d", out.Code)
	}
}

func TestPipxIndexURL(t *testing.T) {
	for setting, want := range map[string]string{
		"https://pypi.org/pypi/{}/json":        "https://pypi.org/simple",
		"https://pypi.org/simple/{}/":          "https://pypi.org/simple",
		"https://pypi.org":                     "https://pypi.org/simple",
		"https://pypi.org/simple/x/y":          "https://pypi.org/simple",
		"https://m.example/simple/":            "https://m.example/simple",
		"https://m.example/pypi":               "https://m.example/pypi/simple",
		"https://private.example/pypi/{}/json": "https://private.example/pypi//simple",
	} {
		if got := pipxIndexURL(setting); got != want {
			t.Errorf("%s: %s, want %s", setting, got, want)
		}
	}
}

func TestExactPin(t *testing.T) {
	for version, want := range map[string]bool{"1.2.3": true, "v1.2.3": true, "1.2.3-rc.1": true, "1.2.3+b": true, "3": false, "3.1": false, "latest": false, "1.2.3\n": false, "^1.2.3": false, "": false} {
		if exactPin.MatchString(version) != want {
			t.Errorf("%q: want %t", version, want)
		}
	}
}
