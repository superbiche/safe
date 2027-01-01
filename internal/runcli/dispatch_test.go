package runcli

import (
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/wrapper"
)

func TestManagerCheckSettingIsRunnerOnly(t *testing.T) {
	if p := Dispatch("safe-run", []string{"--manager-checks", "warn"}); p.Action != "manager-checks" || p.Startup != "defer" {
		t.Fatal(p)
	}
	for _, name := range []string{"npx", "bunx", "uvx"} {
		if p := Dispatch(name, []string{"--manager-checks", "warn"}); p.Action == "manager-checks" {
			t.Fatal(p)
		}
	}
	if p := Dispatch("safe-run", []string{"manager-checks", "warn"}); p.Action != "package" {
		t.Fatal(p)
	}
}

func TestRunnerTarget(t *testing.T) {
	for _, name := range wrapper.Tools {
		for _, c := range []struct {
			args []string
			want string
		}{
			{[]string{name, "--no-install"}, "gate"},
			{[]string{"--no-init", "--runner-name", "bunx", "--strict", "--", name}, "gate"},
			{[]string{"--no-install", name}, "package"},
			{[]string{"--no", "--", name}, "package"},
			{[]string{name + "@1.2.3"}, "package"},
			{[]string{strings.ToUpper(name)}, "package"},
			{[]string{"@scope/" + name}, "package"},
			{[]string{"--no-install", "./" + name}, "path"},
		} {
			if p := Dispatch("safe-run", c.args); p.Action != "package" || p.Target != c.want {
				t.Errorf("%q: got %+v, want %s", c.args, p, c.want)
			}
		}
	}
	for word, want := range map[string]string{
		".": "path", "..": "path", "npm/": "path", "tools/npm": "path", "/bin/npm": "path",
		"@bad//npm": "package", "npm\n": "package", "npm\xff": "package", "": "package",
		"status": "", "--help": "",
	} {
		if got := Dispatch("safe-run", []string{word}).Target; got != want {
			t.Errorf("%q: got %q, want %q", word, got, want)
		}
	}
}

func TestEntry(t *testing.T) {
	for _, c := range []struct {
		name string
		args []string
		want Plan
	}{
		{"safe-run", nil, Plan{Kind: "npm", Startup: "init", Action: "help"}},
		{"safe-run", []string{""}, Plan{Kind: "npm", Startup: "init", Action: "package", Target: "package"}},
		{"safe-run", []string{"--no-init", "--runner-name", "ignored", "--runner-name", "uvx", "--runner-name", "bunx", "status"}, Plan{Kind: "uv", Startup: "skip", Action: "package", Target: "package", Prefix: 7}},
		{"safe-run", []string{"--runner-name", "--no-init", "status"}, Plan{Kind: "npm", Startup: "init", Action: "status", Prefix: 2, Operation: "status"}},
		{"safe-run", []string{"--runner-name"}, Plan{Kind: "npm", Startup: "init", Action: "help", Prefix: 1}},
		{"safe-run", []string{"--runner-name", "pipx", "version"}, Plan{Kind: "npm", Startup: "init", Action: "version", Prefix: 2}},
		{"safe-run", []string{"--runner-name", "npx", "host-allow", "review"}, Plan{Kind: "npm", Startup: "init", Action: "package", Target: "package", Prefix: 2}},
		{"safe-run", []string{"--no-init", "private-registry"}, Plan{Kind: "npm", Startup: "skip", Action: "private-registry", Prefix: 1, Operation: "list"}},
		{"safe-pipx-run", []string{"--runner-name", "npx", "--no"}, Plan{Kind: "pipx", Startup: "init", Action: "unknown", Prefix: 2}},
		{"uvx-bunx-pipx", nil, Plan{Kind: "pipx", Startup: "init", Action: "missing"}},
		{"safe-bunx", []string{"--no", "--no-init"}, Plan{Kind: "bun", Startup: "init", Action: "unknown", Flags: 1}},
		{"safe-uvx", []string{"--strict", "--help", "pkg"}, Plan{Kind: "uv", Startup: "init", Action: "help", Flags: 1}},
		{"npx", []string{"--", "--version"}, Plan{Kind: "npm", Startup: "init", Action: "package", Target: "package", Flags: 1}},
		{"npx", []string{"-q", "--"}, Plan{Kind: "npm", Startup: "init", Action: "missing", Flags: 2}},
	} {
		if got := Dispatch(c.name, c.args); got != c.want {
			t.Errorf("%s %q: %+v, want %+v", c.name, c.args, got, c.want)
		}
	}
}

func TestCommands(t *testing.T) {
	for _, word := range strings.Fields("host-allow private-registry scripts-allow one-shot-project block audit status link unlink install help version") {
		init := "init"
		if word == "private-registry" || word == "one-shot-project" {
			init = "defer"
		}
		if got := Dispatch("safe-run", []string{word, "list"}); got.Action != word || got.Startup != init {
			t.Error(word, got)
		}
		if got := Dispatch("npx", []string{word, "--help"}); got.Action != "package" || got.Startup != "init" {
			t.Error(word, got)
		}
	}
	for _, sub := range strings.Fields("review export import follow follow-signer") {
		if p := Dispatch("safe-run", []string{"host-allow", sub}); p.Startup != "defer" {
			t.Error(sub, p)
		}
	}
}

func TestFlags(t *testing.T) {
	switches := strings.Fields("--strict -w --write -n --network -s --allow-secrets --node22 --node24 --py312 --py314 --proxy -y --yes --force -q --quiet --silent --no-install --no")
	for action, words := range map[string][]string{
		"package":     {"", "help", "version", "x\xff\n", "end"},
		"unknown":     strings.Fields("- -V -c=x --workspaces=x --include-workspace-root=x --no-install=1 --runner-name --no-init"),
		"unsupported": strings.Fields("--package --package=x -p -p= -c --call --call=x --workspace --workspace=foo --workspaces --include-workspace-root"),
		"help":        {"--help", "-h"}, "version": {"-v", "--version"},
	} {
		for _, word := range words {
			p := Dispatch("safe-run", append(switches, word, "--write", "--", "arg"))
			if p.Action != action || p.Flags != len(switches) {
				t.Errorf("%q: %+v, want %s", word, p, action)
			}
		}
	}
	for _, k := range []string{"pipx", "uvx"} {
		for _, w := range []string{"--no", "--no-install"} {
			if p := Dispatch(k, []string{w}); p.Action != "unknown" {
				t.Error(k, w, p)
			}
		}
	}
}

func TestRunnerOptions(t *testing.T) {
	for _, c := range []struct {
		args  []string
		flags int
		want  RunnerOptions
	}{
		{[]string{"-w", "-n", "-s", "-y", "--proxy", "--force", "--no", "pkg"}, 7,
			RunnerOptions{Write: true, Network: true, Secrets: true, Yes: true, Proxy: true, Force: true, NoInstall: true, Explicit: true}},
		{[]string{"--network", "--allow-secrets", "--proxy", "--strict", "--write", "--yes", "pkg", "--network", "--", "--"}, 6,
			RunnerOptions{Write: true, Secrets: true, Proxy: true, Yes: true, Explicit: true, Separator: 2}},
		{[]string{"--write", "--strict", "pkg", "--"}, 2, RunnerOptions{Explicit: true, Separator: 1}},
		{[]string{"--strict", "--network", "--node24", "--node22", "--py312", "--py314", "pkg"}, 6,
			RunnerOptions{Network: true, Node: "22", Python: "314", Explicit: true}},
		{[]string{"-q", "--quiet", "--silent", "--no-install", "--", "--help", "--", "--force"}, 5, RunnerOptions{NoInstall: true}},
		{[]string{"end", "", "\xff\n", "--force", "--", "--write"}, 0, RunnerOptions{Separator: 4}},
	} {
		for _, name := range []string{"safe-run", "npx", "bunx"} {
			p := Dispatch(name, c.args)
			if p.Action != "package" || p.Flags != c.flags || p.Runner != c.want {
				t.Errorf("%s %q: %+v, want %d flags and %+v", name, c.args, p, c.flags, c.want)
			}
		}
	}
}
