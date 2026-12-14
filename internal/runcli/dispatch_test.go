package runcli

import (
	"os"
	"strings"
	"testing"
)

func TestEntry(t *testing.T) {
	for _, c := range []struct {
		name string
		args []string
		want Plan
	}{
		{"safe-run", nil, Plan{"npm", "init", "help", 0, 0}},
		{"safe-run", []string{""}, Plan{"npm", "init", "package", 0, 0}},
		{"safe-run", []string{"--no-init", "--runner-name", "ignored", "--runner-name", "uvx", "--runner-name", "bunx", "status"}, Plan{"uv", "skip", "package", 7, 0}},
		{"safe-run", []string{"--runner-name", "--no-init", "status"}, Plan{"npm", "init", "status", 2, 0}},
		{"safe-run", []string{"--runner-name"}, Plan{"npm", "init", "help", 1, 0}},
		{"safe-run", []string{"--runner-name", "pipx", "version"}, Plan{"npm", "init", "version", 2, 0}},
		{"safe-run", []string{"--runner-name", "npx", "host-allow", "review"}, Plan{"npm", "init", "package", 2, 0}},
		{"safe-run", []string{"--no-init", "private-registry"}, Plan{"npm", "skip", "private-registry", 1, 0}},
		{"safe-pipx-run", []string{"--runner-name", "npx", "--no"}, Plan{"pipx", "init", "unknown", 2, 0}},
		{"uvx-bunx-pipx", nil, Plan{"pipx", "init", "missing", 0, 0}},
		{"safe-bunx", []string{"--no", "--no-init"}, Plan{"bun", "init", "unknown", 0, 1}},
		{"safe-uvx", []string{"--strict", "--help", "pkg"}, Plan{"uv", "init", "help", 0, 1}},
		{"npx", []string{"--", "--version"}, Plan{"npm", "init", "package", 0, 1}},
		{"npx", []string{"-q", "--"}, Plan{"npm", "init", "missing", 0, 2}},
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

func TestHelp(t *testing.T) {
	b, err := os.ReadFile("../../bin/safe-run")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(Help, "\n") || !strings.Contains(string(b), "standalone_usage() {\n  cat <<'EOF'\n"+Help+"EOF\n}") {
		t.Fatal("run scripts/render-run-help to refresh the standalone usage")
	}
}
