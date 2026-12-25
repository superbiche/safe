package misegate

import (
	"strings"
	"testing"
)

const automatic = "[deps]\nnpm = { auto = true }\n"

func TestTheProvidersOfDeps(t *testing.T) {
	root := []string{"/p/mise.toml", automatic}
	manual := []string{"/p/mise.toml", "[deps]\nnpm = {}\n"}
	monorepo := append([]string{"/p/a/mise.toml", "[deps]\nuv = { auto = true }\n"}, manual...)
	const tasks = `[{"name": "//:up", "depends": ["//a:t"], "config_sources": ["/p/mise.toml"]},
		{"name": "//a:t", "config_sources": ["/p/a/mise.toml"]}, {"name": "//:alone", "config_sources": ["/p/mise.toml"]}]`
	for _, c := range []struct {
		command     string
		configs     []string
		tasks       string
		first, args string
		whole       bool // the command itself runs with the wrappers first
	}{
		{command: "exec node@22 -- npm test", configs: root, first: "exec node@22 -- /usr/bin/true", args: "exec --no-deps node@22 -- GATE npm test"},
		{command: "-q -C /tmp x -- true", configs: root, first: "-C /tmp -q exec -- /usr/bin/true", args: "-q -C /tmp x --no-deps -- true"},
		{command: "exec --no-deps -- true", configs: root},
		{command: "exec -- true --no-deps", configs: root, first: "exec -- /usr/bin/true", args: "exec --no-deps -- true --no-deps"},
		{command: "exec -- true", configs: manual},
		{command: "exec -- true"},
		{command: "run -t node@22 build --x", configs: root, first: "exec node@22 -- /usr/bin/true", args: "run --no-deps -t node@22 build --x"},
		{command: "run --no-deps build", configs: root},
		{command: "run --dry-run build", configs: root},
		{command: "run build --no-deps", configs: root, first: "exec -- /usr/bin/true", args: "run --no-deps build --no-deps"},
		{command: "-q build --x", configs: root, first: "-q exec -- /usr/bin/true", args: "-q run --no-deps build --x"},
		{command: "tasks run build", configs: root, first: "exec -- /usr/bin/true", args: "tasks run --no-deps build"},
		{command: "tasks ls", configs: root},
		{command: "watch build", configs: root, whole: true},
		{command: "en", configs: root, whole: true},
		{command: "bootstrap", configs: root, whole: true},
		{command: "bootstrap --skip task", configs: root},
		{command: "bootstrap status", configs: root},
		{command: "deps", configs: manual, whole: true},
		{command: "deps add npm:react", whole: true},
		{command: "deps --list", configs: root},
		{command: "deps install --explain npm", configs: root},
		{command: "deps -n", configs: root},
		{command: "install", configs: root},
		{command: "env", configs: root},
		{command: "ls", configs: root},
		// A task of another project runs that project's providers.
		{command: "run up", configs: monorepo, tasks: tasks, whole: true},
		{command: "run //a:t", configs: monorepo, tasks: tasks, whole: true},
		{command: "run alone", configs: monorepo, tasks: tasks},
	} {
		g := fakeGate{configs: c.configs, tasks: c.tasks}
		if c.tasks != "" {
			// mise loads the root alone.
			g.unlisted = "/p/a/mise.toml"
		}
		out := Run(&g, strings.Fields(c.command))
		if out.Code != 0 {
			t.Errorf("mise %s: status %d, %q", c.command, out.Code, g.said)
			continue
		}
		if whole := out.Providers != nil && out.Providers.First == nil; whole != c.whole {
			t.Errorf("mise %s: with the wrappers first %t, want %t", c.command, whole, c.whole)
			continue
		}
		first := ""
		if out.Providers != nil {
			first = strings.Join(out.Providers.First, " ")
		}
		if first != c.first {
			t.Errorf("mise %s: first %q, want %q", c.command, first, c.first)
		}
		want := c.args
		if want == "" {
			want = c.command
		}
		if got := strings.Join(out.Args, " "); out.Args != nil && got != want {
			t.Errorf("mise %s runs as %q, want %q", c.command, got, want)
		}
	}
	g := fakeGate{fail: map[string]bool{"config": true}}
	if out := Run(&g, []string{"deps"}); out.Code != 100 || len(g.said) != 1 {
		t.Errorf("unreadable [deps]: status %d, %q", out.Code, g.said)
	}
}

func TestAnAutomaticProvider(t *testing.T) {
	for table, want := range map[string]bool{
		"[npm]\nauto = true\n": true, "[npm]\nauto=true": true, `npm = { run = "x", "auto" = true }`: true,
		"[npm]\nauto = false\n": false, "[auto]\nrun = \"true\"\n": false, "": false,
	} {
		if autoProvider.MatchString(table) != want {
			t.Errorf("%q: want %t", table, want)
		}
	}
}
