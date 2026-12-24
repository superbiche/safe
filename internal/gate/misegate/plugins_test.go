package misegate

import (
	"slices"
	"strings"
	"testing"
)

// The code of a plugin is fetched and run by commands that install nothing
// too, so each of them asks before mise is asked anything that fetches it.
func TestPluginCodeIsApprovedBeforeItIsFetched(t *testing.T) {
	const url = "https://x.example/p2"
	named := []string{"/p/mise.toml", "[plugins]\np2 = \"" + url + "\"\n"}
	p2 := map[string]string{"p2": "asdf:" + url}
	for _, c := range []struct {
		name, command string
		gate          fakeGate
		asked         string // the subject, "" when nothing is asked
	}{
		{"a plugin of the configuration", "install", fakeGate{configs: named}, "p2 (" + url + ")"},
		{"whatever is installed", "install node", fakeGate{configs: named}, "p2 (" + url + ")"},
		{"the environment", "env --json", fakeGate{configs: named}, "p2 (" + url + ")"},
		{"exec", "exec -- true", fakeGate{configs: named}, "p2 (" + url + ")"},
		{"a task", "build", fakeGate{configs: named}, "p2 (" + url + ")"},
		{"a task without installs", "run build", fakeGate{configs: named, settings: off("auto_install")}, "p2 (" + url + ")"},
		{"deps", "deps", fakeGate{configs: named}, "p2 (" + url + ")"},
		{"en", "en", fakeGate{configs: named, settings: off("auto_install")}, "p2 (" + url + ")"},
		{"use --remove", "use --remove node", fakeGate{configs: named}, "p2 (" + url + ")"},
		{"lock", "lock", fakeGate{configs: named}, "p2 (" + url + ")"},
		{"its tool, once", "install p2@1", fakeGate{configs: named, backends: p2}, "p2 (" + url + ")"},
		{"the versions of its tool", "ls-remote p2", fakeGate{configs: named, backends: p2}, "p2 (" + url + ")"},
		{"the versions of another tool", "ls-remote node", fakeGate{configs: named}, ""},
		{"an installed one", "install", fakeGate{configs: named, plugins: "p2\n"}, ""},
		{"the versions with an installed one", "latest p2", fakeGate{configs: named, plugins: "p2\n", backends: p2}, ""},
		{"a kind before the name", "install", fakeGate{configs: []string{"/m.toml", "[plugins]\n\"vfox:v2\" = \"u\"\n"}, plugins: "v2\n"}, ""},
		{"a file that is not TOML", "install", fakeGate{configs: []string{"/p/.tool-versions", "plugins 1"}}, ""},
		{"an entry in another form", "install", fakeGate{configs: []string{"/m.toml", "[plugins]\n\"a\\u0062\" = \"u\"\n"}}, `"a\u0062" = "u"`},

		{"the plugin of a target", "install asdf:own/asdf-foo@1", fakeGate{}, "asdf:own/asdf-foo (own/asdf-foo)"},
		{"and installed", "install asdf:own/asdf-foo@1", fakeGate{plugins: "asdf-own-asdf-foo\n"}, ""},
		{"a configured tool", "install", fakeGate{ls: ls("vfox:own/foo 1")}, "vfox:own/foo (own/foo)"},
		{"an installed tool", "install", fakeGate{ls: ls("vfox:own/foo 1+")}, ""},
		{"lock resolves an installed tool", "lock", fakeGate{ls: ls("vfox:own/foo 1+")}, "vfox:own/foo (own/foo)"},
		{"lock resolves the tools of a task", "lock", fakeGate{tasks: `[{"name": "t", "tools": {"asdf:own/foo": "1"}}]`}, "asdf:own/foo (own/foo)"},
		{"a registry name mise fetches a plugin for", "use op@1", fakeGate{}, "op (jdx/vfox-op)"},
		{"a registry name whose plugin is in mise", "use poetry@1", fakeGate{}, ""},
		{"no plugin code in the other backends", "install npm:okpkg@1 aqua:a/b@1 node@22 be:x@1", fakeGate{}, ""},

		{"plugins install", "plugins install foo", fakeGate{}, "foo"},
		{"with an address", "plugin add foo " + url, fakeGate{}, "foo (" + url + ")"},
		{"by its address", "p i https://x.example/asdf-foo.git", fakeGate{}, "foo (https://x.example/asdf-foo.git)"},
		{"by its address, installed", "p i https://x.example/asdf-foo.git", fakeGate{plugins: "foo"}, ""},
		{"installed", "plugins install foo", fakeGate{plugins: "foo"}, ""},
		{"installed, again", "plugins install -f foo", fakeGate{plugins: "foo"}, "foo"},
		{"every one of the configuration", "plugins install --all", fakeGate{configs: named}, "p2 (" + url + ")"},
		{"every one, installed", "plugins install -a", fakeGate{configs: named, plugins: "p2"}, ""},
		{"every one, again", "plugins install -af", fakeGate{configs: named, plugins: "p2"}, "p2 (" + url + ")"},
		{"plugins ls", "plugins ls", fakeGate{configs: named}, ""},
		{"plugins link", "plugins link foo /tmp/foo", fakeGate{}, ""},
		{"plugins update", "plugins update", fakeGate{plugins: "foo"}, ""},
		{"nothing to do", "plugins", fakeGate{configs: named}, ""},

		{"package plugins", "bootstrap --only plugins", fakeGate{configs: []string{"/m.toml", "[bootstrap.plugins]\nvsx = \"u\"\n"}}, "vsx (u)"},
		{"package plugins alone", "bootstrap plugins apply", fakeGate{configs: []string{"/m.toml", "[bootstrap.plugins]\nvsx = \"u\"\n"}}, "vsx (u)"},
		{"their status", "bootstrap plugins status", fakeGate{configs: []string{"/m.toml", "[bootstrap.plugins]\nvsx = \"u\"\n"}}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := c.gate
			g.approve = 102
			out := Run(&g, strings.Fields(c.command))
			if c.asked == "" {
				if out.Code != 0 || len(g.asked) > 0 {
					t.Errorf("mise %s: status %d, asked %+v, said %q", c.command, out.Code, g.asked, g.said)
				}
				return
			}
			if out.Code != 102 || len(g.asked) != 1 || g.asked[0].Subject != c.asked {
				t.Fatalf("mise %s: status %d, asked %+v, said %q", c.command, out.Code, g.asked, g.said)
			}
			if slices.ContainsFunc(g.queries, func(q string) bool { return strings.HasPrefix(q, "env") }) {
				t.Errorf("mise was asked for its environment, which fetches the plugin: %q", g.queries)
			}
			g = c.gate
			if out := Run(&g, strings.Fields(c.command)); out.Code != 0 || len(g.asked) != 1 {
				t.Errorf("mise %s, approved: status %d, asked %d times, said %q", c.command, out.Code, len(g.asked), g.said)
			}
		})
	}
}

func TestUnreadablePluginsRefuse(t *testing.T) {
	for _, query := range []string{"config", "plugins"} {
		g := fakeGate{fail: map[string]bool{query: true}}
		if out := Run(&g, []string{"install", "asdf:own/foo@1"}); out.Code != 100 || len(g.said) != 1 || !strings.Contains(g.said[0], "infrastructure breakage") {
			t.Errorf("mise %s fails: status %d, %q", query, out.Code, g.said)
		}
	}
}

// A plugin takes a name from the registry: the audit of the registry's
// package would vouch for something mise does not install.
func TestAPluginReplacesTheRegistry(t *testing.T) {
	g := fakeGate{plugins: "prettier\n", backends: map[string]string{"prettier": "asdf:own/prettier"}}
	if out := Run(&g, []string{"install", "prettier@3"}); out.Code != 0 || len(g.checks) > 0 || !strings.Contains(strings.Join(g.said, ""), "'asdf' backend") {
		t.Errorf("status %d, audited %q, said %q", out.Code, g.audited(), g.said)
	}
}
