package runcli

import (
	"reflect"
	"strings"
	"testing"
)

func TestPackageNames(t *testing.T) {
	for _, c := range []struct{ word, kind, role, name string }{
		{"Foo@1.2.3", "npm", "explicit", "foo"},
		{"@S/P@v@x\xff\n", "bun", "explicit", "@s/p"},
		{"\tFoo.-_ \r\n", "npm", "bare", "foo.-_"},
		{"Foo.Bar_-Baz@1", "pipx", "explicit", "Foo.Bar_-Baz"},
		{"\vFoo.Bar_-Baz\f", "uv", "bare", "Foo.Bar_-Baz"},
		{"Foo-", "uv", "invalid-name", ""}, {"@S/P", "pipx", "invalid-name", ""},
		{"", "npm", "invalid-spec", ""}, {"@/p", "npm", "invalid-spec", ""},
		{"@s/", "npm", "invalid-spec", ""}, {"@s/p@", "npm", "invalid-spec", ""},
		{"p@", "npm", "invalid-spec", ""}, {"@s/p/x", "npm", "invalid-name", ""},
		{"@s/@1", "npm", "invalid-spec", ""}, {"@a@b/p", "npm", "invalid-name", ""},
		{"./a", "npm", "invalid-name", ""}, {"x\ny", "npm", "invalid-name", ""},
		{"K", "npm", "invalid-name", ""}, {"\xff", "uv", "invalid-name", ""},
		{"\u00a0foo", "npm", "invalid-name", ""}, {"a%20", "bun", "invalid-name", ""},
		{strings.Repeat("a", 214), "npm", "bare", strings.Repeat("a", 214)},
		{strings.Repeat("a", 215), "uv", "invalid-name", ""},
	} {
		if got := ParsePackage(c.kind, c.word); got != (Package{c.role, c.name}) {
			t.Errorf("%s %q: %#v", c.kind, c.word, got)
		}
	}
}

func TestSpec(t *testing.T) {
	for _, c := range []struct{ kind, word, role, name, raw, version string }{
		{"npm", "@S/P@1.2.3", "explicit", "@s/p", "@S/P", "1.2.3"},
		{"bun", "@S/P \t@v@\xff\n", "explicit", "@s/p", "@S/P \t", "v@\xff\n"},
		{"npm", "@S/P", "bare", "@s/p", "@S/P", ""},
		{"uv", " Py_App @1!2.0", "explicit", "Py_App", " Py_App ", "1!2.0"},
		{"pipx", "P@@", "explicit", "P", "P", "@"},
		{"uv", "bad-@2", "invalid-name", "", "bad-", "2"},
		{"npm", "@a@b/p@2", "invalid-name", "", "@a@b/p", "2"},
		{"npm", "@s/p@", "invalid-spec", "", "", ""},
		{"npm", "@s/@2", "invalid-spec", "", "", ""},
		{"npm", "p@", "invalid-spec", "", "", ""},
	} {
		got := ParseSpec(c.kind, c.word)
		if got != (Spec{Package{c.role, c.name}, c.raw, c.version}) {
			t.Errorf("%s %q: %#v", c.kind, c.word, got)
		}
	}
	_, args := InstallOperands([]string{"-w", " A @1.2.3", "@S/P@v@\xff\n", "Foo", "bad name@1", "B@"})
	if !reflect.DeepEqual(args, []string{"a@1.2.3", "@s/p@v@\xff\n", "foo", "bad name@1", "B@"}) {
		t.Errorf("install operands: %q", args)
	}
}

func TestInstallFlags(t *testing.T) {
	for _, c := range []struct {
		args []string
		want InstallPlan
	}{
		{nil, InstallPlan{Strict: true}},
		{[]string{"-w", "A@1", "--proxy", "--allow-scripts", "-n", "-s", "--strict", "@S/B@2", "A@1"}, InstallPlan{Strict: true, Proxy: true, Scripts: true, Secrets: true, Packages: []Package{{"explicit", "a"}, {"explicit", "@s/b"}, {"explicit", "a"}}}},
		{[]string{"--strict", "--write", "--network", "--allow-secrets", "--", "end", ""}, InstallPlan{Write: true, Network: true, Secrets: true, Packages: []Package{{"invalid-name", ""}, {"bare", "end"}, {"invalid-spec", ""}}}},
	} {
		if got := ParseInstall(c.args); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q: %#v", c.args, got)
		}
	}
}

func TestSandbox(t *testing.T) {
	for _, c := range []struct{ kind, node, python, engine, role string }{
		{"npm", "", "", "^22.0.0", "npm-alt"}, {"npm", "", "", ">=18 <24", "npm"},
		{"npm", "", "", "122", "npm"}, {"npm", "", "", "19 || 26", "npm"},
		{"npm", "22", "", "24", "npm-alt"}, {"npm", "24", "", "23.x", "npm-alt"},
		{"pipx", "", "312", "", "pipx-alt"}, {"uv", "", "312", "", "uv-alt"},
		{"uv", "", "314", "18", "uv"}, {"bun", "22", "312", "22", "bun"},
	} {
		if got := (Sandbox{Kind: c.kind, Node: c.node, Python: c.python, Engines: c.engine}).Image(); got != c.role {
			t.Errorf("%+v: %s", c, got)
		}
	}
	for flags := 0; flags < 16; flags++ {
		s := Sandbox{Write: flags&1 != 0, Network: flags&2 != 0, Proxy: flags&4 != 0, TTY: flags&8 != 0,
			PIDs: "64", Memory: "512m", CPUs: "0.5", NoFile: "128:256", Timeout: "60"}
		wantMount := "ro"
		if s.Write {
			wantMount = "rw"
		}
		var want []string
		if s.TTY {
			want = append(want, "-it")
		}
		if !s.Network {
			want = append(want, "--network=none")
		}
		want = append(want, "--cap-drop=ALL", "--security-opt=no-new-privileges", "--read-only", "--tmpfs", "/tmp:rw,size=512m", "--tmpfs", "/root:rw,size=256m", "--pids-limit=64", "--memory=512m", "--cpus=0.5", "--ulimit", "nofile=128:256", "--timeout=60")
		if flags&6 != 6 {
			want = append(want, "--http-proxy=false")
		}
		if mount, args := s.Arguments(); mount != wantMount || !reflect.DeepEqual(args, want) {
			t.Errorf("flags=%04b: %s %q", flags, mount, args)
		}
	}
}

func TestBlockName(t *testing.T) {
	for input, want := range map[string]string{"\v A_b-C\r": "a_b-c", "@Org/*": "@org/*", "@Org/Item": "@org/item", "pkg@1": "", "X@": "", "@Org/x@1": "", "@Org/*@1": "", "@/x": "", "*": "", "K": "", "bad name": "", "\xff": "", "a\nb": "", "@foo/bar/baz": ""} {
		if got := BlockName(input); got != want {
			t.Errorf("%q => %q, want %q", input, got, want)
		}
	}
}
