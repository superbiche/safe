package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestPackageDecision(t *testing.T) {
	dir := t.TempDir()
	project := t.TempDir()
	sub := project + "/workspace\n"
	if err := os.Mkdir(sub, 0700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(sub)
	write := func(path, data string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0700); err != nil {
			t.Fatal(err)
		}
	}
	p := packageRequest{"npm", "fixture", "latest", false, false}
	check := func(tier, detail string, skip bool) {
		t.Helper()
		if got := p.decide(dir); got != (packageRoute{tier, detail, skip}) {
			t.Fatalf("%+v: got %+v, want %s %q %t", p, got, tier, detail, skip)
		}
	}
	check("unknown", "", false)
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal(entries, err)
	}
	host, blocked, known := dir+"/host-allow.json", dir+"/blocked.json", dir+"/sandbox-known.json"
	write(known, `{"packages":{"fixture":{}}}`)
	check("known", "", false)
	write(known, "{")
	check("known-error", "", false)
	write(host, `{"packages":{"fixture":{"version":"1.0.0"}}}`)
	check("host", "1.0.0", false)
	p.noInstall = true
	check("no-install", "", false)
	parent := project + "/node_modules/.bin/fixture"
	write(parent, "")
	check("local", parent, false)
	near := sub + "/node_modules/.bin/fixture"
	write(near, "")
	check("local", near, false)
	p.kind = "bun"
	check("local", near, false)
	write(blocked, `{"packages":{"fixture":{}}}`)
	check("blocked", "", false)
	write(blocked, `{"packages":{"other":false}}`)
	check("block-error", "", false)
	write(blocked, `{"packages":{"@org/*":{}}}`)
	p.name = "@org/tool"
	check("blocked", "", false)
	p.name = "@other/tool"
	write(sub+"/node_modules/.bin/@other/tool", "")
	check("no-install", "", false)
	p = packageRequest{"npm", "fixture", "2.0.0", true, false}
	check("mismatch", "1.0.0", false)
	p.version = "1.0.0"
	check("host", "1.0.0", false)
	p.version = "latest"
	check("host", "1.0.0", false)
	write(known, `{"packages":{"fixture":{}}}`)
	for _, kind := range []string{"bun", "uv", "pipx"} {
		p.kind = kind
		check("known", "", true)
	}
	p.kind = "npm"
	for _, doc := range []string{`{`, `{}`, `{"packages":[] }`, `{"packages":{"fixture":null}}`,
		`{"packages":{"fixture":{"version":"1.0.0","ecosystem":"python"}}}`,
		`{"packages":{"fixture":{"version":"1.0.0","version":"2.0.0"}}}`,
		`{"packages":{"fixture":{"version":"1.x"}}}`, `{"packages":{"fixture":{"version":"1.0.0\n"}}}`} {
		write(host, doc)
		check("host-error", "", false)
	}
	write(host, `{"packages":{"fixture":{"version":"2.0.0-beta.1","ecosystem":"bun"}}}`)
	check("host", "2.0.0-beta.1", false)
	if err := os.Remove(host); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(host, 0600); err != nil {
		t.Fatal(err)
	}
	check("host-error", "", false)
	p.kind = "bun"
	check("known", "", false)
}

func TestRunDispatchDecision(t *testing.T) {
	home := t.TempDir()
	useRoots(t, home)
	r, _ := loadRoots()
	check := func(mode string, f []string, want string) {
		t.Helper()
		var out bytes.Buffer
		input := strings.Join(f, "\x00") + "\x00end\x00"
		rc := runDispatch([]string{mode, "npm"}, strings.NewReader(input), &out)
		expected := ""
		if want != "" {
			expected = mode + "\x00npm\x00" + strings.Join(f, "\x00") + "\x00" + want + "\x00\x000\x00end\x00"
		}
		if (rc == 0) != (want != "") || out.String() != expected {
			t.Fatalf("%v: %d %q", f, rc, out.String())
		}
	}
	good := []string{"fixture", "1.0.0\narg", "1", "0"}
	check("--decision", good, "unknown")
	if err := os.MkdirAll(r.Config+"/run", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.Config+"/run/blocked.json", []byte(`{"packages":{"fixture":{}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	check("--confirm", good, "blocked")
	for _, bad := range [][]string{good[:3], append(good, "tail"), {"pkg", "", "1", "1"}, {"../pkg", "latest", "0", "0"}, {"Pkg", "latest", "0", "0"}, {"pkg", "1", "0", "1"}, {"pkg", "latest", "2", "0"}, {"pkg", "latest", "0", "2"}} {
		check("--decision", bad, "")
	}
}
