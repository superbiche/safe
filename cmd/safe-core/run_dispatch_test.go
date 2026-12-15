package main

import (
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/runcli"
)

func TestRunDispatch(t *testing.T) {
	for _, c := range []struct {
		name, in, want string
		rc             int
	}{
		{"safe-run", "end\x00", "npm\x00init\x000\x00help\x000\x00" + runcli.Help + "\x00end\x00", 0},
		{"npx", "-w\x00end\x00", "npm\x00init\x000\x00missing\x001\x00" + runcli.Help + "\x00end\x00", 0},
		{"safe-run", "--runner-name\x00uvx\x00--no-init\x00-n\x00end\x00\xff\n\x00\x00end\x00", "uv\x00skip\x003\x00package\x001\x00\x00end\x00", 0},
		{"safe-run", "host-allow\x00review\x00end\x00", "npm\x00defer\x000\x00host-allow\x000\x00\x00end\x00", 0},
		{"safe-run", "--package=private\x00end\x00", "npm\x00init\x000\x00unsupported\x000\x00\x00end\x00", 0},
		{"safe-run", "foo\x00end", "", 3},
		{"safe-run", "end\x00extra\x00", "", 3},
	} {
		var out, diag strings.Builder
		rc := run([]string{"run-dispatch", c.name}, strings.NewReader(c.in), &out, &diag)
		if rc != c.rc || out.String() != c.want || diag.Len() != 0 {
			t.Errorf("%q: rc=%d out=%.90q err=%q", c.in, rc, out.String(), diag.String())
		}
	}
	if runDispatch(nil, nil, nil) != 2 || runDispatch([]string{"a", "b"}, nil, nil) != 2 {
		t.Fatal("invalid arity")
	}
}

func TestRunDispatchCommands(t *testing.T) {
	for _, c := range []struct {
		in, want string
	}{
		{"block\x00import\x00file\xff\n\x00end\x00", "npm\x00init\x000\x00block\x000\x00block-import"},
		{"--no-init\x00audit\x00--since\x00end\x00--blocked\x00end\x00", "npm\x00skip\x001\x00audit\x000\x00audit:blocked:2"},
		{"audit\x00--since\x00end\x00", "npm\x00init\x000\x00audit\x000\x00invalid"},
		{"status\x00ignored\x00end\x00", "npm\x00init\x000\x00status\x000\x00status"},
		{"link\x00--force\x00end\x00", "npm\x00init\x000\x00link\x000\x00link-force"},
		{"unlink\x00--force\x00end\x00", "npm\x00init\x000\x00unlink\x000\x00unlink"},
		{"--runner-name\x00bunx\x00link\x00--force\x00end\x00", "bun\x00init\x002\x00package\x000\x00"},
	} {
		var out, diag strings.Builder
		rc := run([]string{"run-dispatch", "--commands", "safe-run"}, strings.NewReader(c.in), &out, &diag)
		if rc != 0 || out.String() != c.want+"\x00end\x00" || diag.Len() != 0 {
			t.Errorf("%q: rc=%d out=%q err=%q", c.in, rc, out.String(), diag.String())
		}
	}
	var out strings.Builder
	if rc := runDispatch([]string{"safe-run"}, strings.NewReader("link\x00--force\x00end\x00"), &out); rc != 0 || out.String() != "npm\x00init\x000\x00link\x000\x00\x00end\x00" {
		t.Fatal("old caller received management body")
	}
}
