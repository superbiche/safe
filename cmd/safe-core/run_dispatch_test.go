package main

import (
	"github.com/superbiche/safe/internal/runcli"
	"strings"
	"testing"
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
