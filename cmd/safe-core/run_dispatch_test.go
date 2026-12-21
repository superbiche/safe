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

func TestRunDispatchInvocation(t *testing.T) {
	input := strings.Join([]string{"--no-init", "--runner-name", "bunx", "-w", "--strict", "-n", "-s", "--no",
		"--proxy", "--force", "--py312", "pkg", "", "private-marker", "--", "--yes", "end", ""}, "\x00")
	header := []string{"bun", "skip", "3", "package", "8"}
	for mode, body := range map[string][]string{
		"--target":     {"runner/2", "0", "1", "1", "1", "0", "1", "1", "1", "", "312", "3", "package"},
		"--invocation": {"runner/1", "0", "1", "1", "1", "0", "1", "1", "1", "", "312", "3"},
		"--trust":      {""},
	} {
		var out strings.Builder
		want := strings.Join(append(append(header, body...), "end", ""), "\x00")
		if rc := runDispatch([]string{mode, "safe-run"}, strings.NewReader(input), &out); rc != 0 || out.String() != want {
			t.Errorf("%s: rc=%d out=%q, want %q", mode, rc, out.String(), want)
		}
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

func TestRunDispatchTrust(t *testing.T) {
	for _, tc := range []struct {
		mode, key, in string
		rc            int
		want          string
	}{
		{"--commands", "safe-run", "host-allow\x00add\x00x\x00end\x00", 0, "npm\x00init\x000\x00host-allow\x000\x00\x00end\x00"},
		{"--trust", "safe-run", "private-registry\x00private-marker\x00end\x00", 0, "npm\x00defer\x000\x00private-registry\x000\x00unknown\x00end\x00"},
		{"--options", "host-allow:export", "--out\x00private-marker\x00--bad\x00end\x00", 0, "host-allow:export\x00invalid\x00end\x00"},
		{"--trust", "safe-run", "block\x00add\x00pkg\x00private-marker\x00end\x00", 0, "npm\x00init\x000\x00block\x000\x00invalid\x00end\x00"},
		{"--trust", "safe-run", "host-allow\x00add\x00x\x00--bad\x00end\x00", 0, "npm\x00init\x000\x00host-allow\x000\x00add\x00end\x00"},
		{"--trust", "safe-run", "private-registry\x00ls\x00--json\x00end\x00", 0, "npm\x00defer\x000\x00private-registry\x000\x00list-json\x00end\x00"},
		{"--options", "host-allow:export", "--sign\x00--out\x00end\x00end\x00", 0, "host-allow:export\x00ok\x00--sign\x00--out\x00end\x00"},
		{"--options", "host-allow:add", "--ecosystem=secret\x00--accept-block\x00end\x00", 0, "host-allow:add\x00ok\x00--ecosystem=\x00--accept-block\x00end\x00"},
		{"--options", "private-registry:add", "--namespace\x00a\xff\n\x00--namespace\x00b\x00end\x00", 0, "private-registry:add\x00ok\x00--namespace\x00--namespace\x00end\x00"},
		{"--options", "host-allow:import", "--dry-run\x00end\x00", 0, "host-allow:import\x00invalid\x00end\x00"},
		{"--options", "host-allow:review", "--digest\x00end", 3, ""},
		{"--options", "unknown", "end\x00", 2, ""},
	} {
		var out, diag strings.Builder
		rc := run([]string{"run-dispatch", tc.mode, tc.key}, strings.NewReader(tc.in), &out, &diag)
		if rc != tc.rc || out.String() != tc.want || diag.Len() != 0 {
			t.Errorf("%s %s: %d %q %q", tc.mode, tc.key, rc, out.String(), diag.String())
		}
	}
}
