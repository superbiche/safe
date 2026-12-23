package main

import (
	"os"
	"strings"
	"testing"
)

func TestRetiredRunnerProtocols(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{
		{"run-dispatch", "safe-run"},
		{"run-dispatch", "--commands", "safe-run"},
		{"run-dispatch", "--invocation", "safe-run"},
		{"run-dispatch", "--package", "npm"},
		{"run-dispatch", "--install", "npm"},
		{"run-dispatch", "--sandbox", "npm"},
		{"run-block", "add", dir},
		{"run-scripts-allow", "remove", dir},
	} {
		in := strings.NewReader("private-marker\x00end\x00")
		before := in.Len()
		var out, diag strings.Builder
		if rc := run(args, in, &out, &diag); rc != 2 || in.Len() != before || out.Len() != 0 || strings.Contains(diag.String(), "private-marker") {
			t.Fatalf("%v: rc=%d, remaining=%d, stdout=%q, stderr=%q", args, rc, in.Len(), out.String(), diag.String())
		}
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal(files, err)
	}
}

func TestRunDispatch(t *testing.T) {
	for _, c := range []struct{ mode, input string }{
		{"--trust", "foo\x00end"},
		{"--trust", "end\x00extra\x00"},
		{"--trust", "pkg\x00end\x00"},
		{"--target", "link\x00end\x00"},
		{"--target", "--help\x00end\x00"},
	} {
		var out strings.Builder
		if rc := runDispatch([]string{c.mode, "safe-run"}, strings.NewReader(c.input), &out); rc != 3 || out.Len() != 0 {
			t.Errorf("%+v: rc=%d out=%q", c, rc, out.String())
		}
	}
	if runDispatch(nil, nil, nil) != 2 || runDispatch([]string{"a", "b"}, nil, nil) != 2 {
		t.Fatal("invalid arity")
	}
}

func TestRunDispatchInvocation(t *testing.T) {
	input := strings.Join([]string{"--no-init", "--runner-name", "bunx", "-w", "--strict", "-n", "-s", "--no",
		"--proxy", "--force", "--py312", "pkg", "", "private-marker", "--", "--yes", "end", ""}, "\x00")
	want := strings.Join([]string{"bun", "skip", "3", "package", "8", "runner/2", "0", "1", "1", "1", "0", "1", "1", "1", "", "312", "3", "package", "end", ""}, "\x00")
	var out strings.Builder
	if rc := runDispatch([]string{"--target", "safe-run"}, strings.NewReader(input), &out); rc != 0 || out.String() != want {
		t.Errorf("rc=%d out=%q, want %q", rc, out.String(), want)
	}
}

func TestRunDispatchCommands(t *testing.T) {
	for _, c := range []struct {
		in, want string
	}{
		{"block\x00import\x00file\xff\n\x00end\x00", "npm\x00init\x000\x00block\x000\x00block-import"},
		{"--no-init\x00audit\x00--since\x00end\x00--blocked\x00end\x00", "npm\x00skip\x001\x00audit\x000\x00audit:blocked:2"},
		{"audit\x00--since\x00end\x00", "npm\x00init\x000\x00audit\x000\x00invalid"},
		{"--package=private\x00end\x00", "npm\x00init\x000\x00unsupported\x000\x00"},
		{"status\x00ignored\x00end\x00", "npm\x00init\x000\x00status\x000\x00status"},
		{"link\x00--force\x00end\x00", "npm\x00init\x000\x00link\x000\x00link-force"},
		{"unlink\x00--force\x00end\x00", "npm\x00init\x000\x00unlink\x000\x00unlink"},
	} {
		var out, diag strings.Builder
		rc := run([]string{"run-dispatch", "--trust", "safe-run"}, strings.NewReader(c.in), &out, &diag)
		if rc != 0 || out.String() != c.want+"\x00end\x00" || diag.Len() != 0 {
			t.Errorf("%q: rc=%d out=%q err=%q", c.in, rc, out.String(), diag.String())
		}
	}
}

func TestRunDispatchTrust(t *testing.T) {
	for _, tc := range []struct {
		mode, key, in string
		rc            int
		want          string
	}{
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

func TestRunDispatchSpec(t *testing.T) {
	for _, c := range []struct {
		kind, input, reply string
		rc                 int
	}{
		{"uv", "Py@v@\xff\n\000end\000", "--spec\000uv\000explicit\000Py\0002\000end\000", 0},
		{"npm", "end\000", "", 3},
		{"bun", "@S/P @v@\xff\n\000end\000", "--spec\000bun\000explicit\000@s/p\0005\000end\000", 0},
		{"npm", "end\000end\000", "--spec\000npm\000bare\000end\0003\000end\000", 0},
		{"uv", "Py @private-marker\000end\000", "--spec\000uv\000explicit\000Py\0003\000end\000", 0},
		{"pipx", "bad-@1\000end\000", "--spec\000pipx\000invalid-name\000\0004\000end\000", 0},
		{"npm", "@S/P@\000end\000", "--spec\000npm\000invalid-spec\000\0000\000end\000", 0},
		{"npm", "a\000b\000end\000", "", 3},
		{"npm", "a\000end", "", 3},
		{"unknown", "end\000", "", 2},
	} {
		var out strings.Builder
		rc := runDispatch([]string{"--spec", c.kind}, strings.NewReader(c.input), &out)
		if rc != c.rc || out.String() != c.reply {
			t.Errorf("%+v: %d %q", c, rc, out.String())
		}
	}
}
