package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/roots"
)

func TestRetiredSandbox(t *testing.T) {
	previous := loadRoots
	loadRoots = func() (roots.Roots, error) {
		t.Fatal("looked up roots for a retired sandbox request")
		return roots.Roots{}, os.ErrInvalid
	}
	t.Cleanup(func() { loadRoots = previous })
	in := strings.NewReader("caller")
	var out, diag strings.Builder
	args := []string{"run-sandbox", "npm", "", "", "0", "0", "0", "0", "fixture", "1.2.3", "private-marker"}
	if rc := run(args, in, &out, &diag); rc != 2 || in.Len() != 6 || out.Len() != 0 || strings.Contains(diag.String(), "private-marker") {
		t.Fatal(rc, in.Len(), out.String(), diag.String())
	}
}

func TestSandboxRequest(t *testing.T) {
	tail := []string{"", "a\nb", "--network", "--", "$(false)"}
	for kind, prefix := range map[string][]string{
		"npm":  {"npx", "--yes", "--ignore-scripts", "fixture@1.2.3"},
		"bun":  {"bunx", "fixture@1.2.3"},
		"uv":   {"uvx", "fixture==1.2.3"},
		"pipx": {"sh", "-c", `pip install --quiet --root-user-action=ignore pipx && exec pipx run --spec "$@"`, "safe-pipx", "fixture==1.2.3", "fixture"},
	} {
		args := []string{kind, "22", "312", "0", "1", "0", "1", "fixture", "1.2.3"}
		p, ok := sandboxRequest(append(args, tail...))
		if !ok || p.flags.Write || p.secrets || !p.flags.Network || !p.flags.Proxy || !slices.Equal(p.command(), append(prefix, tail...)) {
			t.Fatal(kind, p.command())
		}
		for n := range args {
			if _, ok := sandboxRequest(args[:n]); ok {
				t.Fatal("short", n)
			}
			bad := slices.Clone(args)
			bad[n] = "--bad"
			if n == 8 {
				bad[n] = ""
			}
			if _, ok := sandboxRequest(bad); ok {
				t.Fatal(bad)
			}
		}
	}
}

func TestSandboxEligibility(t *testing.T) {
	dir := t.TempDir()
	p, ok := sandboxRequest([]string{"npm", "", "", "0", "0", "0", "0", "@org/pkg", "1.2.3"})
	if !ok || sandboxEligible(dir, p, false) || !sandboxEligible(dir, p, true) {
		t.Fatal("cold")
	}
	put := func(name, doc string) {
		t.Helper()
		if err := os.WriteFile(dir+"/"+name+".json", []byte(doc), 0600); err != nil {
			t.Fatal(err)
		}
	}
	put("sandbox-known", `{"packages":{"@org/pkg":{}}}`)
	if !sandboxEligible(dir, p, false) {
		t.Fatal("known")
	}
	for _, doc := range []string{`{"packages":{"@org/*":{}}}`, `{"packages":{"@org/pkg":{}}}`, `{"packages":{"other":false}}`, `{"packages":{},"packages":{}}`, `{`} {
		put("blocked", doc)
		if sandboxEligible(dir, p, true) {
			t.Fatal(doc)
		}
	}
	put("blocked", `{"packages":{"@org/other":{}}}`)
	put("host-allow", `{"packages":{"@org/pkg":{"version":"1.0.0"}}}`)
	if sandboxEligible(dir, p, true) {
		t.Fatal("host pin")
	}
	p.flags.Kind = "bun"
	if !sandboxEligible(dir, p, false) {
		t.Fatal("Bun never uses the host pin")
	}
}

// Cancel only after the attached client has installed its signal handler.
type interruptAttach struct{ cancel context.CancelFunc }

func (w interruptAttach) Write(p []byte) (int, error) {
	w.cancel()
	return len(p), nil
}

func TestSandboxLifecycle(t *testing.T) {
	id := strings.Repeat("a", 64)
	for _, tc := range []struct {
		name        string
		rc          int
		calls, diag string
	}{
		{"success", 0, "create start rm", ""},
		{"interactive", 17, "create start rm", ""},
		{"invalid-id", 1, "create", "failed to create"},
		{"late", 1, "create rm", "failed to create"},
		{"cancel", 1, "create rm", "cannot start"},
		{"interrupt", 42, "create start rm", ""},
		{"cleanup", 0, "create start rm", "could not remove"},
		{"log", 1, "create start rm", "cannot append"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Chdir(dir)
			r := roots.Roots{Home: dir, Cache: dir + "/cache", Config: dir + "/config", Data: dir + "/data"}
			p, _ := sandboxRequest([]string{"npm", "", "", "0", "0", "0", "0", "fixture", "1.2.3", "--", "a\nb", ""})
			engine := dir + "/engine"
			if err := os.WriteFile(engine, []byte(`#!/bin/sh
echo "$1" >> calls
case "$1" in
 create)
  printf '%s\0' "$@" > argv
  if [ "$MODE" = invalid-id ]; then echo "$ID"; echo extra; exit 0; fi
  echo "$ID"
  [ "$MODE" != late ];;
 start)
  [ "$3" = "$ID" ] || exit 89
  if [ "$MODE" = interrupt ]; then
    trap 'exit 42' TERM
    echo ready >&2
    for i in 1 2 3 4 5; do sleep 0.1; done
    exit 90
  fi
  cat
  printf '\000output'
  if [ "$MODE" = interactive ]; then [ "$2" = -ai ] && exit 17; exit 91; fi
  [ "$2" = -a ];;
 rm) [ "$2" = --force ] && [ "$3" = "$ID" ] && [ "$MODE" != cleanup ];;
 *) exit 88;;
esac
`), 0700); err != nil {
				t.Fatal(err)
			}
			s := sandboxLaunch{Sandbox: p.flags, cwd: dir, engine: engine, image: "image", env: []string{"PATH=/usr/bin:/bin", "MODE=" + tc.name, "ID=" + id}}
			s.TTY = tc.name == "interactive"
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.name == "cancel" {
				cancel()
			}
			if tc.name == "log" {
				r.Data = engine
			}
			var out, diag bytes.Buffer
			var stderr io.Writer = &diag
			if tc.name == "interrupt" {
				stderr = interruptAttach{cancel}
			}
			rc := s.execute(ctx, r, p, strings.NewReader("input"), &out, stderr)
			calls, _ := os.ReadFile("calls")
			if rc != tc.rc || strings.Join(strings.Fields(string(calls)), " ") != tc.calls || !strings.Contains(diag.String(), tc.diag) {
				t.Fatal(rc, string(calls), diag.String())
			}
			argv, _ := os.ReadFile("argv")
			if !bytes.HasPrefix(argv, []byte("create\x00--pull=never\x00")) || !bytes.HasSuffix(argv, []byte("image\x00npx\x00--yes\x00--ignore-scripts\x00fixture@1.2.3\x00--\x00a\nb\x00\x00")) {
				t.Fatalf("%q", argv)
			}
			log, _ := os.ReadFile(r.Data + "/run/audit.log")
			if !strings.Contains(tc.calls, "start") && tc.name != "cancel" {
				if len(log) != 0 {
					t.Fatal(string(log))
				}
				return
			}
			if tc.name != "cancel" && tc.name != "interrupt" && out.String() != "input\x00output" {
				t.Fatal(out.String())
			}
			want := "non-tty | OK"
			if s.TTY {
				want = "interactive | EXIT_17"
			} else if tc.name == "cancel" {
				want = "non-tty | EXIT_1"
			} else if tc.name == "interrupt" {
				want = "non-tty | EXIT_42"
			}
			if tc.name != "log" && !strings.HasSuffix(string(log), "npx | fixture@1.2.3 | SANDBOX | "+want+" | sbom_vulns=skipped\n") {
				t.Fatal(string(log))
			}
		})
	}
}
