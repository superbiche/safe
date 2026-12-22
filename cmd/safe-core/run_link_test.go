package main

import (
	"bytes"
	"io"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/superbiche/safe/internal/roots"
)

func TestNativeLink(t *testing.T) {
	home := t.TempDir()
	r := roots.Roots{Config: home + "/config", Data: home + "/data", Bin: home, Home: home, Source: "record"}
	previous := loadRoots
	loadRoots = func() (roots.Roots, error) { return r, nil }
	t.Cleanup(func() { loadRoots = previous })
	t.Setenv("PATH", home)
	for _, p := range []string{"safe-run", "npx"} {
		if err := os.WriteFile(home+"/"+p, []byte(p), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{{"run", "link", "--bad"}, {"run-link", "link", "extra"}, {"run-link", "bad"}} {
		if rc := run(args, nil, io.Discard, io.Discard); rc != 2 {
			t.Fatal(args, rc)
		}
	}
	for _, tc := range []struct {
		cmd   string
		rc    int
		frame string
	}{
		{"run --no-init link", 1, ""},
		{"run-link link", 0, "run-link/1\x00link\x001\x00end\x00"},
		{"run link --force --force", 0, ""},
		{"run-link unlink", 0, "run-link/1\x00unlink\x000\x00end\x00"},
		{"run-link link-force", 0, "run-link/1\x00link-force\x000\x00end\x00"},
		{"run --no-init unlink ignored", 0, ""},
	} {
		var body, diag bytes.Buffer
		input := strings.NewReader("caller")
		rc := run(strings.Fields(tc.cmd), input, &body, &diag)
		if rc != tc.rc || body.String() != tc.frame || diag.Len() == 0 || input.Len() != 6 {
			t.Fatalf("%s: %d %q %q", tc.cmd, rc, body.String(), diag.String())
		}
	}
	if b, err := os.ReadFile(home + "/npx"); err != nil || string(b) != "npx" {
		t.Fatal(err, string(b))
	}
}

func TestCheckRunLink(t *testing.T) {
	previous := loadRoots
	loadRoots = func() (roots.Roots, error) {
		t.Fatal("unexpected store lookup")
		return roots.Roots{}, os.ErrInvalid
	}
	t.Cleanup(func() { loadRoots = previous })
	for _, verb := range []string{"link", "link-force", "unlink"} {
		check := func(body, code string) {
			t.Helper()
			var out, diag bytes.Buffer
			rc := run([]string{"run-link-check", verb}, strings.NewReader(body), &out, &diag)
			wantRC, want := 3, ""
			if code != "" {
				wantRC = 0
				want = "run-link-check/1\x00" + verb + "\x00" + code + "\x00end\x00"
			}
			if rc != wantRC || out.String() != want || diag.Len() != 0 {
				t.Fatalf("rc=%d out=%q diag=%q for %q", rc, out.String(), diag.String(), body)
			}
		}
		frame := func(code string) string {
			return "run-link/2\x00" + verb + "\x00" + code + "\x00end\x00rc=0\x00end\x00"
		}
		for _, code := range []string{"0", "1", "130", "143"} {
			check(frame(code), code)
		}
		good := frame("77")
		for _, bad := range []string{"", good[:len(good)-1], good + good, strings.Replace(good, "/2", "/1", 1),
			strings.Replace(good, verb, "other", 1), strings.Replace(good, "end", "private-marker", 1),
			strings.Replace(good, "rc=0", "rc=1", 1), frame("00"), frame("077"), frame("system"), frame("100"), frame("2")} {
			check(bad, "")
		}
	}
	for _, args := range [][]string{nil, {"other"}, {"link", "extra"}} {
		if rc := checkRunLink(args, nil, io.Discard); rc != 2 {
			t.Fatal(args, rc)
		}
	}
}

func TestRunLinkAliases(t *testing.T) {
	bin := t.TempDir()
	r := roots.Roots{Config: bin + "/config", Bin: bin}
	previous := loadRoots
	loadRoots = func() (roots.Roots, error) { return r, nil }
	t.Cleanup(func() { loadRoots = previous })
	file := r.Config + "/run/config.json"
	if err := os.WriteFile(bin+"/safe-run", []byte("runner"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{nil, {file}, {file, bin, "extra"}, {file + "x", bin}, {file, bin + "x"}} {
		var out bytes.Buffer
		if rc := runLinkAliases(args, &out, io.Discard); rc == 0 || out.Len() != 0 {
			t.Fatal(args, rc, out.String())
		}
	}
	if _, err := os.Lstat(bin + "/safe-npx"); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	in := strings.NewReader("caller")
	var out bytes.Buffer
	if rc := run([]string{"run-link-aliases", file, bin}, in, &out, io.Discard); rc != 0 ||
		out.String() != "run-link-aliases/1\x00"+bin+"\x000\x00end\x00" || in.Len() != 6 {
		t.Fatal(rc, out.String(), in.Len())
	}
	if target, err := os.Readlink(bin + "/safe-npx"); err != nil || target != bin+"/safe-run" {
		t.Fatal(target, err)
	}
}

func TestRunLinkPlan(t *testing.T) {
	home := t.TempDir()
	r := roots.Roots{Config: home + "/config", Bin: home, Home: home, Source: "record"}
	previous := loadRoots
	loadRoots = func() (roots.Roots, error) { return r, nil }
	t.Cleanup(func() { loadRoots = previous })
	file := r.Config + "/run/config.json"
	dir := home + "/space [x]\n"
	for _, path := range []string{r.Config + "/run", dir} {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{file, home + "/safe-run", dir + "/bunx"} {
		if err := os.WriteFile(path, []byte("{}"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	var out, notes bytes.Buffer
	input := strings.NewReader("caller")
	if rc := run([]string{"run-link-plan", "link", "prepare"}, input, &out, &notes); rc != 0 || input.Len() != 6 || notes.Len() != 0 {
		t.Fatal(rc, input.Len(), notes.String())
	}
	fields := []string{"run-link-plan/2", "link", file, home + "/safe-run", "bunx", dir + "/bunx", "backup", "end", ""}
	body := strings.Join(fields, "\x00")
	if out.String() != body {
		t.Fatal(out.String())
	}
	check := func(data string, want int) {
		t.Helper()
		out.Reset()
		var diag bytes.Buffer
		rc := run([]string{"run-link-plan", "link", "verify"}, strings.NewReader(data), &out, &diag)
		if rc != want || (rc == 0 && (out.String() != "verified-link-plan/2\x00link\x00end\x00" ||
			strings.Count(diag.String(), "not found in PATH") != 2)) || (rc != 0 && (out.Len() != 0 || diag.Len() != 0)) {
			t.Fatalf("%d: %q %q", rc, out.String(), diag.String())
		}
	}
	check(body, 0)
	for i := range fields {
		bad := append([]string(nil), fields...)
		bad[i] = "private-marker"
		check(strings.Join(bad, "\x00"), 3)
	}
	check(body+body, 3)
	if err := os.Remove(dir + "/bunx"); err != nil {
		t.Fatal(err)
	}
	check(body, 3)
	for _, args := range [][]string{nil, {"other", "prepare"}, {"link", "bad"}, {"link", "prepare", "extra"}} {
		if rc := runLinkPlan(args, nil, io.Discard, io.Discard); rc != 2 {
			t.Fatal(args, rc)
		}
	}
}

func TestLinkHandoff(t *testing.T) {
	home := t.TempDir()
	r := roots.Roots{Config: home + "/config", Bin: home, Home: home, Source: "record"}
	previous := loadRoots
	loadRoots = func() (roots.Roots, error) { return r, nil }
	t.Cleanup(func() { loadRoots = previous })
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	if err := os.MkdirAll(r.Config+"/run", 0700); err != nil {
		t.Fatal(err)
	}
	for path, content := range map[string]string{home + "/safe-run": "runner", dir + "/npx": "npx", r.Config + "/run/config.json": "{}"} {
		if err := os.WriteFile(path, []byte(content), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, verb := range []string{"link", "link-force", "unlink"} {
		// With a usable backup, ordinary link must report the conflict
		// before considering a handoff. Only --force can reach it.
		if verb == "link-force" {
			if err := os.WriteFile(dir+"/npx.original", []byte("original"), 0700); err != nil {
				t.Fatal(err)
			}
		}
		if verb == "unlink" && nativeLinks(r, "link", false, io.Discard) != 0 {
			t.Fatal("setup link")
		}
		var out bytes.Buffer
		check := func(verb string, want bool) {
			t.Helper()
			out.Reset()
			body := "run-link/2\x00" + verb + "\x0077\x00end\x00rc=0\x00end\x00"
			rc := checkRunLink([]string{verb}, strings.NewReader(body), &out)
			if want {
				if rc != 0 || out.String() != "run-link-check/1\x00"+verb+"\x00system\x00end\x00" {
					t.Fatal(verb, rc, out.String())
				}
			} else if rc != 3 || out.Len() != 0 {
				t.Fatal(verb, rc, out.String())
			}
		}
		check(verb, false)
		if err := os.Chmod(dir, 0500); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(dir, 0700)
		if syscall.Access(dir, 2) != nil {
			for _, selector := range []string{"--checked", "--checked-aliases"} {
				out.Reset()
				if rc := runLink([]string{verb, selector}, &out, io.Discard); rc != 0 || out.String() != "run-link/2\x00"+verb+"\x0077\x00end\x00" {
					t.Fatal(verb, selector, rc, out.String())
				}
			}
			check(verb, true)
			if verb == "link-force" {
				check("link", false)
			}
		}
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
		check(verb, false)
		if verb == "link-force" {
			if err := os.Remove(dir + "/npx.original"); err != nil {
				t.Fatal(err)
			}
		}
	}
}
