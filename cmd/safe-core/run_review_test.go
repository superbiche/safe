package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunReview(t *testing.T) {
	dir := t.TempDir()
	report := []string{"review", dir + "/host", dir + "/gate", "json", dir + "/digest"}
	drop := []string{"drop", dir + "/digest"}
	wire := "2026-03-01T10:00:00Z|end|1|npm||-1|removable|0|GO|[]|end|"
	check := func(args []string, in string, want int, prefix string) {
		t.Helper()
		var b strings.Builder
		rc := runHistory(args, strings.NewReader(strings.ReplaceAll(in, "|", "\x00")), &b)
		text := strings.ReplaceAll(b.String(), "\x00", "|")
		if rc != want || (prefix == "" && text != "") || !strings.HasPrefix(text, prefix) || (prefix != "" && !strings.HasSuffix(text, "|end|")) {
			t.Fatalf("%v %q: rc=%d %q", args, in, rc, text)
		}
	}
	check(report[:4], wire, 2, "")
	check([]string{"drop", "dir"}, wire, 2, "")
	for _, in := range []string{"", "end|", "ts|name|end|", wire + "extra|", strings.Replace(wire, "removable", "other", 1), strings.Replace(wire, "-1", "bad", 1), strings.Replace(wire, "[]", "[", 1), strings.Replace(wire, "|0|", "|256|", 1)} {
		check(report, in, 3, "")
	}
	if _, err := os.Stat(report[4]); !os.IsNotExist(err) {
		t.Fatal("published incomplete request")
	}
	check(report, wire, 0, "written:1|{\n")
	// Failed review input or staging must leave the published report intact.
	saved := filepath.Join(report[4], "host-allow-digest.json")
	md := filepath.Join(report[4], "host-allow-digest.md")
	before, err := os.ReadFile(saved)
	if err != nil {
		t.Fatal(err)
	}
	check(report, wire+"extra|", 3, "")
	if err := os.Remove(md); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(md, 0700); err != nil {
		t.Fatal(err)
	}
	check(report, strings.Replace(wire, "npm", "bun", 1), 4, "failed|{\n")
	if after, err := os.ReadFile(saved); err != nil || string(before) != string(after) {
		t.Fatalf("previous digest replaced: %v", err)
	}
	if staged, err := filepath.Glob(filepath.Join(report[4], ".safe-publish.*")); err != nil || len(staged) != 0 {
		t.Fatalf("staging residue: %v, %v", staged, err)
	}
	if err := os.Remove(md); err != nil {
		t.Fatal(err)
	}
	check(drop, "end|end|", 0, "drop|dropped|")
	check(drop, "end|end|", 0, "drop|unchanged|")
	check(drop, "x|y|end|", 3, "")
	report[3], report[4] = "human", ""
	check(report, wire, 0, "review|ENTRY ")
	report[4] = dir + "/bad"
	if err := os.WriteFile(report[4], nil, 0600); err != nil {
		t.Fatal(err)
	}
	check(report, wire, 4, "failed|ENTRY ")
}

func TestNativeReview(t *testing.T) {
	home := t.TempDir()
	useRoots(t, home)
	t.Setenv("PATH", "/missing")
	args := []string{"host-allow", "review", "--no-audit"}
	nativeList(t, 1, "host-allow", "review", "--bad")
	nativeList(t, 0, args...)
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatal(entries, err)
	}
	config := home + "/.config/safe"
	if err := os.MkdirAll(config+"/run", 0700); err != nil {
		t.Fatal(err)
	}
	path := config + "/run/host-allow.json"
	if err := os.WriteFile(path, []byte(`{"packages":{"demo":{"version":"1"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	var out, diag strings.Builder
	check := func(want int) {
		out.Reset()
		diag.Reset()
		rc := nativeRun([]string{"--no-init", "host-allow", "review", "--no-audit", "--digest", "--json", "--json"}, &out, &diag)
		if rc != want || (want == 0) != strings.Contains(diag.String(), "nothing actionable") {
			t.Fatal(rc, diag.String())
		}
	}
	check(0)
	saved := config + "/audit/host-allow-digest.json"
	before, err := os.ReadFile(saved)
	if err != nil || string(before) != out.String() || !strings.Contains(out.String(), `"unaudited": 1`) {
		t.Fatal(out.String(), err)
	}
	md := config + "/audit/host-allow-digest.md"
	if err := os.Remove(md); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(md, 0700); err != nil {
		t.Fatal(err)
	}
	check(1)
	if !strings.Contains(out.String(), "demo") || !strings.Contains(diag.String(), "cannot publish") {
		t.Fatal(out.String(), diag.String())
	}
	if err := os.WriteFile(path, []byte("malformed"), 0600); err != nil {
		t.Fatal(err)
	}
	check(1)
	after, err := os.ReadFile(saved)
	if err != nil || string(before) != string(after) || out.Len() != 0 {
		t.Fatal(err, out.String())
	}
}
