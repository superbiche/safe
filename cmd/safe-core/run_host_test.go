package main

import (
	"os"
	"strings"
	"testing"
)

func TestRunHost(t *testing.T) {
	dir := t.TempDir()
	const raw = `{"packages":{"Mixed":{},"mixed":{}}}`
	if err := os.WriteFile(dir+"/store", []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	check := func(op, path, words string, rc int, reply string) {
		t.Helper()
		var out strings.Builder
		in := strings.NewReader(strings.ReplaceAll(words, "|", "\x00"))
		if got := runHost([]string{op, path}, in, &out); got != rc || out.String() != strings.ReplaceAll(reply, "|", "\x00") {
			t.Fatalf("%s => %d %q", op, got, out.String())
		}
		if b, err := os.ReadFile(dir + "/store"); err != nil || string(b) != raw {
			t.Fatal("modified original")
		}
	}
	const add = "end|1.2.3|sha|npm|2026-03-01||end|"
	check("add", "rel", add, 2, "")
	check("follow", dir, add, 2, "")
	check("add", dir, strings.TrimSuffix(add, "|"), 3, "")
	check("update", dir, add, 3, "")
	check("remove", dir, "Mixed|extra|end|", 3, "")
	if _, err := os.Stat(dir + "/candidate"); !os.IsNotExist(err) {
		t.Fatal("candidate on failure")
	}
	check("add", dir, add, 0, "host-allow|add|end|3|end|")
	if info, err := os.Stat(dir + "/candidate"); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
	check("remove", dir, "Mixed|end|", 3, "")
	if err := os.Remove(dir + "/candidate"); err != nil {
		t.Fatal(err)
	}
	check("remove", dir, "Mixed|end|", 0, "host-allow|remove|Mixed|1|end|")
	if err := os.Remove(dir + "/candidate"); err != nil {
		t.Fatal(err)
	}
	check("update", dir, "Mixed|1!2.0|sha|python|2026-03-01|{}|end|", 0, "host-allow|update|Mixed|2|end|")
}

func TestRunHostImportCandidate(t *testing.T) {
	dir := t.TempDir()
	const store = `{"packages":{"other":{}}}`
	if err := os.WriteFile(dir+"/store", []byte(store), 0600); err != nil {
		t.Fatal(err)
	}
	const grant = "end|1!2.0|sha|py|2024-02-29||"
	check := func(s string, want int) {
		t.Helper()
		var reply strings.Builder
		rc := runHost([]string{"import", dir}, strings.NewReader(strings.ReplaceAll(s, "|", "\x00")), &reply)
		if rc != want || (rc != 0 && reply.Len() != 0) || (rc == 0 && reply.String() != "host-allow\x00import\x00end\x002\x00end\x00") {
			t.Fatalf("%d %q", rc, reply.String())
		}
	}
	for _, rest := range []string{"end|", "|end|", "{}|end|", "null|extra|end|", "null|end"} {
		check(grant+rest, 3)
	}
	check(grant+"null|end|", 0)
	check(grant+"null|end|", 3)
	if got, err := os.ReadFile(dir + "/store"); err != nil || string(got) != store {
		t.Fatal(err, string(got))
	}
	if info, err := os.Stat(dir + "/candidate"); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal(err, info)
	}
}
