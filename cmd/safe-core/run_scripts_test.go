package main

import (
	"os"
	"strings"
	"testing"
)

func TestRunScripts(t *testing.T) {
	dir := t.TempDir()
	const original = `{"packages":{"Mixed":{},"mixed":{}}}`
	for name, data := range map[string]string{"store": original, "scripts": `{"postinstall":"` + strings.Repeat("x", 160000) + `"}`} {
		if err := os.WriteFile(dir+"/"+name, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(args []string, words string, code int, want string) {
		t.Helper()
		var out strings.Builder
		in := strings.NewReader(strings.ReplaceAll(words, "|", "\x00"))
		if got := runScripts(args, in, &out); got != code || out.String() != strings.ReplaceAll(want, "|", "\x00") {
			t.Errorf("%v => %d %q", args, got, out.String())
		}
		if b, err := os.ReadFile(dir + "/store"); err != nil || string(b) != original {
			t.Fatal("snapshot changed")
		}
	}
	add, remove := []string{"add", dir}, []string{"remove", dir}
	check([]string{"add", "relative"}, "", 2, "")
	check([]string{"update", dir}, "", 2, "")
	check(add, "end|1.2.3|sha|2026-03-01|end", 3, "")
	check(add, "end|1.2.3||2026-03-01|end|", 3, "")
	check(remove, "end|extra|end|", 3, "")
	if _, err := os.Stat(dir + "/candidate"); !os.IsNotExist(err) {
		t.Fatal("candidate on failure")
	}
	check(add, "end|1.2.3|sha|2026-03-01|end|", 0, "scripts-allow|add|end|end|")
	if info, err := os.Stat(dir + "/candidate"); err != nil || info.Mode().Perm() != 0600 || info.Size() < 160000 {
		t.Fatal(info, err)
	}
	check(remove, "Mixed|end|", 3, "")
	if err := os.Remove(dir + "/candidate"); err != nil {
		t.Fatal(err)
	}
	check(remove, "Mixed|end|", 0, "scripts-allow|remove|Mixed|end|")
}
