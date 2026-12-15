package main

import (
	"os"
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
