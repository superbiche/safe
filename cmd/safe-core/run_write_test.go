package main

import (
	"os"
	"strings"
	"testing"
)

func TestRunWrite(t *testing.T) {
	dir := t.TempDir()
	file, log := dir+"/candidate", dir+"/audit"
	if err := os.WriteFile(file, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		cmd  []string
		in   string
		rc   int
		want string
	}{
		{[]string{"append", "execution", "relative"}, "", 2, ""},
		{[]string{"append", "unknown", log}, "", 2, ""},
		{[]string{"append", "audit", log}, "ts|npx|v|tier|ctx|ok||end", 3, ""},
		{[]string{"append", "execution", log}, "a|b|c|d|extra|end|", 3, ""},
		{[]string{"append", "audit", log}, "ts|npx|v|tier|ctx|ok|end|end|", 0, "appended|audit|end|"},
		{[]string{"append", "execution", log}, "ts|end|1|npx|end|", 0, "appended|execution|end|"},
		{[]string{"edit", file, "save"}, "npx|end|", 3, ""},
		{[]string{"edit", file, "clear"}, "npx||end", 3, ""},
		{[]string{"edit", file, "retire"}, "uvx||end|", 3, ""},
		{[]string{"edit", file, "save"}, "npx|/p\nath.original|end|", 0, "edited|save|npx|end|"},
		{[]string{"edit", file, "clear"}, "npx||end|", 0, "edited|clear|npx|end|"},
		{[]string{"edit", file, "retire"}, "npx-volta||end|", 0, "edited|retire|npx-volta|end|"},
	} {
		in := strings.NewReader(strings.ReplaceAll(tc.in, "|", "\x00"))
		var out strings.Builder
		run := runHistory
		if tc.cmd[0] == "edit" {
			run = runConfig
		}
		if rc := run(tc.cmd, in, &out); rc != tc.rc || out.String() != strings.ReplaceAll(tc.want, "|", "\x00") {
			t.Errorf("%v: %d %q", tc.cmd, rc, out.String())
		}
	}
	if b, err := os.ReadFile(log); err != nil || strings.Count(string(b), "\n") != 2 {
		t.Fatal(string(b), err)
	}
}
