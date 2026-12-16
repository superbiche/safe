package main

import (
	"os"
	"strings"
	"testing"
)

func TestSandboxStoreFrame(t *testing.T) {
	dir := t.TempDir()
	file := dir + "/store"
	if err := os.WriteFile(file, []byte(`{"packages":{"end":{}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path, op, input string
		rc              int
		want            string
	}{
		{"relative", "lookup", "pkg|end|", 2, ""},
		{dir, "invalid", "end|", 2, ""},
		{file, "lookup", "end|end|", 0, "lookup|end|true|end|"},
		{file, "lookup", "missing|end|", 0, "lookup|missing|false|end|"},
		{file, "lookup", "pkg|end", 3, ""},
		{file, "lookup", "pkg||end|", 3, ""},
		{dir, "refresh", "missing|1|2026-03-01|end|", 3, ""},
		{dir, "remember", "pkg|1|end|", 3, ""},
		{dir, "remember", "pkg||2026-03-01|end|", 0, "remember|pkg|prepared|end|"},
		// A pre-existing candidate must never be reused.
		{dir, "refresh", "end|v|2026-03-01|end|", 3, ""},
	} {
		var out strings.Builder
		in := strings.NewReader(strings.ReplaceAll(tc.input, "|", "\x00"))
		rc := runConfig([]string{"sandbox", tc.path, tc.op}, in, &out)
		if rc != tc.rc || out.String() != strings.ReplaceAll(tc.want, "|", "\x00") {
			t.Errorf("%+v: rc=%d %q", tc, rc, out.String())
		}
	}
	if info, err := os.Stat(dir + "/candidate"); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
}
