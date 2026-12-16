package main

import (
	"os"
	"strings"
	"testing"
)

func TestRunBlock(t *testing.T) {
	dir := t.TempDir()
	for file, body := range map[string]string{"store": `{"packages":{}}`, "input": "P\n@Org/*\nbad name\n"} {
		if err := os.WriteFile(dir+"/"+file, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		op, in, want string
		rc           int
	}{
		{"no", "", "", 2},
		{"import", "x|2026-03-01|end|", "", 3},
		{"add", "x|2026-03-01|end", "", 3},
		{"remove", "x|2026-02-29|end|", "", 3},
		{"add", "x@1|2026-03-01|end|", "", 3},
		{"add", " END |2026-03-01|end|", "add|end|1|end|", 0},
		{"remove", "END|2026-03-01|end|", "remove|end|0|end|", 0},
		{"import", "|2026-03-01|end|", "import||2|bad name|end|", 0},
	} {
		var out strings.Builder
		in := strings.NewReader(strings.ReplaceAll(tc.in, "|", "\x00"))
		if rc := runBlock([]string{tc.op, dir}, in, &out); rc != tc.rc || out.String() != strings.ReplaceAll(tc.want, "|", "\x00") {
			t.Errorf("%+v: %d %q", tc, rc, out.String())
		}
		if tc.rc == 0 {
			info, err := os.Stat(dir + "/candidate")
			if err != nil || info.Mode().Perm() != 0600 {
				t.Fatal(info, err)
			}
			if err := os.Remove(dir + "/candidate"); err != nil {
				t.Fatal(err)
			}
		} else if _, err := os.Stat(dir + "/candidate"); !os.IsNotExist(err) {
			t.Fatal("unexpected candidate")
		}
	}
}
