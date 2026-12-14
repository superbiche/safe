package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditBatchCLI(t *testing.T) {
	const normal = `{"packages":[{"version":"1","name":"<a>"},{"version":"1","name":"<a>"}]}`
	for _, tc := range []struct {
		args, input, want, projection string
		rc                            int
	}{
		{"end\x00", normal, "verdict\x00ok", `[{"name":"<a>","version":"1"}]`, 0},
		{"--evidence\x00--state-dir\x00/x\xff\n\x00end\x00", `{"packages":[]}`, "evidence-state\x00ok", "[]", 0},
		{"--evidence\x00--state-dir\x00end\x00end\x00", `{"packages":[]}`, "evidence\x00ok", "[]", 0},
		{"--evidence\x00end\x00", strings.Replace(normal, "<a>", strings.Repeat("a", 215), 1), "evidence\x00too-long", "", 0},
		{"end\x00", `{"packages":[]}`, "verdict\x00invalid", "", 0},
		{"end\x00", normal + normal, "verdict\x00invalid", "", 0},
		{"end", normal, "", "", 3},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "input.json"), []byte(tc.input), 0600); err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		call := func() int {
			return run([]string{"audit-command", "scanner-batch", dir}, strings.NewReader(tc.args), &out, io.Discard)
		}
		want := tc.want
		if want != "" {
			want = "scanner-batch\x00" + want + "\x00end\x00"
		}
		if rc := call(); rc != tc.rc || out.String() != want {
			t.Fatalf("%q: %d %q", tc.args, rc, out.String())
		}
		path := filepath.Join(dir, "pkgs.json")
		b, err := os.ReadFile(path)
		if tc.projection == "" {
			if !os.IsNotExist(err) {
				t.Fatalf("unexpected projection %s: %v", b, err)
			}
			continue
		}
		if err != nil || string(b) != tc.projection+"\n" {
			t.Fatalf("%s, %v", b, err)
		}
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("projection not private")
		}
		out.Reset()
		if call() != 3 || out.Len() != 0 {
			t.Fatal("reused an existing projection")
		}
	}
}
