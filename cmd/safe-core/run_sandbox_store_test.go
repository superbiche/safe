package main

import (
	"os"
	"strings"
	"testing"
)

func TestRetiredSandboxStore(t *testing.T) {
	dir := t.TempDir()
	file := dir + "/store"
	if err := os.WriteFile(file, []byte(`{"packages":{"end":{}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path, op, input string
	}{
		{file, "lookup", "end|end|"},
		{file, "lookup", "missing|end|"},
		{dir, "refresh", "end|v|2026-03-01|end|"},
		{dir, "remember", "pkg||2026-03-01|end|"},
	} {
		var out, diag strings.Builder
		in := strings.NewReader(strings.ReplaceAll(tc.input, "|", "\x00"))
		rc := run([]string{"run-config", "sandbox", tc.path, tc.op}, in, &out, &diag)
		if rc != 2 || in.Len() != len(tc.input) || out.Len() != 0 || diag.Len() != 0 {
			t.Errorf("%s: rc=%d unread=%d stdout=%q stderr=%q", tc.op, rc, in.Len(), out.String(), diag.String())
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 || entries[0].Name() != "store" {
		t.Fatal(entries, err)
	}
}
