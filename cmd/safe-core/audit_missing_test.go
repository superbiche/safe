package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditMissingCLI(t *testing.T) {
	frame := func(f ...string) string { return strings.Join(append(f, "end", ""), "\x00") }
	for _, tc := range []struct {
		args, input, prefix string
		rc                  int
	}{
		{"core batch 1", frame("local", "local", "", "syft"), "skip\x00", 0},
		{"core tty 1", frame("local", "local", "", "syft"), "ask\x00", 0},
		{"project tty 1", frame("local", "local", "", "npm"), "continue\x00", 0},
		{"project batch 0", frame("local", "local", ""), "continue\x00", 0},
		{"setup batch 0", frame("local", "local", "", "syft"), "fail\x00[safe audit] local missing: syft\x00", 0},
		{"recheck batch 0", frame("local", "local", ""), "continue\x00", 0},
		{"answer", frame("local", "y"), "continue\x00", 0},
		{"answer", frame("local", "synthetic unknown reply"), "skip\x00", 0},
		{"answer", frame("local", "y", "n"), "", 3},
		{"answer extra", "", "", 2},
		{"core batch 0", frame("local", "local\r", "", "syft"), "", 3},
		{"project tty 0", frame("local", "local", "a\nb", "npm"), "", 3},
		{"answer", "local\x00y\x00", "", 3},
		{"core batch 0", frame("local", "local", "", "x/y"), "", 3},
		{"core tty 0", frame("local", "local", "", "syft") + "trailing", "", 3},
		{"core other 0", frame("local", "local", ""), "", 2},
		{"project tty 2", frame("local", "local", ""), "", 2},
		{"none", frame("local"), "", 2},
	} {
		var out, diag strings.Builder
		got := run(append([]string{"audit-missing"}, strings.Fields(tc.args)...), strings.NewReader(tc.input), &out, &diag)
		s := out.String()
		if got != tc.rc || diag.Len() != 0 || strings.Contains(s, "synthetic unknown reply") ||
			got != 0 && s != "" || got == 0 && (!strings.HasPrefix(s, tc.prefix) || !strings.HasSuffix(s, "end\x00")) {
			t.Fatalf("%+v => %d, %q, %q", tc, got, s, diag.String())
		}
	}
	if auditMissing([]string{"answer"}, strings.NewReader(frame("host", "y")), failedDiscoveryWriter{}) != 3 {
		t.Fatal("ignored output error")
	}
}

func TestAuditMissingLookups(t *testing.T) {
	d := t.TempDir()
	cache := filepath.Join(d, "cache")
	list := filepath.Join(d, "list")
	if err := os.WriteFile(cache, []byte(`{"local":{"grype":"/not-on-this-host"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(list, []byte("npm\tdelegate\tnpm\tnpm\tuse\tself\t-\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d+"/npm", nil, 0700); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if rc := auditTools([]string{"missing-core", cache, "local"}, strings.NewReader(""), &out); rc != 0 || out.String() != "missing|osv-scanner syft" {
		t.Fatal(rc, out.String())
	}
	out.Reset()
	args := []string{"absent", list, d + "/machines", cache, "/absent"}
	if rc := auditTools(args, strings.NewReader(d+"\x00\x00npm\x00custom\x00end\x00"), &out); rc != 0 || out.String() != "custom\x00end\x00" {
		t.Fatal(rc, out.String())
	}
	out.Reset()
	if rc := auditTools(args, strings.NewReader(d+"\x00\x00bad/path\x00end\x00"), &out); rc != 3 || out.Len() != 0 {
		t.Fatal(rc, out.String())
	}
}
