package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestAuditHistory(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	call := func(want int, args ...string) string {
		t.Helper()
		var out, diag bytes.Buffer
		if rc := run(append([]string{"audit-history"}, args...), nil, &out, &diag); rc != want || want != 0 && out.Len() != 0 {
			t.Fatal(args, rc, want, out.String(), diag.String())
		}
		return out.String()
	}
	call(2)
	call(2, "since", "")
	call(2, "since", "2-1w")
	if got := call(0, "since", "08w"); got != "date\x008 weeks ago\x00end\x00" {
		t.Fatal(got)
	}
	if got := call(0, "since", "last Sunday"); got != "date\x00last Sunday\x00end\x00" {
		t.Fatal(got)
	}
	call(2, "status", dir, "relative", "1")
	call(2, "diff", dir, "local", "invalid")
	call(2, "diff", dir, "local", "", "extra")
	status := func() string { return call(0, "status", dir, dir, "1") }
	if !strings.HasSuffix(status(), "machines:       1 (1 local, 0 ssh)\nscanners:       none detected\nlast scan:      none\n") {
		t.Fatal(status())
	}
	write("machines.json", `{"machines":{"a":{"type":"local"},"b":{"type":"ssh"}}}`)
	write("tools.json", `{"a":{"z":"x","a":"x"},"b":{"a":"x","b":null}}`)
	if got := call(0, "diff", dir, "local", ""); got != "empty" {
		t.Fatal(got)
	}
	write("sbom/local/2026-01-01-sbom.cdx.json", `{"components":[]}`)
	if got := call(0, "diff", dir, "local", ""); got != "no-previous" {
		t.Fatal(got)
	}
	write("sbom/local/2026-02-01-sbom.cdx.json", `{"components":[{"name":"new"}]}`)
	if got := call(0, "diff", dir, "local", "0"); got != "no-previous" {
		t.Fatal(got)
	}
	if got := call(0, "diff", dir, "local", ""); !strings.Contains(got, "Added:    1\n") {
		t.Fatal(got)
	}
	report := write("results/local/2026-02-01-scan.json", "{}")
	want := "safe audit 1\nconfig: " + dir + "\ndata:   " + dir + "\n\nmachines:       2 (1 local, 1 ssh)\nscanners:       a, z\nlast scan:      2026-02-01 (local)\n"
	if got := status(); got != want {
		t.Fatalf("%q", got)
	}
	write("machines.json", "{")
	write("tools.json", "{")
	if !strings.Contains(status(), "machines:       0 (0 local, 0 ssh)\nscanners:       none detected\n") {
		t.Fatal(status())
	}
	other := filepath.Join(dir, "results/local/2026-01-01-scan.json")
	if err := os.Symlink(report, other); err != nil {
		t.Fatal(err)
	}
	call(3, "diff", dir, "local", "")
	if err := os.Remove(other); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(other, 0600); err != nil {
		t.Fatal(err)
	}
	call(3, "diff", dir, "local", "")
}
