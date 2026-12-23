package main

import (
	"os"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/roots"
)

func TestRetiredHostStaging(t *testing.T) {
	home := t.TempDir()
	previous := loadRoots
	loadRoots = func() (roots.Roots, error) {
		t.Fatal("looked up roots for a retired staging request")
		return roots.Roots{}, os.ErrInvalid
	}
	t.Cleanup(func() { loadRoots = previous })
	for _, args := range [][]string{
		{"run-host-statement", "origin"},
		{"run-follow-ledger", "origin", "2026-03-01T00:00:00Z", ""},
		{"run-follow-edit", "reset", "origin"},
		{"run-follow-pin", "origin", "2026-03-01T00:00:00Z"},
		{"run-follow-collect", "origin", "2026-03-01T00:00:00Z"},
		{"run-follow-report", "origin", "preview"},
		{"run-follow-publish", home + "/follow-state.json", "origin", "2026-03-01T00:00:00Z"},
		{"run-host-import"}, {"run-host-export"},
		{"run-host-allow", "add", home}, {"run-host-allow", "update", home},
		{"run-host-allow", "remove", home}, {"run-host-allow", "import", home},
		{"run-signed-export", "prepare", "origin", "2026-03-01T00:00:00Z"},
		{"run-signed-export", "publish", "host-allow", "origin", home},
		{"run-signed-export", "publish", "private-registries", "origin", home},
	} {
		in := strings.NewReader("private-marker")
		var out, diag strings.Builder
		if rc := run(args, in, &out, &diag); rc != 2 || in.Len() != len("private-marker") || out.Len() != 0 || strings.Contains(diag.String(), "private-marker") {
			t.Fatalf("%v: rc=%d, remaining=%d, stdout=%q, stderr=%q", args, rc, in.Len(), out.String(), diag.String())
		}
	}
	if files, err := os.ReadDir(home); err != nil || len(files) != 0 {
		t.Fatal(files, err)
	}
}

func TestNativeHostExport(t *testing.T) {
	home := t.TempDir()
	useRoots(t, home)
	dir := home + "/.config/safe/run"
	out, _ := nativeList(t, 0, "host-allow", "export")
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 || !strings.Contains(out, "safe-host-allow-export/1") {
		t.Fatalf("cold export: %s %v %v", out, entries, err)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(file, raw string) {
		t.Helper()
		if err := os.WriteFile(dir+"/"+file+".json", []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("host-allow", `{"packages":{"z":{"version":"1","reason":"old"},"a":{"version":"2"}}}`)
	write("install-known", `{"packages":{"npm:dep":{"verdict":"GO","version":"1"}},"closure_confirmed":42}`)
	for _, cfg := range []string{`{}`, `{"install":{"project_lane":"false"}}`, `{"install":{"project_lane":false}} {}`, `{"install":{"Project_Lane":false}}`} {
		write("config", cfg)
		nativeList(t, 1, "host-allow", "export")
	}
	write("config", `{"install":{"project_lane":false}}`)
	out, _ = nativeList(t, 0, "--no-init", "host-allow", "export", "--json")
	if !strings.Contains(out, `"name": "dep"`) || strings.Contains(out, "reason") || strings.Index(out, `"z"`) >= strings.Index(out, `"a"`) {
		t.Fatal(out)
	}
	for _, raw := range []string{`{"packages":{},"packages":{}}`, "", `{"packages":{"x":1}}`} {
		write("host-allow", raw)
		nativeList(t, 1, "host-allow", "export")
	}
}
