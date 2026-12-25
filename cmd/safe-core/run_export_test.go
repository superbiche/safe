package main

import (
	"os"
	"strings"
	"testing"
)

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
