package main

import (
	"os"
	"strings"
	"testing"
)

func TestRunHostExport(t *testing.T) {
	const empty = `{"packages":{}}`
	const frame = "2026-03-01\x00" + empty + "\x00" + empty + "\x00[]\x00end\x00"
	const reply = "host-export\x00" + `{"schema":"safe-host-allow-export/1","exported":"2026-03-01","packages":{},"install_allowances":[],"closure_allowances":[]}` + "\x00end\x00"
	for _, tc := range []struct {
		args  []string
		frame string
		rc    int
		out   string
	}{
		{nil, frame, 0, reply},
		{[]string{"extra"}, frame, 2, ""},
		{nil, frame + "end\x00", 3, ""},
		{nil, strings.TrimSuffix(frame, "\x00"), 3, ""},
		{nil, strings.Replace(frame, "03-01", "02-30", 1), 3, ""},
		{nil, strings.Replace(frame, empty, `{"packages":{"end":false}}`, 1), 3, ""},
	} {
		var out strings.Builder
		if rc := runHostExport(tc.args, strings.NewReader(tc.frame), &out); rc != tc.rc || out.String() != tc.out {
			t.Errorf("got %d %q", rc, out.String())
		}
	}
}

func TestRunSignedExport(t *testing.T) {
	const v1 = `{"schema":"safe-host-allow-export/1","exported":"2026-03-01","packages":{},"install_allowances":[],"closure_allowances":[]}`
	const v2 = `{"schema":"safe-host-allow-export/2","exported":"2026-03-01","packages":{},"install_allowances":[],"closure_allowances":[],"host":"end","exported_at":"2026-03-01T00:00:00Z"}`
	prep := []string{"prepare", "end", "2026-03-01T00:00:00Z"}
	pub := []string{"publish", "host-allow", "end", t.TempDir()}
	large := strings.Repeat("x", 160000)
	frame := v2 + "\n\x00" + large + "\n\x00end\x00"
	for _, tc := range []struct {
		args  []string
		frame string
		rc    int
		reply string
	}{
		{nil, "", 2, ""}, {prep, "", 3, ""}, {prep, "{}\x00end\x00", 1, ""},
		{prep, v1 + "\x00end\x00", 0, "signed-host\x00" + v2 + "\x00end\x00"},
		{pub, frame + "junk", 3, ""}, {pub, "end\x00", 3, ""}, {pub, "{}\x00sig\x00end\x00", 1, ""},
		{pub, frame, 0, "published\x00host-allow\x00end\x00end\x00"},
	} {
		var out strings.Builder
		if rc := runSignedExport(tc.args, strings.NewReader(tc.frame), &out); rc != tc.rc || out.String() != tc.reply {
			t.Fatalf("%v: %d %q", tc.args, rc, out.String())
		}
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
