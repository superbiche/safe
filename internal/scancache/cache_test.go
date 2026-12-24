package scancache

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const sample = `{"machine":"host","target":".","scan_mode":"deps","verdict":"WARN",
 "summary":{"packages_total":2},"cve_scan":{"critical":0,"high":0,"medium":0,"low":0,"findings":[]},
 "audit_totals":{"critical":1},"ecosystem_audits":[{"scanner":"npm-audit","status":"ok","critical":1,"total":1}],
 "tool_status":{"osv-scanner":{"status":"ok"},"grype":{"status":"ok"},"syft":{"status":"ok"}},"extra":{"vendor":"<tag>"}}`

var now = time.Unix(1800000000, 0)

func fixture(t *testing.T) (Entry, string, []byte) {
	t.Helper()
	entry := Entry{Request{"host", "."}, strings.Repeat("a", 64), filepath.Join(t.TempDir(), "cache")}
	if err := entry.Store([]byte(sample), now); err != nil {
		t.Fatal(err)
	}
	path, err := entry.Path()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return entry, path, raw
}

func TestLifetimeAndBinding(t *testing.T) {
	entry, path, raw := fixture(t)
	empty := entry
	empty.Target = ""
	if _, err := empty.Path(); err == nil {
		t.Fatal("accepted an empty logical target")
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
	if !bytes.Contains(raw, []byte(`"vendor": "<tag>"`)) {
		t.Fatal("extra evidence lost")
	}
	for seconds, age := range map[int]string{0: "0s", 59: "59s", 60: "1m", 3599: "59m", 3600: "1h 0m", 86399: "23h 59m"} {
		text, err := entry.Replay(raw, now.Add(time.Duration(seconds)*time.Second))
		if err != nil || !strings.HasPrefix(text, "[safe audit] scan cache hit ("+age+" old)") || !strings.Contains(text, "VERDICT: WARN\n\nDetails: "+path+"\n") {
			t.Fatal(seconds, text, err)
		}
	}
	for _, offset := range []time.Duration{-time.Second, 24 * time.Hour, 48 * time.Hour} {
		if _, err := entry.Replay(raw, now.Add(offset)); err == nil {
			t.Fatal(offset)
		}
	}
	for _, replacement := range [][2]string{
		{`"schema": 7`, `"schema": 6`}, {`"key": "a`, `"key": "b`}, {`"machine": "host"`, `"machine": "other"`},
		{`"mode": "deps"`, `"mode": "full"`}, {`"target": "."`, `"target": "/else"`},
		{`"created_epoch": 1800000000`, `"created_epoch": "08"`}, {`"created_epoch": 1800000000`, `"created_epoch": 1800000000.1`},
		{`"verdict": "WARN"`, `"verdict": "MAYBE"`}, {`"critical": 1`, `"critical": null`}, {`"critical": 1`, `"critical": 1,"critical":0`},
		{`"critical": 1`, `"Critical": 1`}, {`"high": 0`, `"high": "0"`}, {`"syft":`, `"other":`}, {`"status": "ok"`, `"status": "error"`},
		{`"scanner": "npm-audit"`, `"scanner": "govulncheck"`}, {`"scanner": "npm-audit"`, `"scanner": "composer-audit","evidence":"installed"`},
	} {
		changed := strings.Replace(string(raw), replacement[0], replacement[1], 1)
		if changed == string(raw) {
			t.Fatal("bad fixture", replacement)
		}
		if text, err := entry.Replay([]byte(changed), now); err == nil || text != "" {
			t.Error("accepted", replacement)
		}
	}
	if err := entry.Store(raw, now.Add(time.Hour)); err == nil {
		t.Fatal("refreshed cache on replay")
	}
}

func TestStoreCoverage(t *testing.T) {
	entry, path, original := fixture(t)
	for _, tc := range []struct {
		row string
		ok  bool
	}{
		{`"scanner":"govulncheck","status":"unsupported"`, false},
		{`"scanner":"composer-audit","status":"ok","evidence":"installed"`, false},
		{`"scanner":"composer-audit","status":"ok"`, false},
		{`"scanner":"composer-audit","status":"ok","evidence":"none"`, true},
		{`"scanner":"composer-audit","status":"ok","evidence":"lock"`, true},
		{`"scanner":"npm-audit","status":"partial"`, false},
		{`"scanner":"npm-audit","status":"error"`, false},
		{`"scanner":"npm-audit","status":"unsupported"`, true},
		{`"scanner":"npm-audit","status":"covered"`, true},
	} {
		data := strings.Replace(sample, `"scanner":"npm-audit","status":"ok"`, tc.row, 1)
		err := entry.Store([]byte(data), now)
		if (err == nil) != tc.ok {
			t.Fatal(tc.row, err)
		}
		current, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !tc.ok && !bytes.Equal(current, original) {
			t.Fatal("replaced a valid entry on failure")
		}
		original = current
	}
	// A reader holding the previous inode must still see that whole entry.
	reader, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if err := entry.Store([]byte(sample), now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	if _, err := got.ReadFrom(reader); err != nil || !bytes.Equal(got.Bytes(), original) {
		t.Fatal("original inode modified")
	}
	current, err := os.ReadFile(path)
	if err != nil || !json.Valid(current) || bytes.Equal(current, original) {
		t.Fatal("new entry missing")
	}
	files, err := os.ReadDir(entry.Directory)
	if err != nil || len(files) != 1 {
		t.Fatal("scratch leaked", files)
	}
}
