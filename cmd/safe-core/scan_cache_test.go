package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCacheKeyFrame(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	var records strings.Builder
	for _, tool := range strings.Fields("osv-scanner syft grype npm composer cargo cargo-audit govulncheck pip-audit") {
		records.WriteString("tool\x00" + tool + "\x00\x00")
	}
	records.WriteString("root\x00" + dir + "\x00\x00")
	args := []string{"scan-cache", "key", "host", ".", dir}
	for _, suffix := range []string{"", "end", "filter\x0010\x000\x00", "tool\x00npm\x00\x00end\x00", "unknown\x00x\x00y\x00end\x00", "end\x00trailing", "lock\x00a\x00b\x00end\x00", "filter\x0010\x00-1\x00end\x00", "end\x00"} {
		var out bytes.Buffer
		rc := run(args, strings.NewReader(records.String()+suffix), &out, io.Discard)
		if suffix == "end\x00" {
			if rc != 0 || out.Len() != 130 || out.String()[64] != ':' {
				t.Fatal(rc, out.String())
			}
		} else if rc == 0 || out.Len() != 0 {
			t.Fatal(suffix, rc)
		}
	}
}

func TestCacheReplayUsesPrivateSnapshot(t *testing.T) {
	dir := t.TempDir()
	key := strings.Repeat("b", 64)
	report := filepath.Join(dir, "fresh")
	entry := filepath.Join(dir, key+".json")
	snapshot := filepath.Join(dir, "snapshot")
	doc := `{"machine":"host","target":".","scan_mode":"deps","summary":{"packages_total":0},"verdict":"GO","cve_scan":{"critical":0,"high":0,"medium":0,"low":0},"audit_totals":{"critical":0},"tool_status":{"osv-scanner":{"status":"ok"},"grype":{"status":"ok"},"syft":{"status":"ok"}},"ecosystem_audits":[]}`
	if err := os.WriteFile(report, []byte(doc), 0600); err != nil {
		t.Fatal(err)
	}
	call := func(action, k, p string, want int) string {
		t.Helper()
		var out bytes.Buffer
		rc := run([]string{"scan-cache", action, "host", ".", k, dir, p}, nil, &out, io.Discard)
		if rc != want || rc != 0 && out.Len() != 0 {
			t.Fatal(rc, out.String())
		}
		return out.String()
	}
	call("store", "../other", report, 2)
	call("store", key, report, 0)
	raw, err := os.ReadFile(entry)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(call("replay", key, snapshot, 0), "Details: "+entry) {
		t.Fatal("wrong display path")
	}
	call("replay", key, snapshot, 1)
	if err := os.Rename(entry, report); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(report, entry); err != nil {
		t.Fatal(err)
	}
	call("replay", key, snapshot+"2", 1)
	copy, err := os.ReadFile(snapshot)
	if err != nil || !bytes.Equal(raw, copy) {
		t.Fatal("snapshot changed")
	}
}
