package fpreport

import (
	"os"
	"strings"
	"testing"
)

func TestNote(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/2026-01-02-_at_org_name-2.0.0.json"
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	input := `{"package":"@org/name","ecosystem":"npm","resolved_versions":["2.0.0"],"verdict":"BLOCK",
 "osv":{"classification":{"affecting":[{"id":"GHSA-1","severity":"high","fixed":"1.0.0"}],"remediated":[{"id":"GHSA-2","fixed":null}]}},
 "socket":{"status":"ok","note":"private-marker","raw":{"data":{"self":{"alerts":[{"name":"unwanted","severity":"high","category":"quality"}]}}}},
 "resolution":{"source":"private-marker","method":"exact","status":"ok"},"warn_causes":["osv_affecting"]}`
	note, err := Note([]byte(input), "@org/name@2.0.0", "fixture", "2026-01-02", dir, 20)
	if err != nil || strings.Contains(note, "private-marker") {
		t.Fatal(err)
	}
	for _, part := range []string{"fixture", "@org/name@2.0.0", "--ecosystem npm", "exact", "20", "BLOCK", "GHSA-1", "1.0.0", "GHSA-2", "no fixed version", "osv_affecting", "unwanted [high/quality]", path, "Nothing was auto-applied"} {
		if !strings.Contains(note, part) {
			t.Errorf("missing %q", part)
		}
	}
}
func TestIncompleteEvidence(t *testing.T) {
	for _, bad := range []string{"", "null", "[]", "{}", "{\xff}", `{"verdict":"GO","Verdict":"BLOCK"}`, `{"verdict":"GO"}{}`, `{"verdict":"BLOCK","resolved_versions":{}}`, `{"verdict":"WARN","osv":{"classification":{"affecting":[{}]}}}`, `{"verdict":"WARN","socket":{"status":"ok","raw":{"data":true}}}`} {
		if note, err := Note([]byte(bad), "demo", "agent", "today", "", 1); err == nil || note != "" {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestPendingScore(t *testing.T) {
	note, err := Note([]byte(`{"verdict":"WARN","socket":{"status":"pending"}}`), "demo", "agent", "today", "", 10)
	if err != nil || !strings.Contains(note, "Socket pending") || strings.Contains(note, "failed") {
		t.Fatal(err, note)
	}
}
