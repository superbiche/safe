package scanreport

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHistoryOrder(t *testing.T) {
	root := t.TempDir()
	if LastScan(root) != "none" {
		t.Fatal("empty history")
	}
	dir := filepath.Join(root, "host[1]")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	makeFile := func(name string, epoch int64) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
		stamp := time.Unix(epoch, 0)
		if err := os.Chtimes(path, stamp, stamp); err != nil {
			t.Fatal(err)
		}
		return path
	}
	old := makeFile("2026-01-01"+SBOMSuffix, 80)
	mid := makeFile("2026-02-01"+SBOMSuffix, 50)
	current := makeFile("2026-03-01"+SBOMSuffix, 20)
	if err := os.Symlink(current, filepath.Join(dir, "z"+SBOMSuffix)); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "zz"+SBOMSuffix), 0700); err != nil {
		t.Fatal(err)
	}
	if got := LastScan(root); got != "2026-01-01 (host[1])" {
		t.Fatal(got)
	}
	makeFile("other.json", 80)
	if got := LastScan(root); got != "other.json (host[1])" {
		t.Fatal(got)
	}
	for cutoff, want := range map[int64]string{49: "", 50: mid, 79: mid, 80: mid} {
		latest, prior, err := Pair(dir, &cutoff)
		if err != nil || latest != current || prior != want {
			t.Fatal(cutoff, latest, prior, err)
		}
	}
	if got, err := Prior(current, SBOMSuffix); err != nil || got != mid {
		t.Fatal(got, err)
	}
	if got, err := Prior(old, SBOMSuffix); err != nil || got != current {
		t.Fatal(got, err)
	}
	if got, err := Prior(filepath.Join(dir, "today"+ReportSuffix), ReportSuffix); err != nil || got != "" {
		t.Fatal(got, err)
	}
	if _, _, err := Pair(old, nil); err == nil {
		t.Fatal("file as history directory")
	}
}

func TestHistoricalDiff(t *testing.T) {
	old := Snapshot{Path: "before", SBOM: []byte(`{"components":[{"name":"a","version":"2"},{"name":"a","version":"1"},{"name":"a","version":"1"},{"name":"b"},{"name":"d","version":"1"}]}`), Report: []byte(`{"cve_scan":{"findings":[{"id":"old"}]}}`)}
	now := Snapshot{Path: "after", SBOM: []byte(`{"components":[{"name":"a","version":"2"},{"name":"a","version":"3"},{"name":"a","version":"3"},{"name":"b","version":"4"},{"name":"d"}]}`), Report: []byte(`{"cve_scan":{"findings":[{"id":"z"},{"id":"old"},{"id":"A"},{"id":"z"}]}}`)}
	log := []byte(`{"timestamp":"1970-01-01T00:00:09Z","package":"excluded"}
{"timestamp":"1970-01-01T01:00:10+01:00","runner":"npx","package":"pkg","version":"1"}
{"timestamp":"1970-01-01T00:00:11+0000","runner":"run","package":"pkg","version":"2"}`)
	want := `=== SAFE-AUDIT DIFF - local ===
Current:  after
Previous: before
Added:    4
Removed:  4
Changed:  4
  - a: 1 -> 2
  - a: 1 -> 3
  - a: 2 -> 3
  - d: 1 -> unknown
New CVEs: 2
  - A
  - z
Host-allow installs since previous snapshot:
  - 1970-01-01T01:00:10+01:00 npx pkg@1
  - 1970-01-01T00:00:11+0000 run pkg@2

`
	if got, err := Diff("local", old, now, log, 10); err != nil || got != want {
		t.Fatalf("%v\n%s", err, got)
	}
	now.Report = []byte("{")
	if got, err := Diff("local", old, now, nil, 0); err == nil || got != "" {
		t.Fatal(got, err)
	}
	old.Report = nil
	if got, err := Diff("local", old, now, append(log, '{'), 0); err != nil || !strings.HasSuffix(got, "New CVEs: 0\n\n") {
		t.Fatal(got, err)
	}
	for _, bad := range []string{"null", "{", `{} {}`, `{"components":[], "components":[]}`} {
		now.SBOM = []byte(bad)
		if got, err := Diff("local", old, now, nil, 0); err == nil || got != "" {
			t.Fatal(got, err)
		}
	}
}

func TestHostChangesCompareInstants(t *testing.T) {
	// Both representations at the autumn DST transition share a wall
	// clock but differ by one hour. The cutoff is inclusive.
	cutoff := time.Date(2026, 10, 25, 1, 30, 0, 0, time.UTC).Unix()
	for stamp, want := range map[string]bool{
		"2026-10-25T02:30:00+02:00": false,
		"2026-10-25T02:30:00+01:00": true,
		"2026-10-25T01:29:59Z":      false,
		"2026-10-25T01:30:00Z":      true,
		"2026-10-24T21:30:01-0400":  true,
		"2026-10-24T21:29:59-04:00": false,
	} {
		got := hostChanges([]byte(`{"timestamp":"`+stamp+`","runner":"npx","package":"pkg","version":"1"}`), cutoff)
		if (len(got) > 0) != want || want && got[0] != stamp+" npx pkg@1" {
			t.Errorf("%s: got %q, want inclusion %t", stamp, got, want)
		}
	}
}
