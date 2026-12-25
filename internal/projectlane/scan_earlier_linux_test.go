package projectlane

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTheLastCompleteScanStandsForADay(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	scan := func(at time.Time, status, gap string) *ReportScan {
		s := &ReportScan{Status: status, ReadAt: at.Format(time.RFC3339), LockfilePublished: true}
		if status == "not_completed" {
			s.Reason = "timeout"
			return s
		}
		s.Summary = &ScanSummary{SchemaVersion: 1, CriticalTotal: 2, Critical: map[string]int{"npm": 2}, CoverageGaps: []ScanGap{}}
		if gap != "" {
			s.Summary.CoverageGaps = []ScanGap{{"osv-scanner", gap}}
		}
		return s
	}
	// audits is what the auditor keeps: `safe audit repo-audit .`, run by hand.
	audits := func(data, project string, at time.Time) {
		dir := filepath.Join(data, "audit/results/host")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		raw := `{"timestamp":"` + at.Local().Format(time.RFC3339) + `","target":".","project":"` + project + `","strategy":"local-direct",
			"audit_totals":{"critical":0,"by_ecosystem":{}},"tool_status":{},"ecosystem_audits":[]}`
		if err := os.WriteFile(dir+"/"+at.Format(time.DateOnly)+"-scan.json", []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	hours := func(n int) time.Time { return now.Add(-time.Duration(n) * time.Hour) }
	for name, tc := range map[string]struct {
		reports []*ReportScan // oldest first, nil for a command that did not scan
		kept    map[string]time.Time
		want    time.Time
		digest  string
	}{
		"none":                       {},
		"an earlier command's":       {reports: []*ReportScan{scan(hours(3), "completed", ""), nil}, want: hours(3), digest: "sha256:lock"},
		"a scanner is not installed": {reports: []*ReportScan{scan(hours(3), "completed", "skipped")}, want: hours(3), digest: "sha256:lock"},
		"a scanner failed":           {reports: []*ReportScan{scan(hours(3), "completed", "error")}},
		"it did not end":             {reports: []*ReportScan{scan(hours(5), "completed", ""), scan(hours(3), "not_completed", "")}, want: hours(5), digest: "sha256:lock"},
		"a day old":                  {reports: []*ReportScan{scan(hours(24), "completed", "")}},
		"carried by a later report, it does not age": {reports: []*ReportScan{scan(hours(25), "completed", "")}},
		"of the future":                     {reports: []*ReportScan{scan(hours(-2), "completed", "")}},
		"the operator's own":                {kept: map[string]time.Time{"/work/p": hours(2)}, want: hours(2)},
		"the operator's own, the later one": {reports: []*ReportScan{scan(hours(3), "completed", "")}, kept: map[string]time.Time{"/work/p": hours(2)}, want: hours(2)},
		"of another project":                {kept: map[string]time.Time{"/work/q": hours(2)}},
	} {
		t.Run(name, func(t *testing.T) {
			store, data := reportData(t)
			for _, s := range tc.reports {
				raw, err := json.Marshal(ReportDocument{SchemaVersion: 1, Scan: s, Lockfiles: ReportLockfiles{TargetSHA256: "sha256:lock"}})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := store.Write("/work/p", raw, now); err != nil {
					t.Fatal(err)
				}
			}
			for project, at := range tc.kept {
				audits(data, project, at)
			}
			got, digest := store.EarlierScan("/work/p", now)
			if tc.want.IsZero() {
				if got != nil {
					t.Fatalf("got %+v, want none", got)
				}
				return
			}
			if got == nil || got.ReadAt != tc.want.Format(time.RFC3339) || digest != tc.digest {
				t.Fatalf("got %+v, %q; want the one of %s, %q", got, digest, tc.want, tc.digest)
			}
		})
	}
}

func TestAnEarlierScanIsOneLine(t *testing.T) {
	doc, err := AssembleReportScan([]byte(`{"audit_totals":{"critical":3,"by_ecosystem":{"npm":{"critical":2},"go":{"critical":1}}},
		"tool_status":{"osv-scanner":{"status":"partial"}},"ecosystem_audits":[],"private_npm_filter":{"filtered":true,"omitted":4}}`), "", false)
	if err != nil {
		t.Fatal(err)
	}
	doc.Earlier, doc.ReadAt = true, "2026-12-24T18:03:09Z"
	lines, err := RenderReportScan(doc)
	want := "safe: project lane: project scan: the one of 2026-12-24 18:03 UTC stands for a day; critical findings: go 1, npm 2; scanner coverage: osv-scanner partial; that coverage is missing; the lockfile changed since; a new one: safe audit repo-audit . --filter-private-npm"
	if err != nil || len(lines) != 1 || lines[0] != want {
		t.Fatalf("got %v, %q", err, strings.Join(lines, "\n"))
	}
	doc.Summary, doc.LockfilePublished = &ScanSummary{SchemaVersion: 1}, true
	if lines, _ = RenderReportScan(doc); len(lines) != 1 || lines[0] != "safe: project lane: project scan: the one of 2026-12-24 18:03 UTC stands for a day; no critical finding; a new one: safe audit repo-audit ." {
		t.Fatalf("got %q", lines)
	}
	doc.ReadAt = "yesterday\x1b"
	if _, err := RenderReportScan(doc); err == nil {
		t.Fatal("a time outside its grammar was printed")
	}
}
