package projectlane

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func scanAt(at time.Time, critical int, gap string) *ReportScan {
	s := &ReportScan{Status: "completed", ReadAt: at.UTC().Format(time.RFC3339), Summary: &ScanSummary{SchemaVersion: 1, Critical: map[string]int{}, CoverageGaps: []ScanGap{}}}
	if critical > 0 {
		s.Summary.CriticalTotal, s.Summary.Critical = critical, map[string]int{"npm": critical}
	}
	if gap != "" {
		s.Summary.CoverageGaps = []ScanGap{{"osv-scanner", gap}}
	}
	return s
}

func failedScan(at time.Time, reason string) *ReportScan {
	return &ReportScan{Status: "not_completed", Reason: reason, ReadAt: at.UTC().Format(time.RFC3339)}
}

func newScanStore(t *testing.T) ScanStore {
	t.Helper()
	data := t.TempDir()
	if err := os.MkdirAll(data+"/scans", 0o700); err != nil {
		t.Fatal(err)
	}
	return ScanStore{Dir: data + "/scans", Data: data}
}

func TestAProjectIsScannedOnceADay(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	for name, tc := range map[string]struct {
		kept KeptScan
		own  time.Duration // the age of the operator's own scan, 0 for none
		of   string        // the project of that one, when it is another
		last time.Duration // the age of the scan that is reported, 0 for none
		due  bool
	}{
		"none":                              {due: true},
		"an earlier command's":              {kept: KeptScan{Last: scanAt(ago(3*time.Hour), 2, "")}, last: 3 * time.Hour},
		"a scanner is not installed":        {kept: KeptScan{Last: scanAt(ago(3*time.Hour), 2, "skipped")}, last: 3 * time.Hour},
		"a scanner failed":                  {kept: KeptScan{Last: scanAt(ago(3*time.Hour), 2, "error")}, last: 3 * time.Hour, due: true},
		"a scanner failed just now":         {kept: KeptScan{Last: scanAt(ago(time.Minute), 2, "error")}, last: time.Minute},
		"a day old":                         {kept: KeptScan{Last: scanAt(ago(24*time.Hour), 0, "")}, last: 24 * time.Hour, due: true},
		"of the future":                     {kept: KeptScan{Last: scanAt(ago(-2*time.Hour), 0, "")}, last: -2 * time.Hour, due: true},
		"the last one did not end":          {kept: KeptScan{Last: scanAt(ago(5*time.Hour), 0, ""), Failed: failedScan(ago(2*time.Hour), "timeout")}, last: 5 * time.Hour, due: true},
		"it did not end just now":           {kept: KeptScan{Failed: failedScan(ago(time.Minute), "timeout")}},
		"the operator's own":                {own: 2 * time.Hour, last: 2 * time.Hour},
		"the operator's own, the later one": {kept: KeptScan{Last: scanAt(ago(3*time.Hour), 2, ""), Failed: failedScan(ago(2*time.Hour+time.Minute), "timeout")}, own: 2 * time.Hour, last: 2 * time.Hour},
		"the operator's own, an older one":  {kept: KeptScan{Last: scanAt(ago(time.Hour), 2, "")}, own: 2 * time.Hour, last: time.Hour},
		"of another project":                {own: 2 * time.Hour, of: "/work/q", due: true},
	} {
		t.Run(name, func(t *testing.T) {
			s := newScanStore(t)
			tc.kept.Project = "/work/p"
			if err := s.Save(tc.kept); err != nil {
				t.Fatal(err)
			}
			if tc.own != 0 {
				if tc.of == "" {
					tc.of = "/work/p"
				}
				dir := filepath.Join(s.Data, "audit/results/host")
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				raw := `{"timestamp":"` + ago(tc.own).Local().Format(time.RFC3339) + `","target":".","project":"` + tc.of + `","strategy":"local-direct",
					"audit_totals":{"critical":0,"by_ecosystem":{}},"tool_status":{},"ecosystem_audits":[]}`
				if err := os.WriteFile(dir+"/x-scan.json", []byte(raw), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got := s.Known("/work/p", now)
			if got.Due(now) != tc.due || (got.Last == nil) != (tc.last == 0) || got.Last != nil && got.Last.ReadAt != ago(tc.last).Format(time.RFC3339) {
				t.Errorf("due %v, last %+v, failed %+v", got.Due(now), got.Last, got.Failed)
			}
		})
	}
}

func TestARecordThatIsNotOneIsNone(t *testing.T) {
	s := newScanStore(t)
	path, err := s.path("/work/p", ".json")
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"{", `{"project":"/work/q","last":{}}`, `{"project":"/work/p","last":{"status":"completed","read_at":"2026-12-24T18:03:09Z"}}`,
		`{"project":"/work/p","last":{"status":"not_completed","reason":"timeout","read_at":"2026-12-24T18:03:09Z"}}`} {
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := s.Known("/work/p", time.Now()); got.Last != nil || got.Failed != nil {
			t.Errorf("%s: %+v", raw, got)
		}
	}
}

func TestWhatIsKnownOfAScanIsOneLine(t *testing.T) {
	at := time.Date(2026, 12, 24, 18, 3, 9, 0, time.UTC)
	found := scanAt(at, 3, "partial")
	found.Summary.PrivateNpmFiltered, found.Summary.PrivateNpmOmitted = true, 4
	for _, tc := range []struct {
		kept           KeptScan
		current, first bool
		next, want     string
	}{
		{KeptScan{}, false, true, "a new one runs", "none of this project yet; a new one runs"},
		{KeptScan{Last: scanAt(at, 0, "")}, true, true, "", "the last one, of 2026-12-24 18:03 UTC, has no critical finding"},
		{KeptScan{Last: scanAt(at, 0, "")}, false, false, "", "the last one, of 2026-12-24 18:03 UTC, has no critical finding; the lockfile changed since"},
		{KeptScan{Last: found}, true, true, "", "the last one, of 2026-12-24 18:03 UTC, has critical findings: npm 3; scanner coverage: osv-scanner partial; that coverage is missing; " +
			"4 private-registry lockfile entry(ies) omitted from npm scanners so no private identity reaches public scanners; detail: safe audit repo-audit . --filter-private-npm"},
		// What was said once is not said at each command.
		{KeptScan{Last: found}, true, false, "", "the last one, of 2026-12-24 18:03 UTC, has critical findings: npm 3; detail: safe audit repo-audit . --filter-private-npm"},
		{KeptScan{Last: scanAt(at, 0, ""), Failed: failedScan(at.Add(time.Hour), "timeout")}, true, true, "",
			"the last one, of 2026-12-24 18:03 UTC, has no critical finding; the one of 2026-12-24 19:03 UTC did not complete (it ran past its bound)"},
		{KeptScan{Failed: failedScan(at, "interrupted")}, false, false, "", "the one of 2026-12-24 18:03 UTC did not complete (it was interrupted)"},
	} {
		if got := tc.kept.Line(tc.current, tc.first, tc.next); got != scanLinePrefix+tc.want {
			t.Errorf("got  %s\nwant %s%s", got, scanLinePrefix, tc.want)
		}
	}
}

func TestAScanIsToldOnceInFull(t *testing.T) {
	s, at := newScanStore(t), time.Now()
	kept := KeptScan{Project: "/work/p", Last: scanAt(at, 0, "")}
	if !s.FirstTold(kept) || s.FirstTold(kept) {
		t.Error("the same scan")
	}
	kept.Failed = failedScan(at, "failed")
	if !s.FirstTold(kept) || s.FirstTold(kept) {
		t.Error("the one that failed after it")
	}
}

func TestOneScanAtATimeForAProject(t *testing.T) {
	s := newScanStore(t)
	first, err := s.Claim("/work/p")
	if first == nil || err != nil {
		t.Fatal(first, err)
	}
	if second, err := s.Claim("/work/p"); second != nil || err != nil {
		t.Errorf("a second one: %v, %v", second, err)
	}
	if err := s.Save(KeptScan{Project: "/work/p", Failed: failedScan(time.Now().Add(-2*time.Hour), "interrupted")}); err != nil {
		t.Fatal(err)
	}
	if got := s.Known("/work/p", time.Now()); !got.Running || got.Failed != nil || got.Due(time.Now()) {
		t.Errorf("while it runs: %+v", got)
	}
	if other, err := s.Claim("/work/q"); other == nil || err != nil {
		t.Errorf("another project: %v, %v", other, err)
	}
	first.Close()
	if got := s.Known("/work/p", time.Now()); got.Running || got.Failed == nil || !got.Due(time.Now()) {
		t.Errorf("when it ended without a result: %+v", got)
	}
	if again, err := s.Claim("/work/p"); again == nil || err != nil {
		t.Errorf("after it: %v, %v", again, err)
	}
}

func TestTheProjectsWhoseLastScanDidNotEnd(t *testing.T) {
	s, now := newScanStore(t), time.Now()
	dir := t.TempDir()
	for name, kept := range map[string]KeptScan{
		"good": {Last: scanAt(now, 0, "")}, "bad": {Failed: failedScan(now, "timeout")}, "running": {Failed: failedScan(now, "interrupted")}, "gone": {Failed: failedScan(now, "timeout")},
	} {
		kept.Project = dir + "/" + name
		if name != "gone" {
			if err := os.Mkdir(kept.Project, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.Save(kept); err != nil {
			t.Fatal(err)
		}
	}
	claim, err := s.Claim(dir + "/running")
	if err != nil {
		t.Fatal(err)
	}
	defer claim.Close()
	got := s.Failed()
	if len(got) != 1 || !strings.HasPrefix(got[0].FailedLine(), "project scan of "+dir+"/bad: the one of ") {
		t.Errorf("%+v", got)
	}
}

func TestTheRecordOfAProjectNobodyWorksOnGoes(t *testing.T) {
	s, now := newScanStore(t), time.Now()
	for _, project := range []string{"/work/p", "/work/q"} {
		kept := KeptScan{Project: project, Last: scanAt(now, 0, "")}
		if err := s.Save(kept); err != nil {
			t.Fatal(err)
		}
		s.FirstTold(kept)
		if err := os.MkdirAll(s.Copy(project)+"/sub", 0o700); err != nil {
			t.Fatal(err)
		}
	}
	old, _ := s.path("/work/p", ".json")
	if err := os.Chtimes(old, now, now.Add(-31*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	s.Prune(now)
	if left, _ := filepath.Glob(s.Dir + "/*"); len(left) != 3 {
		t.Errorf("%v", left)
	}
	if got := s.Known("/work/q", now); got.Last == nil {
		t.Error("the other project's went too")
	}
}
