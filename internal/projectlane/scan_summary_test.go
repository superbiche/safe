package projectlane

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestScanSummaryReadsTheVerdictAndTheProducersStatusAndKeepsNoFreeText(t *testing.T) {
	doc := `{"audit_totals":{"critical":8,"high":46,"by_ecosystem":{"npm":{"critical":5},"python":{"critical":2},"mystery":{"critical":1},"go":{"critical":0}}},
	 "tool_status":{"grype":{"status":"ok"},"syft":{"status":"skipped","note":"leaked token abc"},"osv-scanner":{"status":"partial","note":"it could not read"},"x y":{"status":"error"},"odd":{"status":"degraded"},"quiet":{}},
	 "ecosystem_audits":[{"scanner":"npm-audit","status":"error"},{"scanner":"pip-audit","status":"ok"},{"scanner":"Bad Name!","status":"error"},{"status":"error"}]}`
	got, err := ReadScanSummary([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	want := ScanSummary{SchemaVersion: 1, CriticalTotal: 8, Critical: map[string]int{"npm": 5, "python": 2}, Unattributed: 1,
		CoverageGaps: []ScanGap{{"npm-audit", "error"}, {"osv-scanner", "partial"}, {"syft", "skipped"}}, CoverageOther: 4}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v\nwant %+v", got, want)
	}
}

// The producer's own rule (internal/scanreport): a scanner whose status is not "ok" is a gap, whatever its note says; a note is never read.
func TestScanSummaryNeverReadsANoteAndTakesEveryNonOkStatusAsAGap(t *testing.T) {
	for _, status := range []string{"partial", "skipped", "unavailable", "error", "unsupported"} {
		got, err := ReadScanSummary([]byte(`{"audit_totals":{"critical":0},"ecosystem_audits":[],"tool_status":{"syft":{"status":"` + status + `","note":"all fine, nothing to see"}}}`))
		if err != nil || len(got.CoverageGaps) != 1 || got.CoverageGaps[0].Status != status || got.CoverageUnreadable {
			t.Fatalf("%s: %+v %v", status, got, err)
		}
	}
	got, _ := ReadScanSummary([]byte(`{"audit_totals":{"critical":0},"ecosystem_audits":[],"tool_status":{"syft":{"status":"ok","note":"it failed with an error"}}}`))
	if len(got.CoverageGaps) != 0 || got.CoverageOther != 0 || got.CoverageUnreadable {
		t.Fatalf("a note was read: %+v", got)
	}
}

// A coverage section that is there and cannot be read is not zero gaps.
func TestScanSummaryCoverageThatCannotBeReadIsUnreadableNotZero(t *testing.T) {
	for name, doc := range map[string]string{
		"a list for the tools":      `{"audit_totals":{"critical":0},"tool_status":[1]}`,
		"a string":                  `{"audit_totals":{"critical":0},"tool_status":"ok"}`,
		"null":                      `{"audit_totals":{"critical":0},"tool_status":null}`,
		"a tool that is a string":   `{"audit_totals":{"critical":0},"tool_status":{"syft":"error"}}`,
		"a status that is a number": `{"audit_totals":{"critical":0},"tool_status":{"syft":{"status":3}}}`,
		"audits that are an object": `{"audit_totals":{"critical":0},"ecosystem_audits":{"a":1}}`,
		"an audit that is a number": `{"audit_totals":{"critical":0},"ecosystem_audits":[1]}`,
	} {
		got, err := ReadScanSummary([]byte(doc))
		if err != nil || !got.CoverageUnreadable {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
	// a result with no coverage section is coverage nobody can read (the producer writes both on every result)
	for name, doc := range map[string]string{
		"neither section":     `{"audit_totals":{"critical":0}}`,
		"no tool status":      `{"audit_totals":{"critical":0},"ecosystem_audits":[]}`,
		"no ecosystem audits": `{"audit_totals":{"critical":0},"tool_status":{}}`,
	} {
		if got, _ := ReadScanSummary([]byte(doc)); !got.CoverageUnreadable {
			t.Errorf("%s read as complete coverage: %+v", name, got)
		}
	}
	if got, _ := ReadScanSummary([]byte(`{"audit_totals":{"critical":0},"tool_status":{},"ecosystem_audits":[]}`)); got.CoverageUnreadable || len(got.CoverageGaps) != 0 {
		t.Errorf("two empty sections are no gap: %+v", got)
	}
}

func TestScanSummaryBreakdownThatDoesNotAddUpIsUnattributed(t *testing.T) {
	for name, doc := range map[string]string{
		"no breakdown":   `{"audit_totals":{"critical":3}}`,
		"does not add":   `{"audit_totals":{"critical":3,"by_ecosystem":{"npm":{"critical":1}}}}`,
		"not an object":  `{"audit_totals":{"critical":3,"by_ecosystem":[1]}}`,
		"negative count": `{"audit_totals":{"critical":3,"by_ecosystem":{"npm":{"critical":-3}}}}`,
	} {
		got, err := ReadScanSummary([]byte(doc))
		if err != nil || got.Unattributed != 3 || len(got.Critical) != 0 {
			t.Fatalf("%s: %+v %v", name, got, err)
		}
	}
	// the cve_scan total is read when audit_totals has none (the gate's own fallback)
	if got, err := ReadScanSummary([]byte(`{"cve_scan":{"critical":2}}`)); err != nil || got.CriticalTotal != 2 || got.Unattributed != 2 {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestScanSummaryWithoutAVerdictIsNoSummary(t *testing.T) {
	for _, doc := range []string{``, `[]`, `{`, `{}`, `{"audit_totals":{"critical":"2"}}`, `{"audit_totals":{"critical":-1}}`, `{"audit_totals":{"critical":null}}`,
		`{"audit_totals":{"critical":1},"audit_totals":{"critical":2}}`, "\xef\xbb\xbf"} {
		if _, err := ReadScanSummary([]byte(doc)); err == nil {
			t.Fatalf("%q was read as a verdict", doc)
		}
	}
}

func TestScanSummaryBoundsTheFailureNames(t *testing.T) {
	status := `{`
	for i := 0; i < 30; i++ {
		if i > 0 {
			status += ","
		}
		status += `"s` + string(rune('a'+i%26)) + string(rune('a'+i/26)) + `":{"status":"error"}`
	}
	status += `}`
	got, err := ReadScanSummary([]byte(`{"audit_totals":{"critical":0},"tool_status":` + status + `}`))
	if err != nil || len(got.CoverageGaps) != maxScanFailures || got.CoverageOther != 10 {
		t.Fatalf("%d %d %v", len(got.CoverageGaps), got.CoverageOther, err)
	}
}

func TestScanSummaryReadsPrivateNpmFilter(t *testing.T) {
	got, err := ReadScanSummary([]byte(`{"audit_totals":{"critical":1,"by_ecosystem":{"composer":{"critical":1}}},"tool_status":{},"ecosystem_audits":[],"private_npm_filter":{"filtered":true,"omitted":2}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !got.PrivateNpmFiltered || got.PrivateNpmOmitted != 2 || got.Critical["composer"] != 1 || got.CoverageUnreadable {
		t.Fatalf("filtered summary = %+v", got)
	}
	got2, err := ReadScanSummary([]byte(`{"audit_totals":{"critical":0},"tool_status":{},"ecosystem_audits":[],"private_npm_filter":{"filtered":false,"omitted":0}}`))
	if err != nil || got2.PrivateNpmFiltered || got2.PrivateNpmOmitted != 0 || got2.CoverageUnreadable {
		t.Fatalf("unfiltered summary = %+v %v", got2, err)
	}
	got3, err := ReadScanSummary([]byte(`{"audit_totals":{"critical":0},"tool_status":{},"ecosystem_audits":[],"private_npm_filter":{"filtered":"yes","omitted":-1}}`))
	if err != nil || !got3.CoverageUnreadable || got3.PrivateNpmFiltered {
		t.Fatalf("malformed filter block must mark coverage unreadable: %+v %v", got3, err)
	}
}

func TestScanSummaryTreatsCoveredEcosystemAuditAsNonGap(t *testing.T) {
	doc := `{"audit_totals":{"critical":0,"by_ecosystem":{}},"tool_status":{"osv-scanner":{"status":"ok"},"syft":{"status":"ok"},"grype":{"status":"ok"}},"ecosystem_audits":[{"scanner":"npm-audit","status":"ok","root":"."},{"scanner":"npm-audit","status":"covered","root":"packages/ui","covered_by":".","note":"covered by the workspace root's lockfile"},{"scanner":"npm-audit","status":"covered","root":"packages/web","covered_by":".","note":"covered by the workspace root's lockfile"}]}`
	got, err := ReadScanSummary([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.CoverageGaps) != 0 || got.CoverageOther != 0 || got.CoverageUnreadable {
		t.Fatalf("covered workspace members must not be a coverage gap: %+v", got)
	}

	mixed := `{"audit_totals":{"critical":0,"by_ecosystem":{}},"tool_status":{"osv-scanner":{"status":"ok"}},"ecosystem_audits":[{"scanner":"npm-audit","status":"ok","root":"."},{"scanner":"npm-audit","status":"covered","root":"packages/ui","covered_by":"."},{"scanner":"npm-audit","status":"unsupported","root":"examples/solo"}]}`
	gotMixed, err := ReadScanSummary([]byte(mixed))
	if err != nil {
		t.Fatal(err)
	}
	wantMixed := []ScanGap{{Scanner: "npm-audit", Status: "unsupported"}}
	if !reflect.DeepEqual(gotMixed.CoverageGaps, wantMixed) || gotMixed.CoverageOther != 0 || gotMixed.CoverageUnreadable {
		t.Fatalf("mixed workspace summary = %+v, want gaps %+v", gotMixed, wantMixed)
	}

	// tool_status does not accept "covered" as non-gap: it stays counted in CoverageOther.
	coreCovered := `{"audit_totals":{"critical":0,"by_ecosystem":{}},"tool_status":{"osv-scanner":{"status":"covered"}},"ecosystem_audits":[]}`
	gotCore, err := ReadScanSummary([]byte(coreCovered))
	if err != nil {
		t.Fatal(err)
	}
	if len(gotCore.CoverageGaps) != 0 || gotCore.CoverageOther != 1 || gotCore.CoverageUnreadable {
		t.Fatalf("tool_status covered must be counted as CoverageOther: %+v", gotCore)
	}
}

func TestLockfilePublishedMatchesExactJudgedSHA256(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	other := "sha256:" + strings.Repeat("b", 64)
	judged := []byte(`{"target":"` + digest + `","baseline":"none"}`)

	if !LockfilePublished(judged, digest, digest) {
		t.Fatalf("matching sha256 digest before and after must be published")
	}
	for name, tc := range map[string]struct {
		raw           []byte
		before, after string
	}{
		"changed during":        {judged, digest, other},
		"changed before":        {judged, other, other},
		"changed and reverted":  {judged, other, digest},
		"absent before":         {judged, "absent", digest},
		"unreadable target":     {[]byte(`{"target":"unreadable","baseline":"none"}`), "unreadable", "unreadable"},
		"short hex target":      {[]byte(`{"target":"sha256:abcd"}`), "sha256:abcd", "sha256:abcd"},
		"missing target":        {[]byte(`{"baseline":"none"}`), digest, digest},
		"null target":           {[]byte(`{"target":null}`), digest, digest},
		"malformed judged.json": {[]byte(`{`), digest, digest},
		"nil judged.json":       {nil, digest, digest},
		"repeated target":       {[]byte(`{"target":"` + other + `","target":"` + digest + `"}`), digest, digest},
	} {
		if LockfilePublished(tc.raw, tc.before, tc.after) {
			t.Errorf("%s: expected LockfilePublished=false", name)
		}
	}
}

func TestAssembleAndRenderReportScanCompleted(t *testing.T) {
	// Clean scan: 0 lines
	cleanRaw := []byte(`{"audit_totals":{"critical":0,"by_ecosystem":{}},"tool_status":{"syft":{"status":"ok"}},"ecosystem_audits":[]}`)
	doc, err := AssembleReportScan(cleanRaw, "", true)
	if err != nil {
		t.Fatal(err)
	}
	if doc.Status != "completed" || doc.Reason != "" || doc.Summary == nil || !doc.LockfilePublished {
		t.Fatalf("clean doc = %+v", doc)
	}
	lines, err := RenderReportScan(doc)
	if err != nil || len(lines) != 0 {
		t.Fatalf("clean render = %q, %v", lines, err)
	}

	// Critical findings sorted by ecosystem + unattributed + coverage gaps + coverage_other + coverage_unreadable + private filter + lockfile not published
	richRaw := []byte(`{"audit_totals":{"critical":4,"by_ecosystem":{"python":{"critical":1},"npm":{"critical":2},"mystery":{"critical":1}}},` +
		`"tool_status":{"syft":{"status":"skipped","note":"ghp_secret"},"osv-scanner":{"status":"partial","note":"bad"},"bad name\u001b[31m":{"status":"skipped"},"grype":{"status":"ok","note":"it failed with an error"}},` +
		`"ecosystem_audits":[{"scanner":"pip-audit","status":"error"},{"scanner":"npm-audit","status":"ok"}],` +
		`"private_npm_filter":{"filtered":true,"omitted":2}}`)
	doc, err = AssembleReportScan(richRaw, "", false)
	if err != nil {
		t.Fatal(err)
	}
	lines, err = RenderReportScan(doc)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"safe: project lane: project scan: 2 private-registry lockfile entry(ies) omitted from npm scanners so no private identity reaches public scanners",
		"safe: project lane: project scan: critical findings: npm 2, python 1, 1 not attributed to an ecosystem; detail: safe audit repo-audit . --filter-private-npm",
		"safe: project lane: project scan: scanner coverage: osv-scanner partial, pip-audit error, syft skipped, 1 other; that coverage is missing",
		"safe: project lane: project scan: the lockfile it read is not the one this command published",
	}
	if !reflect.DeepEqual(lines, want) {
		t.Fatalf("lines:\n%v\nwant:\n%v", lines, want)
	}
	for _, line := range lines {
		if strings.Contains(line, "ghp_secret") || strings.Contains(line, "\x1b") {
			t.Fatalf("free text or escape leaked: %q", line)
		}
	}

	// Round-trip through JSON and ParseReportScan
	encoded, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseReportScan(encoded)
	if err != nil {
		t.Fatalf("ParseReportScan round-trip failed: %v", err)
	}
	lines2, err := RenderReportScan(parsed)
	if err != nil || !reflect.DeepEqual(lines2, want) {
		t.Fatalf("round-trip render mismatch: %v, %v", lines2, err)
	}
}

func TestRenderReportScanCoverageUnreadableVariants(t *testing.T) {
	// Unreadable alone (no coverage sections)
	doc, err := AssembleReportScan([]byte(`{"audit_totals":{"critical":0}}`), "", true)
	if err != nil {
		t.Fatal(err)
	}
	lines, err := RenderReportScan(doc)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"safe: project lane: project scan: scanner coverage could not be read; that coverage is unknown"}
	if !reflect.DeepEqual(lines, want) {
		t.Fatalf("got %q, want %q", lines, want)
	}

	// Gaps + unreadable rest
	doc, err = AssembleReportScan([]byte(`{"audit_totals":{"critical":0},"tool_status":{"syft":{"status":"skipped"}},"ecosystem_audits":[1]}`), "", true)
	if err != nil {
		t.Fatal(err)
	}
	lines, err = RenderReportScan(doc)
	if err != nil {
		t.Fatal(err)
	}
	want = []string{"safe: project lane: project scan: scanner coverage: syft skipped; the rest of it could not be read; that coverage is missing"}
	if !reflect.DeepEqual(lines, want) {
		t.Fatalf("got %q, want %q", lines, want)
	}

	// Breakdown mismatch (whole total unattributed, no private filter)
	doc, err = AssembleReportScan([]byte(`{"audit_totals":{"critical":3,"by_ecosystem":{"npm":{"critical":1}}},"tool_status":{},"ecosystem_audits":[]}`), "", true)
	if err != nil {
		t.Fatal(err)
	}
	lines, err = RenderReportScan(doc)
	if err != nil {
		t.Fatal(err)
	}
	want = []string{"safe: project lane: project scan: critical findings: 3 not attributed to an ecosystem; detail: safe audit repo-audit ."}
	if !reflect.DeepEqual(lines, want) {
		t.Fatalf("got %q, want %q", lines, want)
	}
}

func TestAssembleAndRenderReportScanNotCompleted(t *testing.T) {
	for reason, msg := range ScanReasonMessages {
		doc, err := AssembleReportScan(nil, reason, true)
		if err != nil {
			t.Fatalf("%s: %v", reason, err)
		}
		if doc.Status != "not_completed" || doc.Reason != reason || doc.Summary != nil || !doc.LockfilePublished {
			t.Fatalf("%s: unexpected doc %+v", reason, doc)
		}
		lines, err := RenderReportScan(doc)
		if err != nil {
			t.Fatalf("%s: %v", reason, err)
		}
		want := []string{"safe: project lane: project scan: did not complete (" + msg + "); the project's other ecosystems were not reported"}
		if !reflect.DeepEqual(lines, want) {
			t.Fatalf("%s: got %q, want %q", reason, lines, want)
		}
	}

	// Lockfile not published adds the second line on not_completed too
	doc, err := AssembleReportScan(nil, "failed", false)
	if err != nil {
		t.Fatal(err)
	}
	lines, err := RenderReportScan(doc)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"safe: project lane: project scan: did not complete (it failed); the project's other ecosystems were not reported",
		"safe: project lane: project scan: the lockfile it read is not the one this command published",
	}
	if !reflect.DeepEqual(lines, want) {
		t.Fatalf("got %q, want %q", lines, want)
	}

	// Missing or malformed rawResult with empty reason produces no_result
	for name, raw := range map[string][]byte{
		"nil":       nil,
		"empty":     {},
		"malformed": []byte(`{`),
		"no totals": []byte(`{}`),
	} {
		doc, err := AssembleReportScan(raw, "", true)
		if err != nil || doc.Status != "not_completed" || doc.Reason != "no_result" || doc.Summary != nil {
			t.Errorf("%s: got %+v, %v", name, doc, err)
		}
	}

	// Unknown reason is rejected
	if _, err := AssembleReportScan(nil, "made_up", true); err == nil {
		t.Fatalf("unknown reason was accepted")
	}
}

func TestParseReportScanStrictlyRejectsInvalidDocuments(t *testing.T) {
	// Valid without schema_version (omitted) and without private_npm_* fields
	validMinimal := `{"status":"completed","reason":"","summary":{"critical_total":1,"critical":{"npm":1},"unattributed":0,"coverage_gaps":[],"coverage_other":0,"coverage_unreadable":false},"lockfile_published":true}`
	doc, err := ParseReportScan([]byte(validMinimal))
	if err != nil || doc.Summary.SchemaVersion != 1 {
		t.Fatalf("valid minimal rejected: %+v, %v", doc, err)
	}

	// Too many gaps (> maxScanFailures)
	var manyGaps []string
	for i := 0; i < maxScanFailures+1; i++ {
		manyGaps = append(manyGaps, `{"scanner":"s`+string(rune('a'+i%26))+string(rune('a'+i/26))+`","status":"error"}`)
	}
	tooMany := `{"status":"completed","reason":"","summary":{"critical_total":0,"critical":{},"unattributed":0,"coverage_gaps":[` + strings.Join(manyGaps, ",") + `],"coverage_other":0,"coverage_unreadable":false},"lockfile_published":true}`

	cases := map[string]string{
		"empty":                    ``,
		"two docs":                 validMinimal + "\n" + validMinimal,
		"array":                    `[]`,
		"bad status":               `{"status":"ok","reason":"","summary":null,"lockfile_published":true}`,
		"missing lockfile_pub":     `{"status":"not_completed","reason":"failed","summary":null}`,
		"null lockfile_pub":        `{"status":"not_completed","reason":"failed","summary":null,"lockfile_published":null}`,
		"unknown top field":        `{"status":"not_completed","reason":"failed","summary":null,"lockfile_published":true,"extra":1}`,
		"case variant key":         `{"Status":"not_completed","reason":"failed","summary":null,"lockfile_published":true}`,
		"repeated member":          `{"status":"not_completed","reason":"failed","reason":"timeout","summary":null,"lockfile_published":true}`,
		"not_completed bad reason": `{"status":"not_completed","reason":"unknown","summary":null,"lockfile_published":true}`,
		"not_completed empty rsn":  `{"status":"not_completed","reason":"","summary":null,"lockfile_published":true}`,
		"not_completed with sum":   `{"status":"not_completed","reason":"failed","summary":{},"lockfile_published":true}`,
		"completed null summary":   `{"status":"completed","reason":"","summary":null,"lockfile_published":true}`,
		"completed with reason":    `{"status":"completed","reason":"failed","summary":{"critical_total":0,"critical":{},"unattributed":0,"coverage_gaps":[],"coverage_other":0,"coverage_unreadable":false},"lockfile_published":true}`,
		"escape in ecosystem":      `{"status":"completed","reason":"","summary":{"critical_total":1,"critical":{"npm\u001b":1},"unattributed":0,"coverage_gaps":[],"coverage_other":0,"coverage_unreadable":false},"lockfile_published":true}`,
		"unknown ecosystem":        `{"status":"completed","reason":"","summary":{"critical_total":1,"critical":{"ruby":1},"unattributed":0,"coverage_gaps":[],"coverage_other":0,"coverage_unreadable":false},"lockfile_published":true}`,
		"negative count":           `{"status":"completed","reason":"","summary":{"critical_total":-1,"critical":{},"unattributed":0,"coverage_gaps":[],"coverage_other":0,"coverage_unreadable":false},"lockfile_published":true}`,
		"float count":              `{"status":"completed","reason":"","summary":{"critical_total":1.5,"critical":{},"unattributed":0,"coverage_gaps":[],"coverage_other":0,"coverage_unreadable":false},"lockfile_published":true}`,
		"null count":               `{"status":"completed","reason":"","summary":{"critical_total":null,"critical":{},"unattributed":0,"coverage_gaps":[],"coverage_other":0,"coverage_unreadable":false},"lockfile_published":true}`,
		"null coverage_unreadable": `{"status":"completed","reason":"","summary":{"critical_total":0,"critical":{},"unattributed":0,"coverage_gaps":[],"coverage_other":0,"coverage_unreadable":null},"lockfile_published":true}`,
		"bad private_npm_filtered": `{"status":"completed","reason":"","summary":{"critical_total":0,"critical":{},"unattributed":0,"coverage_gaps":[],"coverage_other":0,"coverage_unreadable":false,"private_npm_filtered":"yes"},"lockfile_published":true}`,
		"neg private_npm_omitted":  `{"status":"completed","reason":"","summary":{"critical_total":0,"critical":{},"unattributed":0,"coverage_gaps":[],"coverage_other":0,"coverage_unreadable":false,"private_npm_filtered":true,"private_npm_omitted":-1},"lockfile_published":true}`,
		"bad scanner name":         `{"status":"completed","reason":"","summary":{"critical_total":0,"critical":{},"unattributed":0,"coverage_gaps":[{"scanner":"Bad!","status":"error"}],"coverage_other":0,"coverage_unreadable":false},"lockfile_published":true}`,
		"bad scanner status":       `{"status":"completed","reason":"","summary":{"critical_total":0,"critical":{},"unattributed":0,"coverage_gaps":[{"scanner":"syft","status":"ok"}],"coverage_other":0,"coverage_unreadable":false},"lockfile_published":true}`,
		"extra gap key":            `{"status":"completed","reason":"","summary":{"critical_total":0,"critical":{},"unattributed":0,"coverage_gaps":[{"scanner":"syft","status":"error","note":"leak"}],"coverage_other":0,"coverage_unreadable":false},"lockfile_published":true}`,
		"extra summary key":        `{"status":"completed","reason":"","summary":{"critical_total":0,"critical":{},"unattributed":0,"coverage_gaps":[],"coverage_other":0,"coverage_unreadable":false,"note":"leak"},"lockfile_published":true}`,
		"bad schema version":       `{"status":"completed","reason":"","summary":{"schema_version":2,"critical_total":0,"critical":{},"unattributed":0,"coverage_gaps":[],"coverage_other":0,"coverage_unreadable":false},"lockfile_published":true}`,
		"too many gaps":            tooMany,
	}
	for name, raw := range cases {
		if _, err := ParseReportScan([]byte(raw)); err == nil {
			t.Errorf("%s: accepted invalid document %q", name, raw)
		}
	}
}

func TestPreflightCoverage(t *testing.T) {
	for name, tc := range map[string]struct{ raw, want string }{
		"clean":       {`{"tool_status":{"a":{},"b":{"status":"ok","note":"failure"}},"ecosystem_audits":[{"status":"covered"}]}`, ""},
		"missing":     {`{}`, "scanner coverage could not be read; that coverage is unknown"},
		"null status": {`{"tool_status":{"a":{"status":null}},"ecosystem_audits":[]}`, "scanner coverage could not be read; that coverage is unknown"},
		"mixed":       {`{"tool_status":{"a":{"status":"partial"},"b":{"status":23}},"ecosystem_audits":[{"scanner":"a","status":"partial"}]}`, "scanner coverage: a partial; the rest of it could not be read; that coverage is missing"},
		"sorted":      {`{"tool_status":{"z":{"status":"unsupported"},"a":{"status":"unavailable"}},"ecosystem_audits":[{"scanner":"a","status":"skipped"},{"scanner":"x","status":"error"}]}`, "scanner coverage: a skipped, a unavailable, x error, z unsupported; that coverage is missing"},
		"unknown":     {`{"tool_status":{"a":{"status":"covered"},"bad name":{"status":"error"}},"ecosystem_audits":[{"Scanner":"wrong","status":"partial"},{"status":"unknown"}]}`, "scanner coverage: 4 other; that coverage is missing"},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := PreflightCoverage([]byte(tc.raw))
			if err != nil || got != tc.want {
				t.Fatalf("got %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

// Ticket 2417: one scan document gives one coverage line, whichever gate reads it, also past the bound on the named gaps.
func TestEveryReaderBoundsTheNamedGapsAlike(t *testing.T) {
	for _, tc := range []struct{ named, unnamed, wantNamed, wantOther int }{
		{maxScanFailures - 1, 0, maxScanFailures - 1, 0},
		{maxScanFailures, 0, maxScanFailures, 0},
		{maxScanFailures + 1, 0, maxScanFailures, 1},
		{maxScanFailures + 6, 2, maxScanFailures, 8},
	} {
		tools := map[string]any{}
		for i := 0; i < tc.named; i++ {
			tools[fmt.Sprintf("s%02d", i)] = map[string]string{"status": "error"}
		}
		for i := 0; i < tc.unnamed; i++ {
			tools[fmt.Sprintf("Not a name %d", i)] = map[string]string{"status": "error"}
		}
		raw, err := json.Marshal(map[string]any{"tool_status": tools, "ecosystem_audits": []any{}, "audit_totals": map[string]int{"critical": 0}})
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for i := 0; i < tc.wantNamed; i++ {
			names = append(names, fmt.Sprintf("s%02d error", i))
		}
		if tc.wantOther > 0 {
			names = append(names, fmt.Sprintf("%d other", tc.wantOther))
		}
		want := "scanner coverage: " + strings.Join(names, ", ") + "; that coverage is missing"

		if got, err := PreflightCoverage(raw); err != nil || got != want {
			t.Errorf("%d+%d: PreflightCoverage = %q, %v; want %q", tc.named, tc.unnamed, got, err, want)
		}
		scan, err := ReadInstallScan(bytes.NewReader(raw), false)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, got := scan.Preflight("npm"); got != want {
			t.Errorf("%d+%d: Preflight = %q; want %q", tc.named, tc.unnamed, got, want)
		}
		doc, err := AssembleReportScan(raw, "", true)
		if err != nil {
			t.Fatal(err)
		}
		if lines, err := RenderReportScan(doc); err != nil || len(lines) != 1 || lines[0] != scanLinePrefix+want {
			t.Errorf("%d+%d: RenderReportScan = %q, %v; want %q", tc.named, tc.unnamed, lines, err, want)
		}
	}
}

func TestScopedCritical(t *testing.T) {
	const mixed = `{"rust":{"critical":3},"unknown label":{"critical":2},"npm":{"critical":1},"python":{"critical":0},"go":{"critical":null},"composer":{"critical":4}}`
	for _, tc := range []struct {
		scope  string
		want   int
		others string
	}{
		{"npm", 3, "rust, composer"},
		{"composer", 6, "rust, npm"},
		{"rust", 5, "npm, composer"},
		{"python", 2, "rust, npm, composer"},
		{"go", 2, "rust, npm, composer"},
	} {
		got, names, ok := ScopedCritical([]byte(mixed), tc.scope, 10)
		if !ok || got != tc.want || strings.Join(names, ", ") != tc.others {
			t.Errorf("%s: got %d %v %v", tc.scope, got, names, ok)
		}
	}
	for _, doc := range []string{`{}`, `{"npm":{},"composer":{"critical":null}}`} {
		if got, names, ok := ScopedCritical([]byte(doc), "npm", 0); !ok || got != 0 || len(names) != 0 {
			t.Errorf("empty counts: %d %v %v", got, names, ok)
		}
	}
}

func TestScopedCriticalNeverSubtractsPartialCounts(t *testing.T) {
	for _, raw := range []string{``, `null`, `[]`, `{}`, `{"go":{"critical":2}}`, `{"go":{"critical":4}}`,
		`{"go":{"critical":3},"npm":{"critical":-1},"rust":{"critical":1}}`,
		`{"go":{"critical":3},"npm":false}`, `{"go":{"critical":3},"npm":{"critical":false}}`,
		`{"go":{"critical":3},"go":{}}`, `{"go":{"critical":0,"critical":3}}`,
		`{"go":{"critical":3}} {}`, `{"go":{"Critical":3}}`, `{"go":{"critical":"3"}}`,
		`{"go":{"critical":1.5},"npm":{"critical":1.5}}`,
		`{"go":{"critical":9223372036854775807},"rust":{"critical":9223372036854775807},"npm":{"critical":5}}`,
	} {
		if got, names, ok := ScopedCritical([]byte(raw), "npm", 3); ok || got != 3 || len(names) != 0 {
			t.Errorf("%s: %d %v %v", raw, got, names, ok)
		}
	}
}
