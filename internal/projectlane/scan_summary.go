package projectlane

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/strictjson"
)

// The project lane reports the totals from repo-audit (ticket 1639).
// Both install paths read scanner coverage from status words alone.
// Scanner notes are free text and never enter a coverage warning.

// ScanEcosystems is the scan's known set, as `by_ecosystem` names it.
var ScanEcosystems = []string{"composer", "go", "npm", "python", "rust"}

var scannerName = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,31}$`)

// maxScanFailures bounds the scanners a coverage line names; readCoverage counts the rest as "other", for every reader of a scan.
const maxScanFailures = 20

// ScanSummary is what a scan result says that a report may keep.
type ScanSummary struct {
	SchemaVersion int `json:"schema_version"`
	// CriticalTotal is the scan's own total of critical findings.
	CriticalTotal int `json:"critical_total"`
	// Critical is the count per ecosystem of the known set (only those above zero).
	Critical map[string]int `json:"critical"`
	// Unattributed are the critical findings not attributed to an ecosystem of the known set: those of any other key, or all of them
	// when the document has no breakdown, or one that does not add up to the total.
	Unattributed int `json:"unattributed"`
	// CoverageGaps are the scanners whose status is not "ok" (or "covered" on an ecosystem audit row, where an enclosing workspace root's
	// ok audit covers that member), as the scanner's name and the status WORD, from the closed list ScanStatuses. No note is read. CoverageOther
	// counts a gap whose name does not read as one, whose status is another word, or that does not fit the bound. CoverageUnreadable is
	// true when a coverage section is there and cannot be read: that is not zero gaps.
	CoverageGaps       []ScanGap `json:"coverage_gaps"`
	CoverageOther      int       `json:"coverage_other"`
	CoverageUnreadable bool      `json:"coverage_unreadable"`
	// PrivateNpmFiltered and PrivateNpmOmitted reflect the auditor's
	// private_npm_filter block when repo-audit ran with --filter-private-npm
	// and omitted registered private npm entries from npm scanners.
	PrivateNpmFiltered bool `json:"private_npm_filtered,omitempty"`
	PrivateNpmOmitted  int  `json:"private_npm_omitted,omitempty"`
}

// ScanGap is a scanner that did not give its whole coverage.
type ScanGap struct {
	Scanner string `json:"scanner"`
	Status  string `json:"status"`
}

// ScanStatuses is the closed list of the producer's gap statuses: every non-covered status the real scan writes for a scanner (a tool of
// the scan's core, or an ecosystem's audit). "covered" on an ecosystem_audits row is skipped beside "ok" and never enters CoverageGaps.
// tests/contract/lane_auditor.sh holds this list to the statuses of the scan's own results, taken from fixtures; the project lane's scan
// summary validation and stderr rendering use this same list directly.
var ScanStatuses = map[string]bool{"partial": true, "skipped": true, "unavailable": true, "error": true, "unsupported": true}

// ScanReasonMessages is the closed list of reasons why a project-lane scan did not complete, mapped to the fixed wording rendered on stderr.
var ScanReasonMessages = map[string]string{
	"no_audit":    "the scanner beside safe is not installed",
	"no_timeout":  "there is no timeout utility to bound it",
	"timeout":     "it ran past its bound",
	"failed":      "it failed",
	"no_result":   "it left no readable result",
	"interrupted": "it was interrupted",
}

const scanLinePrefix = "safe: project lane: project scan: "

var sha256Digest = regexp.MustCompile(`\Asha256:[0-9a-f]{64}\z`)

func isKnownScanEcosystem(name string) bool {
	for _, eco := range ScanEcosystems {
		if eco == name {
			return true
		}
	}
	return false
}

// ErrNoVerdict: the document is not one that carries a verdict.
var ErrNoVerdict = errors.New("the scan result carries no verdict")

// ReadScanSummary reads a scan result document.
func ReadScanSummary(raw []byte) (ScanSummary, error) {
	summary := ScanSummary{SchemaVersion: 1, Critical: map[string]int{}, CoverageGaps: []ScanGap{}}
	members, err := strictjson.ParseObject(raw)
	if err != nil {
		return summary, ErrNoVerdict
	}
	var totals, cve scanRow
	if v := members["audit_totals"]; len(v) != 0 && json.Unmarshal(v, &totals) != nil {
		return summary, ErrNoVerdict
	}
	if v := members["cve_scan"]; len(v) != 0 && json.Unmarshal(v, &cve) != nil {
		return summary, ErrNoVerdict
	}
	total, _, ok := scanCount(totals, cve, "critical")
	if !ok {
		return summary, ErrNoVerdict
	}
	summary.CriticalTotal = total
	summary.Unattributed = total
	if totals != nil {
		for _, row := range criticalBreakdown(totals["by_ecosystem"], total) {
			summary.Critical[row.name] = row.count
			summary.Unattributed -= row.count
		}
	}
	summary.readCoverage(members)
	if raw, present := members["private_npm_filter"]; present {
		var pf struct {
			Filtered *bool `json:"filtered"`
			Omitted  *int  `json:"omitted"`
		}
		if json.Unmarshal(raw, &pf) != nil || pf.Filtered == nil || pf.Omitted == nil || *pf.Omitted < 0 {
			summary.CoverageUnreadable = true
		} else if *pf.Filtered {
			summary.PrivateNpmFiltered = true
			summary.PrivateNpmOmitted = *pf.Omitted
		}
	}
	return summary, nil
}

type ecosystemCritical struct {
	name  string
	count int
}

// criticalBreakdown returns only positive, known counts in the producer's
// order. Callers start with the whole total unattributed. On any error
// they must subtract nothing, even if earlier rows were readable.
// The enclosing document has already passed strict JSON validation.
func criticalBreakdown(raw []byte, total int) []ecosystemCritical {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if token, err := dec.Token(); err != nil || token != json.Delim('{') {
		return nil
	}
	rows := make([]ecosystemCritical, 0, len(ScanEcosystems))
	remaining := total
	for dec.More() {
		key, err := dec.Token()
		name, ok := key.(string)
		var entry map[string]json.RawMessage
		if err != nil || !ok || dec.Decode(&entry) != nil || entry == nil {
			return nil
		}
		var n int
		// An absent or null critical count contributes zero, as in repo-audit.
		if value, present := entry["critical"]; present && json.Unmarshal(value, &n) != nil {
			return nil
		}
		if n < 0 || n > remaining {
			return nil
		}
		remaining -= n
		if n > 0 && isKnownScanEcosystem(name) {
			rows = append(rows, ecosystemCritical{name, n})
		}
	}
	if remaining != 0 {
		return nil
	}
	return rows
}

// ScopedCritical splits a validated scan total for a legacy install or
// projected lockfile. Only a known, different ecosystem can reduce the gate.
func ScopedCritical(raw []byte, scope string, total int) (gating int, others []string, ok bool) {
	if total < 0 || !isKnownScanEcosystem(scope) || strictjson.ExactDocument(raw) != nil {
		return total, nil, false
	}
	rows := criticalBreakdown(raw, total)
	if rows == nil {
		return total, nil, false
	}
	gating = total
	for _, row := range rows {
		if row.name != scope {
			gating -= row.count
			others = append(others, row.name)
		}
	}
	return gating, others, true
}

// LockfilePublished reports whether the lockfile digest taken before and after the scan matches the sha256 digest of the judged lockfile
// recorded in judged.json.
func LockfilePublished(judgedRaw []byte, before, after string) bool {
	if len(judgedRaw) == 0 {
		return false
	}
	members, err := strictjson.ParseObject(judgedRaw)
	if err != nil {
		return false
	}
	rawTarget, ok := members["target"]
	if !ok {
		return false
	}
	target, ok := decodeStrictString(rawTarget)
	if !ok {
		return false
	}
	return sha256Digest.MatchString(target) && before == target && after == target
}

// AssembleReportScan builds the ReportScan document for a project-lane scan.
// When reason is non-empty, it must be a member of ScanReasonMessages and produces a not_completed document with summary null.
// When reason is empty, rawResult is read via ReadScanSummary; when rawResult is empty or carries no verdict, it produces a not_completed
// document with reason "no_result".
func AssembleReportScan(rawResult []byte, reason string, lockfilePublished bool) (ReportScan, error) {
	if reason != "" {
		if _, ok := ScanReasonMessages[reason]; !ok {
			return ReportScan{}, fmt.Errorf("unknown scan reason %q", reason)
		}
		return ReportScan{
			Status:            "not_completed",
			Reason:            reason,
			Summary:           nil,
			LockfilePublished: lockfilePublished,
		}, nil
	}
	if len(rawResult) == 0 {
		return ReportScan{
			Status:            "not_completed",
			Reason:            "no_result",
			Summary:           nil,
			LockfilePublished: lockfilePublished,
		}, nil
	}
	summary, err := ReadScanSummary(rawResult)
	if err != nil {
		return ReportScan{
			Status:            "not_completed",
			Reason:            "no_result",
			Summary:           nil,
			LockfilePublished: lockfilePublished,
		}, nil
	}
	doc := ReportScan{
		Status:            "completed",
		Reason:            "",
		Summary:           &summary,
		LockfilePublished: lockfilePublished,
	}
	if err := ValidateReportScan(doc); err != nil {
		return ReportScan{}, err
	}
	return doc, nil
}

// ValidateReportScan holds every token of a ReportScan document to its closed list, grammar and bounds.
func ValidateReportScan(doc ReportScan) error {
	if doc.ReadAt != "" && !goodStamp(doc.ReadAt) || doc.Earlier && (doc.ReadAt == "" || doc.Status != "completed") {
		return errors.New("a token outside its grammar")
	}
	switch doc.Status {
	case "completed":
		if doc.Reason != "" || doc.Summary == nil {
			return errors.New("a token outside its grammar")
		}
		s := doc.Summary
		if s.SchemaVersion != 1 {
			return errors.New("a token outside its grammar")
		}
		if s.CriticalTotal < 0 || s.Unattributed < 0 || s.CoverageOther < 0 || s.PrivateNpmOmitted < 0 {
			return errors.New("a token outside its grammar")
		}
		for k, v := range s.Critical {
			if !isKnownScanEcosystem(k) || v < 0 {
				return errors.New("a token outside its grammar")
			}
		}
		if len(s.CoverageGaps) > maxScanFailures {
			return errors.New("a token outside its grammar")
		}
		for _, g := range s.CoverageGaps {
			if !scannerName.MatchString(g.Scanner) || !ScanStatuses[g.Status] {
				return errors.New("a token outside its grammar")
			}
		}
		return nil
	case "not_completed":
		if _, ok := ScanReasonMessages[doc.Reason]; !ok || doc.Summary != nil {
			return errors.New("a token outside its grammar")
		}
		return nil
	default:
		return errors.New("the document is not the summary")
	}
}

// ParseReportScan strictly decodes a single ReportScan JSON object with exact member names, no repeated members, no unknown fields,
// and every token held to its grammar.
func ParseReportScan(raw []byte) (ReportScan, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return ReportScan{}, errors.New("no document or more than one document")
	}
	if err := strictjson.ExactDocument(raw); err != nil {
		return ReportScan{}, errors.New("no document or more than one document")
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil || top == nil {
		return ReportScan{}, errors.New("the document is not the summary")
	}
	for k := range top {
		switch k {
		case "status", "reason", "summary", "lockfile_published":
		default:
			return ReportScan{}, errors.New("the document is not the summary")
		}
	}
	status, ok := decodeStrictString(top["status"])
	if !ok || (status != "completed" && status != "not_completed") {
		return ReportScan{}, errors.New("the document is not the summary")
	}
	published, ok := decodeStrictBool(top["lockfile_published"])
	if !ok {
		return ReportScan{}, errors.New("the document is not the summary")
	}
	if status == "not_completed" {
		reason, ok := decodeStrictString(top["reason"])
		if !ok {
			return ReportScan{}, errors.New("a token outside its grammar")
		}
		if _, known := ScanReasonMessages[reason]; !known {
			return ReportScan{}, errors.New("a token outside its grammar")
		}
		if sumRaw, present := top["summary"]; present && !isJSONNull(sumRaw) {
			return ReportScan{}, errors.New("a token outside its grammar")
		}
		doc := ReportScan{Status: "not_completed", Reason: reason, Summary: nil, LockfilePublished: published}
		if err := ValidateReportScan(doc); err != nil {
			return ReportScan{}, err
		}
		return doc, nil
	}
	if reasonRaw, present := top["reason"]; present {
		reason, ok := decodeStrictString(reasonRaw)
		if !ok || reason != "" {
			return ReportScan{}, errors.New("a token outside its grammar")
		}
	}
	sumRaw, present := top["summary"]
	if !present || isJSONNull(sumRaw) {
		return ReportScan{}, errors.New("a token outside its grammar")
	}
	summary, err := parseStrictScanSummary(sumRaw)
	if err != nil {
		return ReportScan{}, err
	}
	doc := ReportScan{Status: "completed", Reason: "", Summary: &summary, LockfilePublished: published}
	if err := ValidateReportScan(doc); err != nil {
		return ReportScan{}, err
	}
	return doc, nil
}

func parseStrictScanSummary(raw json.RawMessage) (ScanSummary, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return ScanSummary{}, errors.New("a token outside its grammar")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil || fields == nil {
		return ScanSummary{}, errors.New("a token outside its grammar")
	}
	for k := range fields {
		switch k {
		case "schema_version", "critical_total", "critical", "unattributed", "coverage_gaps", "coverage_other", "coverage_unreadable", "private_npm_filtered", "private_npm_omitted":
		default:
			return ScanSummary{}, errors.New("a token outside its grammar")
		}
	}
	schemaVersion := 1
	if v, present := fields["schema_version"]; present {
		n, ok := decodeStrictCount(v)
		if !ok || n != 1 {
			return ScanSummary{}, errors.New("a token outside its grammar")
		}
		schemaVersion = n
	}
	critTotal, ok := decodeStrictCount(fields["critical_total"])
	if !ok {
		return ScanSummary{}, errors.New("a token outside its grammar")
	}
	unattributed, ok := decodeStrictCount(fields["unattributed"])
	if !ok {
		return ScanSummary{}, errors.New("a token outside its grammar")
	}
	covOther, ok := decodeStrictCount(fields["coverage_other"])
	if !ok {
		return ScanSummary{}, errors.New("a token outside its grammar")
	}
	covUnreadable, ok := decodeStrictBool(fields["coverage_unreadable"])
	if !ok {
		return ScanSummary{}, errors.New("a token outside its grammar")
	}
	privFiltered := false
	if v, present := fields["private_npm_filtered"]; present && !isJSONNull(v) {
		b, ok := decodeStrictBool(v)
		if !ok {
			return ScanSummary{}, errors.New("a token outside its grammar")
		}
		privFiltered = b
	}
	privOmitted := 0
	if v, present := fields["private_npm_omitted"]; present && !isJSONNull(v) {
		n, ok := decodeStrictCount(v)
		if !ok {
			return ScanSummary{}, errors.New("a token outside its grammar")
		}
		privOmitted = n
	}
	critRaw := bytes.TrimSpace(fields["critical"])
	if len(critRaw) == 0 || critRaw[0] != '{' {
		return ScanSummary{}, errors.New("a token outside its grammar")
	}
	var critMap map[string]json.RawMessage
	if err := json.Unmarshal(critRaw, &critMap); err != nil || critMap == nil {
		return ScanSummary{}, errors.New("a token outside its grammar")
	}
	critical := make(map[string]int, len(critMap))
	for k, v := range critMap {
		if !isKnownScanEcosystem(k) {
			return ScanSummary{}, errors.New("a token outside its grammar")
		}
		n, ok := decodeStrictCount(v)
		if !ok {
			return ScanSummary{}, errors.New("a token outside its grammar")
		}
		critical[k] = n
	}
	gapsRaw := bytes.TrimSpace(fields["coverage_gaps"])
	if len(gapsRaw) == 0 || gapsRaw[0] != '[' {
		return ScanSummary{}, errors.New("a token outside its grammar")
	}
	var gapElems []json.RawMessage
	if err := json.Unmarshal(gapsRaw, &gapElems); err != nil || gapElems == nil || len(gapElems) > maxScanFailures {
		return ScanSummary{}, errors.New("a token outside its grammar")
	}
	gaps := make([]ScanGap, 0, len(gapElems))
	for _, elem := range gapElems {
		et := bytes.TrimSpace(elem)
		if len(et) == 0 || et[0] != '{' {
			return ScanSummary{}, errors.New("a token outside its grammar")
		}
		var gf map[string]json.RawMessage
		if err := json.Unmarshal(et, &gf); err != nil || gf == nil {
			return ScanSummary{}, errors.New("a token outside its grammar")
		}
		for k := range gf {
			if k != "scanner" && k != "status" {
				return ScanSummary{}, errors.New("a token outside its grammar")
			}
		}
		scanner, ok1 := decodeStrictString(gf["scanner"])
		status, ok2 := decodeStrictString(gf["status"])
		if !ok1 || !ok2 || !scannerName.MatchString(scanner) || !ScanStatuses[status] {
			return ScanSummary{}, errors.New("a token outside its grammar")
		}
		gaps = append(gaps, ScanGap{Scanner: scanner, Status: status})
	}
	return ScanSummary{
		SchemaVersion:      schemaVersion,
		CriticalTotal:      critTotal,
		Critical:           critical,
		Unattributed:       unattributed,
		CoverageGaps:       gaps,
		CoverageOther:      covOther,
		CoverageUnreadable: covUnreadable,
		PrivateNpmFiltered: privFiltered,
		PrivateNpmOmitted:  privOmitted,
	}, nil
}

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func decodeStrictString(raw json.RawMessage) (string, bool) {
	t := bytes.TrimSpace(raw)
	if len(t) < 2 || t[0] != '"' {
		return "", false
	}
	var s string
	if json.Unmarshal(t, &s) != nil {
		return "", false
	}
	return s, true
}

func decodeStrictBool(raw json.RawMessage) (bool, bool) {
	t := bytes.TrimSpace(raw)
	switch string(t) {
	case "true":
		return true, true
	case "false":
		return false, true
	default:
		return false, false
	}
}

func decodeStrictCount(raw json.RawMessage) (int, bool) {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || t[0] < '0' || t[0] > '9' {
		return 0, false
	}
	var n int
	if json.Unmarshal(t, &n) != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// RenderReportScan renders the bounded stderr report lines for a validated ReportScan document.
// Every token in the output comes from closed lists, validated grammars, or integer counts; no free text of the scan can appear.
func RenderReportScan(doc ReportScan) ([]string, error) {
	if err := ValidateReportScan(doc); err != nil {
		return nil, err
	}
	s := doc.Summary
	detail := "safe audit repo-audit ."
	if s != nil && s.PrivateNpmFiltered {
		detail += " --filter-private-npm"
	}
	if doc.Earlier {
		read, _ := time.Parse(time.RFC3339, doc.ReadAt)
		said := []string{"the one of " + read.UTC().Format("2006-01-02 15:04") + " UTC stands for a day", "no critical finding"}
		if s.CriticalTotal > 0 {
			said[1] = "critical findings: " + s.criticals()
		}
		if warning := s.coverageWarning(); warning != "" {
			said = append(said, warning)
		}
		if !doc.LockfilePublished {
			said = append(said, "the lockfile changed since")
		}
		return []string{scanLinePrefix + strings.Join(append(said, "a new one: "+detail), "; ")}, nil
	}
	var lines []string
	if doc.Status == "not_completed" {
		lines = append(lines, fmt.Sprintf("%sdid not complete (%s); the project's other ecosystems were not reported", scanLinePrefix, ScanReasonMessages[doc.Reason]))
	} else {
		if s.PrivateNpmFiltered {
			lines = append(lines, fmt.Sprintf("%s%d private-registry lockfile entry(ies) omitted from npm scanners so no private identity reaches public scanners", scanLinePrefix, s.PrivateNpmOmitted))
		}
		if s.CriticalTotal > 0 {
			lines = append(lines, fmt.Sprintf("%scritical findings: %s; detail: %s", scanLinePrefix, s.criticals(), detail))
		}
		if warning := s.coverageWarning(); warning != "" {
			lines = append(lines, scanLinePrefix+warning)
		}
	}
	if !doc.LockfilePublished {
		lines = append(lines, scanLinePrefix+"the lockfile it read is not the one this command published")
	}
	return lines, nil
}

func (s ScanSummary) criticals() string {
	var parts []string
	for _, name := range slices.Sorted(maps.Keys(s.Critical)) {
		parts = append(parts, fmt.Sprintf("%s %d", name, s.Critical[name]))
	}
	if s.Unattributed > 0 {
		parts = append(parts, fmt.Sprintf("%d not attributed to an ecosystem", s.Unattributed))
	}
	return strings.Join(parts, ", ")
}

// complete reports whether a new scan would only say the same again: every
// scanner that could run did. One that is not installed is not there next time
// either.
func (s ScanSummary) complete() bool {
	return !s.CoverageUnreadable && !slices.ContainsFunc(s.CoverageGaps, func(g ScanGap) bool { return g.Status == "error" })
}

// PreflightCoverage reads only the two coverage sections. The legacy gate
// decides criticals separately. Its coverage line is the npm report's, with
// the same bound on the named gaps.
func PreflightCoverage(raw []byte) (string, error) {
	members, err := strictjson.ParseObject(raw)
	if err != nil {
		return "", err
	}
	var s ScanSummary
	s.readCoverage(members)
	return s.coverageWarning(), nil
}

func (summary *ScanSummary) readCoverage(members map[string]json.RawMessage) {
	gaps := map[ScanGap]bool{}
	other := 0
	note := func(name, status string) {
		switch {
		case scannerName.MatchString(name) && ScanStatuses[status]:
			gaps[ScanGap{Scanner: name, Status: status}] = true
		default:
			other++
		}
	}
	// A missing status means ok. An explicit non-string means unreadable.
	read := func(name string, raw json.RawMessage, ecosystem bool) {
		var row map[string]json.RawMessage
		if json.Unmarshal(raw, &row) != nil || row == nil {
			summary.CoverageUnreadable = true
			return
		}
		value, present := row["status"]
		if !present {
			return
		}
		word, ok := decodeStrictString(value)
		if !ok {
			summary.CoverageUnreadable = true
			return
		}
		if word == "ok" || (ecosystem && word == "covered") {
			return
		}
		if ecosystem {
			name, _ = decodeStrictString(row["scanner"])
		}
		note(name, word)
	}
	var tools map[string]json.RawMessage
	if json.Unmarshal(members["tool_status"], &tools) != nil || tools == nil {
		summary.CoverageUnreadable = true
	}
	for name, row := range tools {
		read(name, row, false)
	}
	var audits []json.RawMessage
	if json.Unmarshal(members["ecosystem_audits"], &audits) != nil || audits == nil {
		summary.CoverageUnreadable = true
	}
	for _, row := range audits {
		read("", row, true)
	}
	for gap := range gaps {
		summary.CoverageGaps = append(summary.CoverageGaps, gap)
	}
	sort.Slice(summary.CoverageGaps, func(i, j int) bool {
		a, b := summary.CoverageGaps[i], summary.CoverageGaps[j]
		if a.Scanner != b.Scanner {
			return a.Scanner < b.Scanner
		}
		return a.Status < b.Status
	})
	summary.CoverageOther = other
	if len(summary.CoverageGaps) > maxScanFailures {
		summary.CoverageOther += len(summary.CoverageGaps) - maxScanFailures
		summary.CoverageGaps = summary.CoverageGaps[:maxScanFailures]
	}
}

func (s ScanSummary) coverageWarning() string {
	gaps := make([]string, 0, len(s.CoverageGaps)+1)
	for _, g := range s.CoverageGaps {
		gaps = append(gaps, g.Scanner+" "+g.Status)
	}
	if s.CoverageOther > 0 {
		gaps = append(gaps, fmt.Sprintf("%d other", s.CoverageOther))
	}
	if s.CoverageUnreadable && len(gaps) == 0 {
		return "scanner coverage could not be read; that coverage is unknown"
	}
	if len(gaps) > 0 {
		rest := ""
		if s.CoverageUnreadable {
			rest = "; the rest of it could not be read"
		}
		return fmt.Sprintf("scanner coverage: %s%s; that coverage is missing", strings.Join(gaps, ", "), rest)
	}
	return ""
}
