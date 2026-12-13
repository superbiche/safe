package projectlane

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
)

// ProjectAudit is the audit-only install mode. It displays each scanner's
// counts separately because one advisory may appear in several sources.
type ProjectAudit struct {
	Verdict           string
	Critical          int
	Broken, Sources   []string
	Summary, Findings string
}

func scanText(row scanRow, key, fallback string) string {
	v, ok := decodeStrictString(row[key])
	if !ok {
		return fallback
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, v)
}

func shownCount(row scanRow, key string) int {
	n, _ := decodeStrictCount(row[key])
	return n
}

// Audit consumes only structured status and count fields for decisions.
// Free text is for display, never for establishing scanner failure.
func (s InstallScan) Audit() (ProjectAudit, error) {
	var a ProjectAudit
	a.Verdict, _ = decodeStrictString(s.fields["verdict"])
	if a.Verdict != "GO" && a.Verdict != "WARN" && a.Verdict != "BLOCK" {
		return a, ErrNoVerdict
	}
	if _, _, ok := scanCount(s.totals, s.cve, "high"); !ok {
		return a, ErrNoVerdict
	}
	a.Critical = s.Total
	broken, missing := map[string]bool{}, map[string]bool{}
	err := s.walkScanners(func(name string, row scanRow, eco bool) bool {
		status, ok := decodeStrictString(row["status"])
		if !ok {
			return false
		}
		switch {
		case status == "ok", eco && status == "covered":
		case status == "error":
			broken[displayScanner(name)] = true
		default:
			missing[displayScanner(name)+" ("+scanText(row, "note", "not run")+")"] = true
		}
		return true
	})
	if err != nil {
		return a, err
	}
	a.Broken = sortedScanLabels(broken)
	var summary scanRow
	_ = json.Unmarshal(s.fields["summary"], &summary)
	var b strings.Builder
	fmt.Fprintf(&b, "  packages:  %d\n", shownCount(summary, "packages_total"))
	critical, high := shownCount(s.cve, "critical"), shownCount(s.cve, "high")
	fmt.Fprintf(&b, "  cve scan:  critical %d, high %d, medium %d, low %d\n", critical, high, shownCount(s.cve, "medium"), shownCount(s.cve, "low"))
	if critical > 0 {
		a.Sources = append(a.Sources, fmt.Sprintf("osv/grype %d", critical))
	}
	var rows []scanRow
	_ = json.Unmarshal(s.totals["ecosystem"], &rows)
	var ecosystem []string
	for _, row := range rows {
		name := displayScanner(scanText(row, "scanner", "unknown"))
		c := shownCount(row, "critical")
		if c > 0 {
			a.Sources = append(a.Sources, fmt.Sprintf("%s %d", name, c))
		}
		if n := shownCount(row, "total"); n > 0 {
			ecosystem = append(ecosystem, fmt.Sprintf("%s (%d: critical %d, high %d, medium %d, low %d, unknown %d)", name, n, c, shownCount(row, "high"), shownCount(row, "medium"), shownCount(row, "low"), shownCount(row, "unknown")))
		}
	}
	if len(ecosystem) > 0 {
		fmt.Fprintf(&b, "  ecosystem: %s\n", strings.Join(ecosystem, ", "))
	}
	fmt.Fprintf(&b, "  verdict:   %s", a.Verdict)
	if len(missing) > 0 {
		fmt.Fprintf(&b, "\n  not run:   %s", strings.Join(sortedScanLabels(missing), ", "))
	}
	a.Summary = b.String()
	if critical > 0 || high > 0 {
		a.Findings = topFindings(s.cve["findings"])
	}
	return a, nil
}

// Preserve scanner order within each band. Five candidates per band suffice.
func topFindings(raw json.RawMessage) string {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var critical, high []string
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
		return "  top findings:"
	}
	for dec.More() {
		var row scanRow
		if err := dec.Decode(&row); err != nil {
			break
		}
		severity := scanText(row, "severity", "unknown")
		band := strings.ToLower(severity)
		target := &critical
		if !strings.Contains(band, "critical") {
			if !strings.Contains(band, "high") {
				continue
			}
			target = &high
		}
		if len(*target) < 5 {
			*target = append(*target, fmt.Sprintf("    - [%s] %s@%s  %s (%s)", severity, scanText(row, "package", "unknown"), scanText(row, "version", "unknown"), scanText(row, "id", "unknown"), scanText(row, "source", "?")))
		}
		if len(critical) == 5 {
			break
		}
	}
	lines := append(critical, high...)
	return strings.Join(append([]string{"  top findings:"}, lines[:min(len(lines), 5)]...), "\n")
}
