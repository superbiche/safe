package scanreport

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
)

// OneLine makes a text from outside safe to print: one line, no control and no
// invisible format character. Those include the bidirectional controls, which
// make a terminal show a text in another order than it is written. They go
// without a space, since some stand inside a word. The Arabic number signs are
// format characters too, but visible ones, and stay.
func OneLine(v string) string {
	v = strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) && !unicode.Is(unicode.Prepended_Concatenation_Mark, r) {
			return -1
		}
		return r
	}, v)
	return strings.Join(strings.FieldsFunc(v, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }), " ")
}

func (r Report) advisories(b *strings.Builder) {
	type entry struct {
		Finding
		band string
	}
	var rows []entry
	for _, f := range r.CVE.Findings {
		band := strings.ToLower(fmt.Sprint(f.Severity))
		if f.Source == "osv" {
			band = osvBand(f.Severity)
		}
		if band == "critical" || band == "high" {
			rows = append(rows, entry{f, band})
		}
	}
	if len(rows) == 0 {
		return
	}
	slices.SortStableFunc(rows, func(a, b entry) int {
		return cmp.Or(cmp.Compare(a.band, b.band), cmp.Compare(a.ID, b.ID), cmp.Compare(a.Package, b.Package), cmp.Compare(a.Version, b.Version), cmp.Compare(a.Source, b.Source))
	})
	b.WriteString("\nCRITICAL/HIGH ADVISORIES (osv-scanner + grype):\n")
	for _, row := range rows {
		summary := ""
		if row.Summary != nil {
			summary = OneLine(*row.Summary)
		}
		summary = first(summary, "summary unavailable from scanner")
		if chars := []rune(summary); len(chars) > 240 {
			summary = string(chars[:237]) + "..."
		}
		field := func(s string) string { return OneLine(first(s, "unknown")) }
		fmt.Fprintf(b, "  - [%s] %s %s@%s (%s) — %s\n", strings.ToUpper(row.band), field(row.ID), field(row.Package), field(row.Version), field(row.Source), summary)
	}
}

func across(n int) string {
	if n < 2 {
		return ""
	}
	return fmt.Sprintf(" across %d roots", n)
}

func auditTotals(rows []Audit) string {
	type group struct {
		Counts
		total int
		roots map[string]bool
	}
	byName := map[string]*group{}
	var names []string
	for _, row := range rows {
		if row.Total <= 0 {
			continue
		}
		g := byName[row.Scanner]
		if g == nil {
			g = &group{roots: map[string]bool{}}
			byName[row.Scanner] = g
			names = append(names, row.Scanner)
		}
		g.roots[first(row.Root, ".")] = true
		g.total += row.Total
		g.Critical += row.Critical
		g.High += row.High
		g.Medium += row.Medium
		g.Low += row.Low
		g.Unknown += row.Unknown
	}
	slices.Sort(names)
	var labels []string
	for _, name := range names {
		g := byName[name]
		labels = append(labels, fmt.Sprintf("%s %d (critical %d, high %d, medium %d, low %d, unknown %d)%s", name, g.total, g.Critical, g.High, g.Medium, g.Low, g.Unknown, across(len(g.roots))))
	}
	return strings.Join(labels, "; ")
}

// A note can quote a scanner's stderr. It gets one line of the report and
// no say over the terminal.
func withNote(note string) string {
	note = OneLine(note)
	if note == "" {
		return ""
	}
	return " (" + note + ")"
}

// Group only unsupported and covered rows, by status, scanner and reason.
// Errors and successful scans remain individually attributable to roots.
func renderAudits(b *strings.Builder, rows []auditRow) {
	type key struct{ status, scanner, note string }
	groups := map[key]map[string]bool{}
	var keys []key
	for _, row := range rows {
		if row.Status != "unsupported" && row.Status != "covered" {
			continue
		}
		k := key{row.Status, row.Scanner, OneLine(row.Note)}
		if groups[k] == nil {
			keys = append(keys, k)
			groups[k] = map[string]bool{}
		}
		groups[k][first(row.Root, ".")] = true
	}
	slices.SortFunc(keys, func(a, b key) int {
		return cmp.Or(cmp.Compare(a.status, b.status), cmp.Compare(a.scanner, b.scanner), cmp.Compare(a.note, b.note))
	})
	for _, k := range keys {
		fmt.Fprintf(b, "  %s: %s%s%s\n", k.scanner, k.status, withNote(k.note), across(len(groups[k])))
	}
	for _, row := range rows {
		if row.Status == "unsupported" || row.Status == "covered" {
			continue
		}
		root := ""
		if row.Root != "" && row.Root != "." {
			root = " [" + OneLine(row.Root) + "]"
		}
		fmt.Fprintf(b, "  %s%s: ", row.Scanner, root)
		if row.Status == "ok" || row.Status == "" {
			fmt.Fprintf(b, "%d advisories (%d critical, %d high, %d medium, %d low)\n", row.Total, row.Critical, row.High, row.Medium, row.Low)
		} else {
			fmt.Fprintf(b, "%s%s\n", row.Status, withNote(row.Note))
		}
	}
}

// npm has its own line, which older reports have too.
func (r Report) privateOmitted(b *strings.Builder) {
	var parts []string
	for _, eco := range []string{"python", "go", "composer"} {
		if n := r.PrivateOmitted[eco]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s: %d", eco, n))
		}
	}
	if len(parts) > 0 {
		fmt.Fprintf(b, "Private packages left out of the public advisory questions: %s\n", strings.Join(parts, ", "))
	}
}

// unread names the lockfiles whose packages osv-scanner did not see while the
// inventory has some: "no advisory" then says nothing about them. It changes
// no verdict, since an inventory also counts the project itself.
func (r Report) unread(b *strings.Builder) {
	for _, file := range r.Lockfiles {
		if file.OSV != nil && *file.OSV == 0 && file.Syft != nil && *file.Syft > 0 {
			fmt.Fprintf(b, "  %s: osv-scanner read no package, the inventory has %d\n", OneLine(file.Path), *file.Syft)
		}
	}
}

// Render uses the same representation for a fresh snapshot and a cache hit.
// display is the published path, never a source of verdict data. Empty when
// the file goes away with its reader.
func (r Report) Render(display string) (string, error) {
	var audits []auditRow
	var src sourceScan
	if json.Unmarshal(r.Audits, &audits) != nil || (len(r.Source) > 0 && json.Unmarshal(r.Source, &src) != nil) {
		return "", errors.New("invalid report detail")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "=== SAFE-AUDIT SCAN - %s - %s ===\n\nMode: %s (%s)\n", r.Machine, r.Date, first(r.ScanMode, "source"), r.Strategy)
	if r.Private != nil && r.Private.Filtered {
		fmt.Fprintf(&b, "Private npm filter: %d private-registry lockfile entry(ies) omitted from npm scanners\n", r.Private.Omitted)
	}
	r.privateOmitted(&b)
	for _, dir := range r.NotEntered {
		fmt.Fprintf(&b, "Not scanned: %s (a network or cloud file system, or an automatic mount)\n", OneLine(dir))
	}
	e := r.Summary.Ecosystems
	fmt.Fprintf(&b, "SBOM: %d packages cataloged (npm: %d, python: %d, go: %d, php: %d, rust: %d)\n", r.Summary.Packages, e["npm"], e["python"], e["go"], e["php"], e["rust"])
	r.unread(&b)
	b.WriteByte('\n')
	c := r.CVE
	fmt.Fprintf(&b, "CVE SCAN (osv-scanner + grype):\n  CRITICAL: %d\n  HIGH: %d\n  MEDIUM: %d\n  LOW: %d\n", c.Critical, c.High, c.Medium, c.Low)
	r.advisories(&b)
	if l := auditTotals(r.Totals.Ecosystem); l != "" {
		fmt.Fprintf(&b, "  ECOSYSTEM AUDITS: %s\n", l)
	}
	b.WriteByte('\n')
	if lines := r.Tools.degraded(); len(lines) > 0 {
		fmt.Fprintf(&b, "  %s\n\n", strings.Join(lines, "\n  "))
	}
	b.WriteString("ECOSYSTEM AUDITS:\n")
	renderAudits(&b, audits)
	fmt.Fprintf(&b, "\nSOURCE SCAN:\n  %d files scanned; %d suspicious patterns\n", src.Scanned, src.Total)
	for _, f := range src.Findings[:min(5, len(src.Findings))] {
		fmt.Fprintf(&b, "  - [%s] %s %s:%d - %s\n", OneLine(f.Severity), OneLine(f.Rule), OneLine(f.File), f.Line, OneLine(f.Summary))
	}
	if d := r.Delta; d.Previous != nil {
		fmt.Fprintf(&b, "\nDELTA vs last scan (%s):\n  +%d packages added\n  -%d packages removed\n  +%d new CVEs (%s)\n", *d.Previous, d.Added, d.Removed, len(d.New), OneLine(strings.Join(d.New[:min(5, len(d.New))], ", ")))
	}
	fmt.Fprintf(&b, "\nVERDICT: %s\n", r.Verdict)
	if display != "" {
		fmt.Fprintf(&b, "\nDetails: %s\n", display)
	}
	return b.String(), nil
}
