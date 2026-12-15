package runhistory

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

type AuditResult struct {
	Exit    int             `json:"exit"`
	Verdict string          `json:"verdict"`
	Causes  json.RawMessage `json:"warn_causes"`
}

// Entry carries the shell's probe result. Reporting never reclassifies it.
type Entry struct {
	Name      string      `json:"name"`
	Version   string      `json:"version"`
	Ecosystem string      `json:"ecosystem"`
	Added     string      `json:"added"`
	AgeDays   int64       `json:"age_days"`
	TimesUsed int         `json:"times_used"`
	LastUsed  *string     `json:"last_used"`
	NeverUsed bool        `json:"never_used"`
	Status    string      `json:"status"`
	Audit     AuditResult `json:"audit"`
}

type Summary struct {
	Total     int `json:"total"`
	Removable int `json:"removable"`
	Keep      int `json:"keep"`
	Urgent    int `json:"review-urgent"`
	Unknown   int `json:"unknown"`
	Unaudited int `json:"unaudited"`
	NeverUsed int `json:"never_used"`
}

type Review struct {
	Generated string  `json:"generated"`
	Entries   []Entry `json:"entries"`
	Summary   Summary `json:"summary"`
}

func NewReview(generated string, entries []Entry, hostLog, gateLog string) (Review, error) {
	r := Review{Generated: generated, Entries: append([]Entry{}, entries...)}
	r.observe(hostLog, gateLog)
	err := r.summarize()
	return r, err
}

func (r *Review) summarize() error {
	s := Summary{Total: len(r.Entries)}
	for _, e := range r.Entries {
		switch e.Status {
		case "removable":
			s.Removable++
		case "keep":
			s.Keep++
		case "review-urgent":
			s.Urgent++
		case "unknown":
			s.Unknown++
		case "unaudited":
			s.Unaudited++
		default:
			return os.ErrInvalid
		}
		if e.NeverUsed {
			s.NeverUsed++
		}
	}
	r.Summary = s
	return nil
}

func pretty(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	err := enc.Encode(v)
	return b.Bytes(), err
}

func (r Review) JSON() ([]byte, error) { return pretty(r) }

func (e Entry) last() string {
	if e.LastUsed == nil {
		return "never"
	}
	return *e.LastUsed
}

// Reproduce jq @tsv and the C-locale awk column widths (bytes).
var tsv = strings.NewReplacer("\\", "\\\\", "\n", "\\n", "\r", "\\r", "\t", "\\t")

func (r Review) Human() string {
	var b strings.Builder
	row := func(fields ...string) {
		widths := []int{40, 6, 6, 5, 26}
		for i, s := range fields {
			s = tsv.Replace(s)
			b.WriteString(s)
			if i < len(widths) {
				b.WriteString(strings.Repeat(" ", max(0, widths[i]-len(s))+1))
			}
		}
		b.WriteByte('\n')
	}
	row("ENTRY", "ECO", "AGE", "USES", "LAST USED", "STATUS")
	for _, e := range r.Entries {
		row(e.Name+"@"+e.Version, e.Ecosystem, fmt.Sprintf("%dd", e.AgeDays), fmt.Sprint(e.TimesUsed), e.last(), e.Status)
	}
	b.WriteByte('\n')
	for _, e := range r.Entries {
		if e.Status == "review-urgent" {
			fmt.Fprintf(&b, "URGENT: %s@%s now audits BLOCK — review immediately\n", e.Name, e.Version)
		}
	}
	for _, e := range r.Entries {
		if e.Status == "removable" {
			fmt.Fprintf(&b, "removable: %s@%s audits GO on its own — safe run host-allow remove %s\n", e.Name, e.Version, e.Name)
		}
	}
	if r.Summary.Unknown > 0 {
		b.WriteString("note: unknown = audit infrastructure failure — retry later; never evidence of staleness\n")
	}
	return b.String()
}

func (r Review) Markdown() []byte {
	var b bytes.Buffer
	day, _, _ := strings.Cut(r.Generated, "T")
	fmt.Fprintf(&b, "# Host-allow review digest — %s\n\n", day)
	b.WriteString("**Source:** `safe run host-allow review --digest` (automated; regenerated every run)\n\n## Summary\n\n")
	s := r.Summary
	fmt.Fprintf(&b, "%d entries — %d removable, %d keep, %d review-urgent, %d unknown, %d never used.\n\n", s.Total, s.Removable, s.Keep, s.Urgent, s.Unknown, s.NeverUsed)
	b.WriteString("## Entries\n\n| Entry | Eco | Age | Uses | Last used | Status |\n|---|---|---|---|---|---|\n")
	for _, e := range r.Entries {
		fmt.Fprintf(&b, "| %s@%s | %s | %dd | %d | %s | %s |\n", e.Name, e.Version, e.Ecosystem, e.AgeDays, e.TimesUsed, e.last(), e.Status)
	}
	b.WriteString("\n## Suggested actions\n\n")
	for _, e := range r.Entries {
		if e.Status == "review-urgent" {
			fmt.Fprintf(&b, "- **URGENT** `%s@%s` now audits BLOCK — standing host trust contradicts current knowledge; review immediately.\n", e.Name, e.Version)
		}
	}
	for _, e := range r.Entries {
		if e.Status == "removable" {
			fmt.Fprintf(&b, "- `%s@%s` audits GO on its own — removable: `safe run host-allow remove %s`\n", e.Name, e.Version, e.Name)
		}
	}
	b.WriteString("\nRemoval is operator-only (TTY-gated); this digest only reports the decisions.\nStatuses marked `unknown` reflect audit-infrastructure failure — retry later, never treat as stale.\n")
	return b.Bytes()
}
