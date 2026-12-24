package projectlane

import (
	"bytes"
	"encoding/json"
	"io"
	"sort"

	"github.com/superbiche/safe/internal/strictjson"
)

// InstallScan is one reading of the private repo-audit result. The three
// consumers have different rules for missing or incomplete scanner coverage.
type InstallScan struct {
	Total               int
	totals, cve, fields scanRow
	primary             bool
}

type scanRow = map[string]json.RawMessage

// ReadInstallScan consumes one whole document, including its closing brace
// and EOF. Only the explicit audit needs the display fields.
func ReadInstallScan(r io.Reader, audit bool) (InstallScan, error) {
	dec := json.NewDecoder(r)
	dec.UseNumber()
	var s InstallScan
	var err error
	s.fields, err = s.readSection(dec, "", audit)
	if err != nil {
		return InstallScan{}, ErrNoVerdict
	}
	if _, err = dec.Token(); err != io.EOF {
		return InstallScan{}, ErrNoVerdict
	}
	var ok bool
	s.Total, s.primary, ok = scanCount(s.totals, s.cve, "critical")
	if !ok {
		return InstallScan{}, ErrNoVerdict
	}
	for _, key := range []string{"tool_status", "ecosystem_audits"} {
		if raw := s.fields[key]; len(raw) > 0 && strictjson.ExactDocument(raw) != nil {
			// A bad section is unknown on preflight and unusable for a projection.
			delete(s.fields, key)
		}
	}
	return s, nil
}

func scanFieldNeeded(section, key string, audit bool) bool {
	switch section {
	case "audit_totals":
		return key == "critical" || key == "by_ecosystem" || audit && (key == "high" || key == "ecosystem")
	case "cve_scan":
		return key == "critical" || audit && (key == "high" || key == "medium" || key == "low" || key == "findings")
	default:
		return key == "audit_totals" || key == "cve_scan" || key == "tool_status" || key == "ecosystem_audits" || audit && (key == "summary" || key == "verdict")
	}
}

// Read only exact keys, directly from the same decoder. Duplicate decision
// fields cannot be resolved by member order. Validation inside by_ecosystem
// is separate so a malformed breakdown can still fall back to the total.
func (s *InstallScan) readSection(dec *json.Decoder, section string, audit bool) (scanRow, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if tok == nil && section != "" {
		return nil, nil
	}
	if tok != json.Delim('{') {
		return nil, ErrNoVerdict
	}
	out := scanRow{}
	for dec.More() {
		tok, err := dec.Token()
		key, ok := tok.(string)
		if err != nil || !ok {
			return nil, ErrNoVerdict
		}
		if !scanFieldNeeded(section, key, audit) {
			if err := skipScanValue(dec); err != nil {
				return nil, err
			}
			continue
		}
		if _, dup := out[key]; dup {
			return nil, ErrNoVerdict
		}
		var v json.RawMessage
		switch key {
		case "audit_totals":
			s.totals, err = s.readSection(dec, key, audit)
		case "cve_scan":
			s.cve, err = s.readSection(dec, key, audit)
		default:
			err = dec.Decode(&v)
		}
		if err != nil {
			return nil, err
		}
		out[key] = v
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, ErrNoVerdict
	}
	return out, nil
}

// Consume inventories and other unrelated arrays without retaining them.
func skipScanValue(dec *json.Decoder) error {
	depth := 0
	for {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('['), json.Delim('{'):
			depth++
		case json.Delim(']'), json.Delim('}'):
			depth--
		}
		if depth == 0 {
			return nil
		}
	}
}

// Only an absent or null aggregate permits the older CVE-only fallback.
func scanCount(totals, cve scanRow, key string) (int, bool, bool) {
	raw := totals[key]
	primary := len(raw) != 0 && !isJSONNull(raw)
	if !primary {
		raw = cve[key]
	}
	n, ok := decodeStrictCount(raw)
	return n, primary, ok
}

func scanScope(tool string) string {
	switch tool {
	case "npm", "pnpm", "pnpx", "yarn", "bun", "vp":
		return "npm"
	case "composer", "go":
		return tool
	case "pip", "pip3", "uv":
		return "python"
	case "cargo":
		return "rust"
	}
	return ""
}

func (s InstallScan) scoped(scope string) (int, []string) {
	raw := s.totals["by_ecosystem"]
	if scope == "" || len(raw) == 0 {
		return s.Total, nil
	}
	var compact bytes.Buffer
	if json.Compact(&compact, raw) != nil || compact.Len() > 1<<20 {
		return s.Total, nil
	}
	n, others, _ := ScopedCritical(compact.Bytes(), scope, s.Total)
	return n, others
}

// Preflight returns the tool's scope, gating count, other known ecosystems
// and the diagnostic coverage line. An unscoped tool keeps the entire count.
func (s InstallScan) Preflight(tool string) (string, int, []string, string) {
	scope := scanScope(tool)
	gating, others := s.scoped(scope)
	var summary ScanSummary
	summary.readCoverage(s.fields)
	return scope, gating, others, summary.coverageWarning()
}

type ProjectedScan struct {
	Critical    int
	NpmCovered  bool
	NpmCritical int
	Broken      []string
}

// Projected requires a complete status reading even for dedupe and prune.
// Only lockfile-only remediation additionally needs the root coverage proof.
func (s InstallScan) Projected() (ProjectedScan, error) {
	var p ProjectedScan
	p.Critical, _ = s.scoped("npm")
	const maxCount = 999999999
	if s.Total > maxCount {
		p.Critical = -1
	}
	var osv, root bool
	broken := map[string]bool{}
	err := s.walkScanners(func(name string, row scanRow, eco bool) bool {
		status, ok := decodeStrictString(row["status"])
		if !ok {
			return false
		}
		note := row["note"]
		noNote := len(note) == 0 || isJSONNull(note)
		if _, ok := decodeStrictString(note); !noNote && !ok {
			return false
		}
		if status != "ok" && !(eco && status == "covered") {
			broken[displayScanner(name)] = true
		}
		if !eco && name == "osv-scanner" {
			osv = status == "ok" && noNote
		}
		if eco && name == "npm-audit" {
			if v := row["critical"]; len(v) != 0 && !isJSONNull(v) {
				n, ok := decodeStrictCount(v)
				if !ok || n > maxCount-p.NpmCritical {
					return false
				}
				p.NpmCritical += n
				path, _ := decodeStrictString(row["root"])
				if path == "." && status == "ok" {
					root = true
				}
			}
		}
		return true
	})
	if err != nil {
		return p, err
	}
	p.NpmCovered = s.primary && osv && root
	p.Broken = sortedScanLabels(broken)
	return p, nil
}

func displayScanner(name string) string {
	if scannerName.MatchString(name) {
		return name
	}
	return "unknown"
}

func sortedScanLabels(labels map[string]bool) []string {
	var out []string
	for k := range labels {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// walkScanners is shared by the two consumers that require both sections.
// Preflight can still explain partial coverage when one section is missing.
func (s InstallScan) walkScanners(visit func(string, scanRow, bool) bool) error {
	var tools map[string]scanRow
	var audits []scanRow
	if json.Unmarshal(s.fields["tool_status"], &tools) != nil || tools == nil || json.Unmarshal(s.fields["ecosystem_audits"], &audits) != nil || audits == nil {
		return ErrNoVerdict
	}
	for name, row := range tools {
		if row == nil || !visit(name, row, false) {
			return ErrNoVerdict
		}
	}
	for _, row := range audits {
		name, ok := decodeStrictString(row["scanner"])
		if !ok || !visit(name, row, true) {
			return ErrNoVerdict
		}
	}
	return nil
}
