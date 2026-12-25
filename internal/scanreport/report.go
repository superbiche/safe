// Package scanreport assembles and renders repo-audit and machine-audit
// documents. It consumes finished scanner artifacts and starts no scanners.
package scanreport

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/superbiche/safe/internal/kev"
	"github.com/superbiche/safe/internal/strictjson"
)

type Metadata struct {
	Machine   string `json:"machine"`
	Date      string `json:"date"`
	Timestamp string `json:"timestamp"`
	Target    string `json:"target"`
	// Project is the directory that was read, "" when it is not of this
	// machine. Target is as the command named it, often ".".
	Project  string `json:"project,omitempty"`
	Strategy string `json:"strategy"`
	ScanMode string `json:"scan_mode"`
	SBOM     string `json:"sbom"`
}

// Keep the original per-root and source evidence, including fields that the
// summary does not read (covered_by, evidence, scanner-specific details).
type Report struct {
	Metadata
	Summary Summary         `json:"summary"`
	CVE     CVEScan         `json:"cve_scan"`
	Totals  Totals          `json:"audit_totals"`
	Tools   Tools           `json:"tool_status"`
	Audits  json.RawMessage `json:"ecosystem_audits"`
	Source  json.RawMessage `json:"source_scan"`
	Verdict string          `json:"verdict"`
	Private *PrivateFilter  `json:"private_npm_filter,omitempty"`
	// What was left out of the questions to public services, by ecosystem.
	PrivateOmitted map[string]int  `json:"private_omitted,omitempty"`
	Lockfiles      []LockfileCount `json:"lockfiles,omitempty"`
	// The directories below the target that were not read, because they show the
	// files of another machine.
	NotEntered []string `json:"not_entered,omitempty"`
	Delta      Delta    `json:"delta"`
}

type PrivateFilter struct {
	Filtered bool `json:"filtered"`
	Omitted  int  `json:"omitted"`
}

// LockfileCount is how many packages each scanner read in one lockfile. A nil
// count means that the scanner was not given it or could not read it.
type LockfileCount struct {
	Path string `json:"path"`
	OSV  *int   `json:"osv_scanner"`
	Syft *int   `json:"syft"`
}

type Summary struct {
	Packages   int            `json:"packages_total"`
	Ecosystems map[string]int `json:"ecosystems"`
}

type Bands struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}
type Counts struct {
	Bands
	Unknown int `json:"unknown"`
}

type CVEScan struct {
	Bands
	Findings []Finding `json:"findings"`
}

type Totals struct {
	Counts
	CVE          Bands             `json:"cve_scan"`
	Ecosystem    []Audit           `json:"ecosystem"`
	ByEcosystem  map[string]Counts `json:"by_ecosystem"`
	Deduplicated bool              `json:"deduplicated"`
}

type Audit struct {
	Scanner string `json:"scanner"`
	Status  string `json:"status"`
	Total   int    `json:"total"`
	Counts
	Root string `json:"root"`
}

type auditRow struct {
	Audit
	Note string `json:"note"`
}

type sourceScan struct {
	Scanned  int `json:"scanned_files"`
	Total    int `json:"total"`
	Findings []struct {
		Severity, Rule, File, Summary string
		Line                          int
	} `json:"findings"`
}

type Status struct {
	Status string  `json:"status"`
	Note   *string `json:"note"`
}

type Tools struct {
	OSV   Status `json:"osv-scanner"`
	Syft  Status `json:"syft"`
	Grype Status `json:"grype"`
}

func (t Tools) degraded() []string {
	var lines []string
	for _, tool := range []struct {
		name  string
		state Status
	}{{"osv-scanner", t.OSV}, {"syft", t.Syft}, {"grype", t.Grype}} {
		if st := tool.state; st.Status != "" && st.Status != "ok" {
			line := tool.name + ": " + st.Status
			if st.Note != nil {
				line += withNote(*st.Note)
			}
			lines = append(lines, line)
		}
	}
	return lines
}

func (t Tools) DegradedSummary() string {
	lines := t.degraded()
	for i, l := range lines {
		lines[i] = strings.Replace(l, ": ", " ", 1)
	}
	return strings.Join(lines, "; ")
}

func (c Counts) any() bool {
	return c.Critical > 0 || c.High > 0 || c.Medium > 0 || c.Low > 0 || c.Unknown > 0
}

func (c *Counts) add(n Counts) error {
	for _, pair := range []struct {
		dst    *int
		amount int
	}{{&c.Critical, n.Critical}, {&c.High, n.High}, {&c.Medium, n.Medium}, {&c.Low, n.Low}, {&c.Unknown, n.Unknown}} {
		if pair.amount < 0 || pair.amount > math.MaxInt-*pair.dst {
			return errors.New("invalid scanner count")
		}
		*pair.dst += pair.amount
	}
	return nil
}

// decode checks one exact document before decoding typed fields. In
// particular, repeated totals cannot turn into a last-key-wins verdict.
func decode(raw []byte, dst any) error {
	normalize := strictjson.FoldName
	switch dst.(type) {
	case *inventory, *diffInventory, *osvDocument, *grypeDocument:
		normalize = scannerField
	}
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || !json.Valid(raw) || strictjson.RejectRepeatedMembersBy(raw, normalize) != nil {
		return errors.New("invalid scan artifact")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return dec.Decode(dst)
}

type Artifacts struct {
	SBOM, OSV, Grype, Audits, Source []byte
	Previous                         *Previous
	KEV                              *kev.Catalog
	HasNPMLock                       bool
	Private                          *PrivateFilter
	PrivateOmitted                   map[string]int
	Lockfiles                        []LockfileCount
	NotEntered                       []string
}

func Build(meta Metadata, in Artifacts) (Report, error) {
	r := Report{Metadata: meta, Audits: in.Audits, Source: in.Source, Private: in.Private, PrivateOmitted: in.PrivateOmitted, Lockfiles: in.Lockfiles, NotEntered: in.NotEntered, Verdict: "GO"}
	if in.Source == nil {
		r.Source = json.RawMessage(`{"status":"skipped","note":"source scan unavailable","scanned_files":0,"total":0,"findings":[]}`)
	}
	var sbom inventory
	var osv osvDocument
	var grype grypeDocument
	var audits []auditRow
	var source sourceScan
	for _, item := range []struct {
		name string
		raw  []byte
		dst  any
	}{
		{"SBOM", in.SBOM, &sbom}, {"OSV", in.OSV, &osv}, {"Grype", in.Grype, &grype}, {"ecosystem audits", r.Audits, &audits}, {"source scan", r.Source, &source},
	} {
		if err := decode(item.raw, item.dst); err != nil {
			return Report{}, fmt.Errorf("invalid %s artifact", item.name)
		}
	}
	r.Summary = sbom.summary()
	r.Tools = Tools{osv.status(), sbom.status(), grype.status()}
	r.Totals.ByEcosystem = make(map[string]Counts)
	r.Totals.Ecosystem = []Audit{}
	r.collect(osv, grype, in.KEV)
	r.Totals.CVE = r.CVE.Bands
	r.Totals.Bands = r.CVE.Bands
	if len(r.Tools.degraded()) > 0 || source.Total > 0 {
		r.Verdict = "WARN"
	}
	// These are scanner reports, not a count of distinct advisories. A covered
	// workspace member must never count its root's result a second time.
	for _, row := range audits {
		if row.Scanner == "" || row.Status == "" || row.Total < 0 {
			return Report{}, errors.New("invalid ecosystem audit")
		}
		if row.Status != "ok" {
			note := strings.ToLower(row.Note)
			if row.Status == "error" || row.Status == "partial" || strings.Contains(note, "unavailable") || strings.Contains(note, "missing") ||
				row.Scanner == "npm-audit" && row.Status == "unsupported" && (!in.HasNPMLock || strings.Contains(note, "not audited")) {
				r.Verdict = "WARN"
			}
		}
		if row.Status != "ok" && row.Status != "partial" {
			continue
		}
		if row.Root == "" {
			row.Root = "."
		}
		r.Totals.Ecosystem = append(r.Totals.Ecosystem, row.Audit)
		if err := r.Totals.Counts.add(row.Counts); err != nil {
			return Report{}, err
		}
		key := ecosystem(auditEcosystems, row.Scanner)
		n := r.Totals.ByEcosystem[key]
		if err := n.add(row.Counts); err != nil {
			return Report{}, err
		}
		r.Totals.ByEcosystem[key] = n
	}
	if r.Totals.any() {
		r.Verdict = "WARN"
	}
	var err error
	r.Delta, err = delta(sbom, r.CVE.Findings, in.Previous)
	if err != nil {
		return Report{}, err
	}
	return r, nil
}

// Parse reads published reports and cache entries. Extra cache metadata
// and legacy findings without a summary are both supported.
func Parse(raw []byte) (Report, error) {
	var r Report
	if err := decode(raw, &r); err != nil {
		return Report{}, err
	}
	if r.Verdict != "GO" && r.Verdict != "WARN" && r.Verdict != "BLOCK" {
		return Report{}, errors.New("invalid report verdict")
	}
	return r, nil
}
