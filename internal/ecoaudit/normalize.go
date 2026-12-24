// Package ecoaudit converts completed ecosystem audit outputs into the
// per-root records consumed by scanreport. It does not invoke scanners.
package ecoaudit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"

	"github.com/superbiche/safe/internal/cvss"
	"github.com/superbiche/safe/internal/scanreport"
	"github.com/superbiche/safe/internal/strictjson"
)

type Row struct {
	Scanner string `json:"scanner"`
	Status  string `json:"status"`
	Total   int    `json:"total"`
	scanreport.Counts
	Note      *string `json:"note"`
	Evidence  string  `json:"evidence,omitempty"`
	Root      string  `json:"root,omitempty"`
	CoveredBy string  `json:"covered_by,omitempty"`
}

type Output struct {
	Raw, Stderr []byte
	Exit        int
}

type object = map[string]any

func obj(v any) object { m, _ := v.(object); return m }
func str(v any) string { s, _ := v.(string); return s }

func document(raw []byte) any {
	if strictjson.ExactDocument(raw) != nil {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if dec.Decode(&value) != nil {
		return nil
	}
	return value
}

func failed(scanner string, o Output) Row {
	reason := fmt.Sprintf("%s failed (exit %d)", scanner, o.Exit)
	if o.Exit == 0 {
		reason = scanner + " output validation failed (scanner exit 0)"
	}
	lines := strings.Split(strings.ReplaceAll(string(o.Stderr), "\r", ""), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.TrimSpace(lines[i]) != "" {
			detail := []rune(lines[i])
			reason += ": " + string(detail[:min(len(detail), 160)])
			break
		}
	}
	return Row{Scanner: scanner, Status: "error", Note: &reason}
}

func band(v any) string {
	switch s := strings.ToLower(str(v)); s {
	case "critical", "high", "low", "medium":
		return s
	case "moderate":
		return "medium"
	}
	return "unknown"
}

func (r *Row) add(s string) {
	r.Total++
	switch s {
	case "critical":
		r.Critical++
	case "high":
		r.High++
	case "medium":
		r.Medium++
	case "low":
		r.Low++
	default:
		r.Unknown++
	}
}

// npm, Composer and Cargo use nonzero exits for findings. Only a valid
// document supplies counts. govulncheck also requires a successful exit.
func Normalize(scanner string, o Output, evidence, note string) Row {
	r := Row{Scanner: scanner, Status: "ok"}
	if scanner == "govulncheck" {
		if o.Exit != 0 || !r.goStream(o.Raw) {
			return failed(scanner, o)
		}
		return r
	}
	doc := obj(document(o.Raw))
	switch scanner {
	case "npm-audit":
		counts := obj(obj(doc["metadata"])["vulnerabilities"])
		if counts == nil {
			return failed(scanner, o)
		}
		// Never expand a count to an array of that many severity strings.
		for key, dst := range map[string]*int{"critical": &r.Critical, "high": &r.High, "moderate": &r.Medium, "low": &r.Low, "info": &r.Unknown} {
			if counts[key] == nil {
				continue
			}
			n, ok := counts[key].(json.Number)
			value, err := strconv.Atoi(n.String())
			if !ok || err != nil || value < 0 || value > math.MaxInt-r.Total {
				return failed(scanner, o)
			}
			*dst = value
			r.Total += value
		}
	case "composer-audit":
		if o.Exit == 0 && len(o.Raw) == 0 && bytes.Contains(o.Stderr, []byte("No packages - skipping audit.")) {
			evidence = "none"
			note = "composer reported no packages to audit"
		} else if !r.composer(doc["advisories"]) {
			return failed(scanner, o)
		}
		r.Evidence = evidence
		if note != "" {
			r.Note = &note
		}
	case "cargo-audit":
		list, ok := obj(doc["vulnerabilities"])["list"].([]any)
		if !ok {
			return failed(scanner, o)
		}
		for _, item := range list {
			advisory := obj(obj(item)["advisory"])
			if advisory == nil {
				return failed(scanner, o)
			}
			s := band(advisory["severity"])
			if vector, ok := advisory["cvss"].(string); ok && s == "unknown" {
				s = cvss.Band3(vector)
			}
			r.add(s)
		}
	default:
		return failed(scanner, o)
	}
	return r
}

func (r *Row) composer(value any) bool {
	// Composer keys lists by package. Older output can also be a flat list.
	addList := func(v any) bool {
		rows, ok := v.([]any)
		if !ok {
			return false
		}
		for _, a := range rows {
			if obj(a) == nil {
				return false
			}
			r.add(band(obj(a)["severity"]))
		}
		return true
	}
	if packages, ok := value.(object); ok {
		for _, advisories := range packages {
			if !addList(advisories) {
				return false
			}
		}
		return true
	}
	return addList(value)
}

func (r *Row) goStream(raw []byte) bool {
	// Pretty-printed adjacent JSON documents, not one message per line.
	dec := json.NewDecoder(bytes.NewReader(raw))
	recognized := false
	seen := map[string]bool{}
	for {
		var message json.RawMessage
		if err := dec.Decode(&message); err == io.EOF {
			break
		} else if err != nil {
			return false
		}
		m := obj(document(message))
		if m == nil {
			return false
		}
		for _, key := range []string{"config", "progress", "osv", "finding"} {
			if _, ok := m[key]; ok {
				recognized = true
			}
		}
		if f, ok := m["finding"]; ok {
			id := str(obj(f)["osv"])
			if id == "" {
				id = "unknown"
			}
			seen[id] = true
		}
	}
	r.Unknown = len(seen)
	r.Total = r.Unknown
	return recognized
}

type PipTarget struct {
	Name string
	Output
}

type pipID struct{ name, version, id string }
type pipFinding struct {
	key      pipID
	severity string
}

func pipFindings(raw []byte) ([]pipFinding, bool) {
	doc := document(raw)
	if m := obj(doc); m != nil {
		doc = m["dependencies"]
	}
	deps, ok := doc.([]any)
	if !ok {
		return nil, false
	}
	var findings []pipFinding
	for _, d := range deps {
		dep := obj(d)
		if dep == nil {
			return nil, false
		}
		if dep["vulns"] == nil {
			continue
		}
		vulns, ok := dep["vulns"].([]any)
		if !ok {
			return nil, false
		}
		for _, v := range vulns {
			if obj(v) == nil {
				return nil, false
			}
			key := pipID{str(dep["name"]), str(dep["version"]), str(obj(v)["id"])}
			findings = append(findings, pipFinding{key, band(obj(v)["severity"])})
		}
	}
	return findings, true
}

// Merge only completed targets. The first occurrence of a package/version/id
// decides its band, and a failed sibling cannot erase reported advisories.
func NormalizePip(targets []PipTarget) Row {
	r := Row{Scanner: "pip-audit", Status: "ok"}
	seen := map[pipID]bool{}
	var failures []string
	var last Output
	for _, target := range targets {
		findings, ok := pipFindings(target.Raw)
		if !ok {
			failures = append(failures, fmt.Sprintf("%s (exit %d)", target.Name, target.Exit))
			last = target.Output
			continue
		}
		for _, finding := range findings {
			if !seen[finding.key] {
				seen[finding.key] = true
				r.add(finding.severity)
			}
		}
	}
	if len(failures) == len(targets) {
		return failed(r.Scanner, last)
	}
	if len(failures) > 0 {
		r.Status = "partial"
		note := "pip-audit failed for: " + strings.Join(failures, " ")
		r.Note = &note
	}
	return r
}
