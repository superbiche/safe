package scanreport

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/superbiche/safe/internal/strictjson"
)

// Scanner extension maps may contain distinct names like Foo and foo.
// Fold the fields we bind to structs under the decoder's own rule, leaving
// other names case-sensitive.
func scannerField(key string) string {
	folded := strictjson.FoldName(key)
	if scannerFields[folded] {
		return folded
	}
	return key
}

var scannerFields = func() map[string]bool {
	fields := map[string]bool{}
	for _, name := range []string{"components", "type", "name", "version", "purl", "metadata", "tools", "note",
		"error", "skipped", "partial", "skip_reason", "results", "packages", "package",
		"ecosystem", "vulnerabilities", "id", "summary", "details", "aliases",
		"database_specific", "severity", "matches", "artifact", "vulnerability",
		"description", "relatedVulnerabilities"} {
		fields[strictjson.FoldName(name)] = true
	}
	return fields
}()

type inventory struct {
	Components []struct{ Type, Name, Version, Purl string }
	Metadata   struct{ Tools json.RawMessage }
}

func (s inventory) summary() Summary {
	result := Summary{Ecosystems: map[string]int{"npm": 0, "python": 0, "php": 0, "rust": 0, "go": 0}}
	for _, c := range s.Components {
		if c.Type != "file" {
			result.Packages++
		}
		kind, _, ok := strings.Cut(c.Purl, "/")
		if !ok {
			continue
		}
		switch kind {
		case "pkg:npm":
			result.Ecosystems["npm"]++
		case "pkg:pypi":
			result.Ecosystems["python"]++
		case "pkg:composer":
			result.Ecosystems["php"]++
		case "pkg:cargo":
			result.Ecosystems["rust"]++
		case "pkg:golang":
			result.Ecosystems["go"]++
		}
	}
	return result
}

func status(word, note string) Status {
	if note == "" {
		return Status{Status: word}
	}
	return Status{word, &note}
}

// CycloneDX has both an array form and a tools.components form. Only the
// safe-audit marker describes why a locally generated inventory is empty.
func (s inventory) status() Status {
	raw := bytes.TrimSpace(s.Metadata.Tools)
	if len(raw) > 0 && raw[0] == '{' {
		var wrapper struct{ Components json.RawMessage }
		_ = json.Unmarshal(raw, &wrapper)
		raw = wrapper.Components
	}
	var tools []struct {
		Name string
		Note *string
	}
	_ = json.Unmarshal(raw, &tools)
	for _, t := range tools {
		if t.Name != "safe-audit" || t.Note == nil {
			continue
		}
		lower := strings.ToLower(*t.Note)
		switch {
		case strings.Contains(lower, "failed"):
			return status("error", *t.Note)
		case strings.Contains(lower, "unavailable"):
			return status("skipped", *t.Note)
		default:
			return status("ok", *t.Note)
		}
	}
	return status("ok", "")
}

type osvDocument struct {
	Error, Partial, Skipped string
	SkipReason              string `json:"skip_reason"`
	Results                 []struct {
		Packages []struct {
			Package         struct{ Name, Version, Ecosystem string }
			Name, Version   string
			Vulnerabilities []struct {
				ID, Summary, Details string
				Aliases              []string
				Database             struct{ Severity any } `json:"database_specific"`
				Severity             any
			}
		}
	}
}

func (o osvDocument) status() Status {
	switch {
	case o.Error != "":
		return status("error", o.Error)
	case o.Partial != "":
		return status("partial", o.Partial)
	case o.SkipReason == "scanner_unavailable":
		return status("skipped", first(o.Skipped, "scanner unavailable"))
	case o.SkipReason == "no_lockfiles":
		return status("ok", o.Skipped)
	case o.Skipped != "":
		return status("skipped", o.Skipped)
	default:
		return status("ok", "")
	}
}

type grypeDocument struct {
	Error, Skipped string
	Matches        []struct {
		Artifact               struct{ Name, Version, Type string }
		Vulnerability          struct{ ID, Severity, Description string }
		RelatedVulnerabilities []struct{ Description string }
	}
}

func (g grypeDocument) status() Status {
	if g.Error != "" {
		return status("error", g.Error)
	}
	if g.Skipped != "" {
		return status("skipped", g.Skipped)
	}
	return status("ok", "")
}

type Finding struct {
	Source   string  `json:"source"`
	ID       string  `json:"id"`
	Severity any     `json:"severity"`
	Package  string  `json:"package"`
	Version  string  `json:"version"`
	Summary  *string `json:"summary"`
}

var auditEcosystems = map[string]string{"npm-audit": "npm", "composer-audit": "composer", "pip-audit": "python", "govulncheck": "go", "cargo-audit": "rust"}
var osvEcosystems = map[string]string{"npm": "npm", "packagist": "composer", "pypi": "python", "go": "go", "crates.io": "rust"}
var grypeEcosystems = map[string]string{"npm": "npm", "php-composer": "composer", "python": "python", "go-module": "go", "rust-crate": "rust"}

func ecosystem(names map[string]string, k string) string { return first(names[k], "other") }

func first(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
func description(values ...string) *string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return &v
		}
	}
	return nil
}

// Preserve the scan report's historical label and score mapping, including
// cached scores. The package verdict engine has its own severity policy.
func osvBand(raw any) string {
	v := strings.ToLower(fmt.Sprint(raw))
	switch {
	case strings.HasPrefix(v, "critical"):
		return "critical"
	case strings.HasPrefix(v, "high"):
		return "high"
	case strings.HasPrefix(v, "moderate"), strings.HasPrefix(v, "medium"):
		return "medium"
	case strings.HasPrefix(v, "low"):
		return "low"
	case strings.Contains(v, "9."), strings.Contains(v, "10."):
		return "critical"
	case strings.Contains(v, "7."), strings.Contains(v, "8."):
		return "high"
	case strings.Contains(v, "4."), strings.Contains(v, "5."), strings.Contains(v, "6."):
		return "medium"
	case strings.Contains(v, "0."), strings.Contains(v, "1."), strings.Contains(v, "2."), strings.Contains(v, "3."):
		return "low"
	}
	return "unknown"
}

// A finding retains the scanner's severity verbatim. Counts historically
// use the database label or first score, with unknown OSV counted as medium.
func osvSeverity(label, raw any) (any, string) {
	var shown any = "unknown"
	counted := any("unknown")
	// database_specific is open-ended. A numeric score keeps its JSON type.
	// Structured metadata cannot supply a label, so try the score array.
	switch label.(type) {
	case string, json.Number:
	default:
		label = nil
	}
	if label != nil && label != "" {
		shown, counted = label, label
	} else if rows, ok := raw.([]any); ok && len(rows) > 0 {
		row, _ := rows[0].(map[string]any)
		if row["score"] != nil {
			shown, counted = row["score"], row["score"]
		} else if row["type"] != nil {
			shown = row["type"]
		}
	} else if s, ok := raw.(string); ok {
		shown = s
	}
	band := osvBand(counted)
	if band == "unknown" {
		band = "medium"
	}
	return shown, band
}

func addBand(b *Bands, band string) bool {
	switch band {
	case "critical":
		b.Critical++
	case "high":
		b.High++
	case "medium":
		b.Medium++
	case "low":
		b.Low++
	default:
		return false
	}
	return true
}

func (r *Report) collect(o osvDocument, g grypeDocument) {
	// Count every occurrence. Keep only the first description per report key,
	// in the same lexical order as the original unique_by expression.
	r.CVE.Findings = []Finding{}
	seen := map[string]bool{}
	add := func(f Finding, eco, band string) {
		if addBand(&r.CVE.Bands, band) {
			c := r.Totals.ByEcosystem[eco]
			addBand(&c.Bands, band)
			r.Totals.ByEcosystem[eco] = c
		}
		key := f.key()
		if !seen[key] {
			seen[key] = true
			r.CVE.Findings = append(r.CVE.Findings, f)
		}
	}
	for _, result := range o.Results {
		for _, p := range result.Packages {
			eco := ecosystem(osvEcosystems, strings.ToLower(p.Package.Ecosystem))
			for _, v := range p.Vulnerabilities {
				id := v.ID
				if id == "" && len(v.Aliases) > 0 {
					id = v.Aliases[0]
				}
				sev, band := osvSeverity(v.Database.Severity, v.Severity)
				add(Finding{"osv", first(id, "unknown"), sev, first(p.Package.Name, p.Name, "unknown"), first(p.Package.Version, p.Version, "unknown"), description(v.Summary, v.Details)}, eco, band)
			}
		}
	}
	for _, m := range g.Matches {
		a, v := m.Artifact, m.Vulnerability
		desc := description(v.Description)
		for _, related := range m.RelatedVulnerabilities {
			if desc != nil {
				break
			}
			desc = description(related.Description)
		}
		add(Finding{"grype", first(v.ID, "unknown"), first(v.Severity, "unknown"), first(a.Name, "unknown"), first(a.Version, "unknown"), desc}, ecosystem(grypeEcosystems, a.Type), strings.ToLower(v.Severity))
	}
	sort.Slice(r.CVE.Findings, func(i, j int) bool { return r.CVE.Findings[i].key() < r.CVE.Findings[j].key() })
}

func (f Finding) key() string { return f.Source + ":" + f.ID + ":" + f.Package + ":" + f.Version }
