package pkgaudit

import (
	"cmp"
	"errors"
	"io"
	"net/url"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/cvss"
	"github.com/superbiche/safe/internal/kev"
	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/strictjson"
)

// Bands of severity, by rank. An unknown one can be anything: it ranks just
// below high, so it is never hidden by a band that does not gate.
var bandRank = map[string]int{"low": 1, "moderate": 2, "unknown": 3, "high": 4, "critical": 5}

func worst(bands []string) string {
	top := ""
	for _, band := range bands {
		if bandRank[band] > bandRank[top] {
			top = band
		}
	}
	return cmp.Or(top, "unknown")
}

// label reads a severity a database wrote in words.
func label(value any) []string {
	band := strings.ToLower(text(value))
	if band == "medium" {
		band = "moderate"
	}
	if band == "unknown" || bandRank[band] == 0 {
		return nil
	}
	return []string{band}
}

var errShape = errors.New("not the shape of an OSV record")

// objects reads a member that is a list of objects or is not there.
func objects(value any) ([]map[string]any, error) {
	if value == nil {
		return nil, nil
	}
	items, ok := value.([]any)
	if !ok {
		return nil, errShape
	}
	out := make([]map[string]any, len(items))
	for i, item := range items {
		if out[i], ok = item.(map[string]any); !ok {
			return nil, errShape
		}
	}
	return out, nil
}

// normalAdvisoryName is the normal form of a package name in its OSV ecosystem.
func normalAdvisoryName(ecosystem, name string) string {
	switch ecosystem {
	case "PyPI":
		return privtrust.NormalizeName("python", name)
	case "Packagist":
		return strings.ToLower(name)
	case "crates.io":
		return strings.ReplaceAll(strings.ToLower(name), "_", "-")
	}
	return name
}

// affectedEntries are the parts of an OSV record about one package.
func affectedEntries(record map[string]any, ecosystem, name string) ([]map[string]any, error) {
	all, err := objects(record["affected"])
	if err != nil {
		return nil, err
	}
	want := normalAdvisoryName(ecosystem, name)
	var own []map[string]any
	for _, entry := range all {
		if text(member(entry, "package", "ecosystem")) == ecosystem &&
			normalAdvisoryName(ecosystem, text(member(entry, "package", "name"))) == want {
			own = append(own, entry)
		}
	}
	return own, nil
}

// OSVSeverity returns the band of an OSV record for one package under the
// severity source order (database label, ecosystem label, CVSS vectors, KEV
// floor; without the catalog, the most severe of every source).
func OSVSeverity(record map[string]any, ecosystem, name string, catalog *kev.Catalog) (string, error) {
	affected, err := affectedEntries(record, ecosystem, name)
	if err != nil {
		return "", err
	}
	return severity(record, affected, catalog)
}

// OSVSeveritySources are the labels and vectors that OSVSeverity reads, as the
// record writes them: the database's label, the ecosystem's, then the vectors.
func OSVSeveritySources(record map[string]any, ecosystem, name string) []string {
	affected, _ := affectedEntries(record, ecosystem, name)
	sources := []string{text(member(record, "database_specific", "severity"))}
	vectors, _ := objects(record["severity"])
	for _, entry := range affected {
		sources = append(sources, text(member(entry, "ecosystem_specific", "severity")))
		more, _ := objects(entry["severity"])
		vectors = append(vectors, more...)
	}
	for _, vector := range vectors {
		sources = append(sources, text(vector["score"]))
	}
	return sources
}

// severity is the band of an OSV record for one package, whose entries are
// affected. Each source is a general score, not the severity in a project, so
// they do not add up: the database's own label decides, the ecosystem's comes
// next, and the CVSS vectors only when there is no label. A vulnerability of
// the KEV catalog is at least high. Without the catalog nothing may be
// lowered: the band is the most severe of every source.
func severity(record map[string]any, affected []map[string]any, catalog *kev.Catalog) (string, error) {
	vectors, err := objects(record["severity"])
	if err != nil {
		return "", err
	}
	database := label(member(record, "database_specific", "severity"))
	var ecosystem, scored []string
	for _, entry := range affected {
		ecosystem = append(ecosystem, label(member(entry, "ecosystem_specific", "severity"))...)
		more, err := objects(entry["severity"])
		if err != nil {
			return "", err
		}
		vectors = append(vectors, more...)
	}
	for _, vector := range vectors {
		value, isText := vector["score"].(string)
		switch vector["type"] {
		case "CVSS_V3":
			if vector["score"] == nil {
				continue
			}
			if !isText {
				return "", errShape
			}
			scored = append(scored, moderate(cvss.Band3(value)))
		case "CVSS_V4":
			// A vector that cannot be scored is high, never low.
			band := "high"
			if score, ok := cvss.Score4(value); ok {
				band = moderate(cvss.Band(score))
			}
			scored = append(scored, band)
		}
	}
	if len(database)+len(ecosystem)+len(scored) == 0 && noVulnerability(affected) {
		scored = []string{"low"}
	}
	if catalog == nil {
		return worst(append(append(database, ecosystem...), scored...)), nil
	}
	band := worst(scored)
	if len(database) > 0 {
		band = worst(database)
	} else if len(ecosystem) > 0 {
		band = worst(ecosystem)
	}
	if catalog.Lists(knownAs(record)...) && bandRank[band] < bandRank["high"] {
		band = "high"
	}
	return band, nil
}

// knownAs are the identifiers of a record: its own, then its aliases.
func knownAs(record map[string]any) []string {
	ids := []string{text(record["id"])}
	for _, alias := range list(record["aliases"]) {
		ids = append(ids, text(alias))
	}
	return ids
}

// noVulnerability reports a record that RustSec keeps for information: nobody
// maintains the package any more, or a notice about it. An "unsound" one is
// about a defect of the code.
func noVulnerability(affected []map[string]any) bool {
	return len(affected) > 0 && !slices.ContainsFunc(affected, func(entry map[string]any) bool {
		kind := text(member(entry, "database_specific", "informational"))
		return kind != "unmaintained" && kind != "notice"
	})
}

// lowImpactWeaknesses is the list of GitHub's preset "Dismiss low impact
// issues for development-scoped dependencies" for Dependabot, as published on
// https://docs.github.com/en/code-security/reference/supply-chain-security/criteria-for-preset-rules
// (read on 2026-12-25). Most are ways to waste resources or to fail.
var lowImpactWeaknesses = strings.Fields(`CWE-178 CWE-185 CWE-248 CWE-252 CWE-377 CWE-391 CWE-400 CWE-409 CWE-451 CWE-544 CWE-665 CWE-668
	CWE-674 CWE-696 CWE-703 CWE-754 CWE-755 CWE-770 CWE-835 CWE-908 CWE-1119 CWE-1254 CWE-1333`)

// presetEcosystems are those where the preset applies: GitHub's npm, and the
// two that the operator added (ticket 1504).
var presetEcosystems = []string{"npm", "python", "php"}

// lowImpact reports whether every weakness of a record is on that list. It
// says nothing of a record without weaknesses, of one the KEV catalog lists,
// or while the catalog cannot be read.
func lowImpact(record map[string]any, catalog *kev.Catalog) bool {
	weaknesses := list(member(record, "database_specific", "cwe_ids"))
	return catalog != nil && !catalog.Lists(knownAs(record)...) && len(weaknesses) > 0 &&
		!slices.ContainsFunc(weaknesses, func(id any) bool { return !slices.Contains(lowImpactWeaknesses, text(id)) })
}

// aliasBand is the severity of a vulnerability whose own database gives none,
// as Go's and RustSec's: the label in GitHub's record of the same one. A
// record that cannot be read leaves it unknown, and one that the KEV catalog
// lists, by a name that only GitHub's record gives, is at least high.
func (a *Auditor) aliasBand(stderr io.Writer, record map[string]any, catalog *kev.Catalog) string {
	var bands []string
	for _, id := range knownAs(record) {
		if !strings.HasPrefix(id, "GHSA-") || id == record["id"] || !advisoryName.MatchString(id) {
			continue
		}
		raw, err := a.getSaying(stderr, osvAPI+"vulns/"+url.PathEscape(id), 8)
		if err != nil {
			return "unknown"
		}
		other := osvRecord(raw, id)
		if other == nil {
			return "unknown"
		}
		if text(other["withdrawn"]) != "" {
			continue
		}
		bands = append(bands, label(member(other, "database_specific", "severity"))...)
		if catalog.Lists(knownAs(other)...) {
			bands = append(bands, "high")
		}
	}
	return worst(bands)
}

// osvRecord reads one record of OSV, nil when it is not the one asked for.
func osvRecord(raw []byte, id string) map[string]any {
	value, err := decode(raw)
	record, _ := value.(map[string]any)
	if err != nil || strictjson.ExactDocument(raw) != nil || record["id"] != id {
		return nil
	}
	return record
}

// moderate is the advisory databases' word for a medium band.
func moderate(band string) string {
	if band == "medium" {
		return "moderate"
	}
	return band
}
