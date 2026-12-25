package pkgaudit

import (
	"cmp"
	"errors"
	"strings"

	"github.com/superbiche/safe/internal/cvss"
	"github.com/superbiche/safe/internal/kev"
	"github.com/superbiche/safe/internal/privtrust"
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
	if catalog == nil {
		return worst(append(append(database, ecosystem...), scored...)), nil
	}
	band := worst(scored)
	if len(database) > 0 {
		band = worst(database)
	} else if len(ecosystem) > 0 {
		band = worst(ecosystem)
	}
	ids := []string{text(record["id"])}
	for _, alias := range list(record["aliases"]) {
		ids = append(ids, text(alias))
	}
	if catalog.Lists(ids...) && bandRank[band] < bandRank["high"] {
		band = "high"
	}
	return band, nil
}

// moderate is the advisory databases' word for a medium band.
func moderate(band string) string {
	if band == "medium" {
		return "moderate"
	}
	return band
}
