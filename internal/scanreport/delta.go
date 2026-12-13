package scanreport

import (
	"errors"
	"sort"
)

type Previous struct {
	Result, SBOM []byte
	FallbackDate string
}

type Delta struct {
	Previous *string  `json:"previous_scan"`
	Added    int      `json:"packages_added"`
	Removed  int      `json:"packages_removed"`
	New      []string `json:"new_cves"`
}

func componentKeys(s inventory) []string {
	keys := make([]string, 0, len(s.Components))
	for _, c := range s.Components {
		keys = append(keys, c.Name+"@"+first(c.Version, "unknown"))
	}
	return keys
}

// Array subtraction keeps every unmatched occurrence on the left, while
// any match on the right removes all occurrences of that key.
func difference(left, right []string) int {
	seen := make(map[string]bool, len(right))
	for _, s := range right {
		seen[s] = true
	}
	n := 0
	for _, s := range left {
		if !seen[s] {
			n++
		}
	}
	return n
}

func delta(current inventory, findings []Finding, previous *Previous) (Delta, error) {
	d := Delta{New: []string{}}
	if previous == nil {
		return d, nil
	}
	var old inventory
	var report struct {
		Date, Timestamp string
		CVE             struct{ Findings []struct{ ID string } } `json:"cve_scan"`
	}
	if decode(previous.SBOM, &old) != nil || decode(previous.Result, &report) != nil {
		return d, errors.New("invalid previous scan")
	}
	stamp := first(report.Date, report.Timestamp, previous.FallbackDate)
	if stamp != "" {
		d.Previous = &stamp
	}
	before, after := componentKeys(old), componentKeys(current)
	d.Added = difference(after, before)
	d.Removed = difference(before, after)
	seen := map[string]bool{}
	for _, f := range report.CVE.Findings {
		seen[f.ID] = true
	}
	for _, f := range findings {
		if !seen[f.ID] {
			d.New = append(d.New, f.ID)
			seen[f.ID] = true
		}
	}
	sort.Strings(d.New)
	return d, nil
}
