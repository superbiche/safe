package pkgaudit

import (
	"cmp"
	"encoding/json"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/audittool"
	"github.com/superbiche/safe/internal/kev"
	"github.com/superbiche/safe/internal/strictjson"
)

const osvAPI = "https://api.osv.dev/v1/"

// An osvAnswer is every advisory OSV gave for one question. When a page fails,
// what the earlier pages held stays: it is still evidence.
type osvAnswer struct {
	Status string `json:"status"`
	Note   any    `json:"note"`
	Vulns  []any  `json:"vulns"`
}

// notAsked is the status of a question that would tell OSV an address.
const notAsked = "not_asked"

func (o osvAnswer) ok() bool { return o.Status == "ok" }

type osvPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

type osvQuery struct {
	Package   osvPackage `json:"package"`
	Version   string     `json:"version,omitempty"`
	PageToken string     `json:"page_token,omitempty"`
}

func newQuery(ecosystem, name, version string) osvQuery {
	if version == "latest" {
		version = ""
	}
	if ecosystem == "python" {
		// A published range knows nothing of a local segment (+cu128).
		version, _, _ = strings.Cut(version, "+")
	}
	return osvQuery{Package: osvPackage{advisoryEcosystem(ecosystem), name}, Version: version}
}

const maxPages = 10

// queryOSV asks for the advisories of a version, or of every version of the
// package when there is none. An answer can be only a page with the token of
// the next one. Every anomaly is a failure: a page that is not understood must
// never read as "no advisory".
func (a *Auditor) queryOSV(query osvQuery) osvAnswer {
	answer := osvAnswer{Status: "error", Vulns: []any{}}
	fail := func(note string) osvAnswer {
		answer.Note = note
		return answer
	}
	seen := map[string]bool{}
	for range maxPages {
		raw, err := a.post(osvAPI+"query", 8, query)
		if err != nil {
			if missingCurl(err) {
				return fail("curl not available")
			}
			return fail("OSV query failed")
		}
		value, err := decode(raw)
		if err != nil {
			return fail("OSV response is not a single JSON document")
		}
		if strictjson.ExactDocument(raw) != nil {
			return fail("OSV response has a repeated member")
		}
		page, ok := value.(map[string]any)
		vulns, isList := page["vulns"].([]any)
		if _, given := page["vulns"]; !ok || given && !isList {
			return fail("OSV response malformed")
		}
		answer.Vulns = append(answer.Vulns, vulns...)
		token, given := page["next_page_token"]
		if !given {
			answer.Status, answer.Note = "ok", nil
			return answer
		}
		next, _ := token.(string)
		if !pageToken(next) {
			return fail("OSV pagination token malformed")
		}
		if seen[next] {
			return fail("OSV pagination token repeated")
		}
		seen[next], query.PageToken = true, next
	}
	return fail("OSV pagination exceeded 10 pages")
}

func pageToken(token string) bool {
	return token != "" && len(token) <= 4096 &&
		!strings.ContainsFunc(token, func(r rune) bool { return r <= ' ' || r == 0x7f })
}

// An advisory is one OSV record as it applies to the audited version.
type advisory struct {
	ID         string `json:"id"`
	Severity   string `json:"severity"`
	Malware    bool   `json:"malware"`
	Affects    bool   `json:"affects"`
	Ambiguous  bool   `json:"ambiguous"`
	Unfixed    bool   `json:"unfixed"`
	Fixed      any    `json:"fixed"`
	Remediated bool   `json:"remediated"`
}

// classification keeps the members the documents always had. OSV matched the
// version itself, so every record it gave affects it.
type classification struct {
	Affecting  []advisory `json:"affecting"`
	Remediated []advisory `json:"remediated"`
	Ambiguous  []advisory `json:"ambiguous"`
	Unaffected []advisory `json:"unaffected"`
}

func newClassification() classification {
	return classification{[]advisory{}, []advisory{}, []advisory{}, []advisory{}}
}

func malwareID(id string) bool { return strings.HasPrefix(id, "MAL-") }

// classify reads the records OSV gave for one version of a package. A record
// that is malformed loses only its own severity: it stays an advisory, of
// unknown severity.
//
// alias gives the severity of a record whose own database has none; nil: it
// stays unknown.
func classify(vulns []any, ecosystem, name string, catalog *kev.Catalog, alias func(map[string]any) string) classification {
	out := newClassification()
	for _, vuln := range vulns {
		record, _ := vuln.(map[string]any)
		id, isText := record["id"].(string)
		if !isText {
			id = "unknown"
			if number, ok := record["id"].(json.Number); ok {
				id = number.String()
			}
		}
		row := advisory{ID: audittool.Clean(id), Severity: "unknown", Malware: malwareID(id), Affects: true}
		affected, err := affectedEntries(record, ecosystem, name)
		if err == nil {
			if band, sevErr := severity(record, affected, catalog); sevErr == nil {
				if row.Severity = band; band == "unknown" && alias != nil && record != nil {
					row.Severity = alias(record)
				}
			}
			if record != nil {
				fixed, known, rangeErr := fixedVersion(affected)
				row.Unfixed, row.Ambiguous = rangeErr == nil && fixed == "", rangeErr == nil && !known
				if fixed != "" {
					row.Fixed = audittool.Clean(fixed)
				}
			}
		}
		out.Affecting = append(out.Affecting, row)
		if row.Ambiguous {
			out.Ambiguous = append(out.Ambiguous, row)
		}
	}
	return out
}

// comparable are the ranges whose events are versions.
func comparableRanges(entry map[string]any) ([][]map[string]any, error) {
	ranges, err := objects(entry["ranges"])
	if err != nil {
		return nil, err
	}
	var out [][]map[string]any
	for _, r := range ranges {
		if r["type"] != "SEMVER" && r["type"] != "ECOSYSTEM" {
			continue
		}
		events, err := objects(r["events"])
		if err != nil {
			return nil, err
		}
		if len(events) > 0 {
			out = append(out, events)
		}
	}
	return out, nil
}

// fixedVersion is the highest version that fixes the advisory. known is false
// when the record names no version at all, only commits.
func fixedVersion(affected []map[string]any) (fixed string, known bool, err error) {
	for _, entry := range affected {
		ranges, err := comparableRanges(entry)
		if err != nil {
			return "", false, err
		}
		known = known || len(ranges) > 0 || len(list(entry["versions"])) > 0
		for _, events := range ranges {
			for _, event := range events {
				if v := text(event["fixed"]); v != "" && (fixed == "" || compareVersions(v, fixed) >= 0) {
					fixed = v
				}
			}
		}
	}
	return fixed, known, nil
}

// merge adds the advisories of another version. One advisory counts once.
func (c *classification) merge(other classification) {
	add := func(rows *[]advisory, more []advisory) {
		*rows = append(*rows, more...)
		slices.SortStableFunc(*rows, func(a, b advisory) int {
			return cmp.Or(strings.Compare(a.ID, b.ID), cmp.Compare(bandRank[b.Severity], bandRank[a.Severity]))
		})
		*rows = slices.CompactFunc(*rows, func(a, b advisory) bool { return a.ID == b.ID })
	}
	add(&c.Affecting, other.Affecting)
	add(&c.Ambiguous, other.Ambiguous)
}

// remediates names the advisories the young versions are the fix of, when
// every one of them is a fix. An old fix must not vouch for another young
// version, and a "fixed" event counts only in a range that has a start.
func remediates(vulns []any, ecosystem, name string, young []string) []string {
	var ids []string
	covered := map[string]bool{}
	for _, vuln := range vulns {
		record, _ := vuln.(map[string]any)
		affected, err := affectedEntries(record, ecosystem, name)
		if err != nil {
			continue
		}
		var fixes []string
		for _, entry := range affected {
			ranges, err := comparableRanges(entry)
			if err != nil {
				continue
			}
			for _, events := range ranges {
				if !slices.ContainsFunc(events, func(e map[string]any) bool { return isText(e["introduced"]) }) {
					continue
				}
				for _, event := range events {
					if v, ok := event["fixed"].(string); ok {
						fixes = append(fixes, v)
					}
				}
			}
		}
		if !slices.ContainsFunc(fixes, func(v string) bool { return slices.Contains(young, v) }) {
			continue
		}
		if id := text(record["id"]); id != "" {
			ids = append(ids, audittool.Clean(id))
		}
		for _, v := range fixes {
			covered[v] = true
		}
	}
	if len(young) == 0 || slices.ContainsFunc(young, func(v string) bool { return !covered[v] }) {
		return nil
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

func isText(value any) bool {
	_, ok := value.(string)
	return ok
}
