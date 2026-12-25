package pkgaudit

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/kev"
)

const (
	vectorMedium = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
	vectorCrit   = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
)

func object(t *testing.T, raw string) map[string]any {
	t.Helper()
	value, err := decode([]byte(raw))
	if err != nil {
		t.Fatalf("%v in %s", err, raw)
	}
	record, _ := value.(map[string]any)
	return record
}

func TestOneSourceDecidesTheSeverity(t *testing.T) {
	catalog, err := kev.Parse([]byte(`{"count":1,"vulnerabilities":[{"cveID":"CVE-2024-0001"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	score := func(kind, vector string) string {
		return fmt.Sprintf(`"severity":[{"type":%q,"score":%q}]`, kind, vector)
	}
	eco := `"affected":[{"package":{"ecosystem":"npm","name":"left"},"ecosystem_specific":{"severity":"critical"}}]`
	for _, one := range []struct{ name, record, want, without string }{
		{"the database's label", `{"database_specific":{"severity":"MODERATE"},` + eco + `,` + score("CVSS_V3", vectorCrit) + `}`, "moderate", "critical"},
		{"the ecosystem's label", `{` + eco + `,` + score("CVSS_V3", vectorMedium) + `}`, "critical", "critical"},
		{"another package's label", `{` + strings.Replace(eco, "left", "right", 1) + `,` + score("CVSS_V3", vectorMedium) + `}`, "moderate", "moderate"},
		{"a vector alone", `{` + score("CVSS_V3", vectorCrit) + `}`, "critical", "critical"},
		{"a vector without its scope", `{` + score("CVSS_V3", strings.Replace(vectorCrit, "/S:U", "", 1)) + `}`, "unknown", "unknown"},
		{"a 4.0 vector nobody can score", `{` + score("CVSS_V4", "CVSS:4.0/AV:N") + `}`, "high", "high"},
		{"nothing", `{}`, "unknown", "unknown"},
		{"a word nobody knows", `{"database_specific":{"severity":"spicy"}}`, "unknown", "unknown"},
		{"nobody maintains it", `{"affected":[{"package":{"ecosystem":"npm","name":"left"},"database_specific":{"informational":"unmaintained"}}]}`, "low", "low"},
		{"unsound code", `{"affected":[{"package":{"ecosystem":"npm","name":"left"},"database_specific":{"informational":"unsound"}}]}`, "unknown", "unknown"},
		{"a notice with a severity", `{"database_specific":{"severity":"HIGH"},"affected":[{"package":{"ecosystem":"npm","name":"left"},"database_specific":{"informational":"notice"}}]}`, "high", "high"},
		{"an exploited one", `{"aliases":["CVE-2024-0001"],"database_specific":{"severity":"LOW"}}`, "high", "low"},
		{"an exploited critical one", `{"id":"CVE-2024-0001","database_specific":{"severity":"CRITICAL"}}`, "critical", "critical"},
	} {
		record := object(t, one.record)
		affected, err := affectedEntries(record, "npm", "left")
		if err != nil {
			t.Fatal(err)
		}
		if got, err := severity(record, affected, catalog); err != nil || got != one.want {
			t.Errorf("%s: %s, %v", one.name, got, err)
		}
		// Without the catalog nothing is lowered.
		if got, err := severity(record, affected, nil); err != nil || got != one.without {
			t.Errorf("%s, no catalog: %s, %v", one.name, got, err)
		}
	}
}

func TestOnlyGitHubsListIsOfLowImpact(t *testing.T) {
	catalog, err := kev.Parse([]byte(`{"count":1,"vulnerabilities":[{"cveID":"CVE-2024-0001"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for raw, want := range map[string]bool{
		`{"database_specific":{"cwe_ids":["CWE-400","CWE-1333"]}}`: true,
		`{"database_specific":{"cwe_ids":["CWE-400","CWE-22"]}}`:   false,
		`{"database_specific":{"cwe_ids":["CWE-400",400]}}`:        false,
		`{"database_specific":{"cwe_ids":[]}}`:                     false,
		`{"database_specific":{"cwe_ids":"CWE-400"}}`:              false,
		`{}`: false,
		`{"aliases":["CVE-2024-0001"],"database_specific":{"cwe_ids":["CWE-400"]}}`:          false,
		`{"aliases":["CVE-2024-0002"],"database_specific":{"cwe_ids":["CWE-400"]},"id":"x"}`: true,
	} {
		if got := lowImpact(object(t, raw), catalog); got != want {
			t.Errorf("%s: %v", raw, got)
		}
		if lowImpact(object(t, raw), nil) {
			t.Errorf("%s: of low impact while nothing says whether it is exploited", raw)
		}
	}
}

func TestAMalformedRecordStaysAnAdvisory(t *testing.T) {
	catalog := &kev.Catalog{}
	for _, raw := range []string{
		`{"id":"A","severity":"high"}`, `{"id":"A","severity":[1]}`, `{"id":"A","affected":{}}`, `{"id":"A","severity":[{"type":"CVSS_V3","score":9}]}`,
	} {
		out := classify([]any{object(t, raw)}, "npm", "left", catalog, nil)
		if len(out.Affecting) != 1 || out.Affecting[0].Severity != "unknown" || !out.Affecting[0].Affects {
			t.Errorf("%s: %+v", raw, out.Affecting)
		}
	}
	if out := classify([]any{"text", nil}, "npm", "left", catalog, nil); len(out.Affecting) != 2 || out.Affecting[0].ID != "unknown" {
		t.Errorf("records that are not objects: %+v", out)
	}
	if out := classify([]any{object(t, `{"id":"A\u001b[2J\u202eB"}`)}, "npm", "left", catalog, nil); strings.ContainsAny(out.Affecting[0].ID, "\x1b\u202e") {
		t.Errorf("an identifier reaches the terminal as %q", out.Affecting[0].ID)
	}
}

func TestTheFixOfAnAdvisoryMayBeYoung(t *testing.T) {
	record := func(id, events string) any {
		return object(t, `{"id":"`+id+`","affected":[{"package":{"ecosystem":"npm","name":"left"},"ranges":[{"type":"SEMVER","events":[`+events+`]}]}]}`)
	}
	vulns := []any{
		record("A", `{"introduced":"0"},{"fixed":"1.1.0"}`), record("B", `{"introduced":"0"},{"fixed":"2.0.0"}`),
		record("C", `{"fixed":"3.0.0"}`),
	}
	for _, one := range []struct {
		young string
		want  []string
	}{
		{"1.1.0", []string{"A"}}, {"1.1.0 2.0.0", []string{"A", "B"}},
		{"1.1.0 9.0.0", nil}, // an old fix does not vouch for another young version
		{"3.0.0", nil},       // no start: the range says nothing
		{"", nil},
	} {
		if got := remediates(vulns, "npm", "left", strings.Fields(one.young)); !slices.Equal(got, one.want) {
			t.Errorf("%q: %v", one.young, got)
		}
	}
}

func TestEveryPageOfAnAnswerIsReadOrTheAnswerFails(t *testing.T) {
	d := newDesk(t)
	page := func(id, token string) string {
		more := ""
		if token != "" {
			more = `,"next_page_token":"` + token + `"`
		}
		return `{"vulns":[{"id":"` + id + `"}]` + more + `}`
	}
	ask := func() (osvAnswer, []string) {
		answer := d.queryOSV(newQuery("npm", "left", "1.0.0"))
		var ids []string
		for _, vuln := range answer.Vulns {
			ids = append(ids, text(member(vuln, "id")))
		}
		return answer, ids
	}
	d.answers["left@1.0.0"], d.answers["left@1.0.0p2"] = page("A", "p2"), page("B", "")
	if answer, ids := ask(); !answer.ok() || !slices.Equal(ids, []string{"A", "B"}) {
		t.Fatalf("%+v", answer)
	}
	for name, second := range map[string]string{
		"a repeated token": page("B", "p2"), "an empty token": `{"next_page_token":""}`, "a token that is no text": `{"next_page_token":7}`,
		"a token with a line break": `{"next_page_token":"a\n"}`, "no JSON": `<html>`, "two documents": `{}{}`, "a list": `[]`, "vulns of another shape": `{"vulns":{}}`,
		"vulns twice": `{"vulns":[{"id":"B"}],"vulns":[]}`, "a null list": `{"vulns":null}`,
	} {
		d.answers["left@1.0.0p2"] = second
		// What the first page said stays evidence.
		if answer, ids := ask(); answer.ok() || !slices.Contains(ids, "A") || answer.Note == nil {
			t.Errorf("%s: %+v", name, answer)
		}
	}
	for i := range maxPages + 1 {
		token := ""
		if i > 0 {
			token = fmt.Sprint("t", i)
		}
		d.answers["left@1.0.0"+token] = page("A", fmt.Sprint("t", i+1))
	}
	if answer, _ := ask(); answer.ok() {
		t.Error("a chain without an end is an answer")
	}
}

func TestALocalSegmentIsNotAskedOfTheDatabase(t *testing.T) {
	if q := newQuery("python", "torch", "2.4.1+cu121"); q.Version != "2.4.1" {
		t.Errorf("asked %q", q.Version)
	}
	if q := newQuery("npm", "left", "latest"); q.Version != "" {
		t.Errorf("asked %q", q.Version)
	}
}

func TestAdvisoriesOfTwoVersionsCountOnce(t *testing.T) {
	a, b := newClassification(), newClassification()
	a.Affecting = []advisory{{ID: "A", Severity: "low"}, {ID: "B", Severity: "high"}}
	b.Affecting = []advisory{{ID: "A", Severity: "critical"}}
	a.merge(b)
	if raw, _ := json.Marshal(a.Affecting); len(a.Affecting) != 2 || a.Affecting[0].Severity != "critical" {
		t.Errorf("%s", raw)
	}
}

func TestAffectedNamesNormalizeByEcosystemAndMalformedRangesKeepSeverity(t *testing.T) {
	catalog := &kev.Catalog{}
	// PyPI (PEP 503), Packagist (lowercase), and crates.io (-/_ fold) match their normal forms.
	for _, one := range []struct {
		eco, queryName, advisoryName string
	}{
		{"PyPI", "flask", "Flask"},
		{"PyPI", "typing_extensions", "Typing-Extensions"},
		{"Packagist", "vendor/pkg", "Vendor/Pkg"},
		{"crates.io", "my_crate", "my-crate"},
	} {
		raw := fmt.Sprintf(`{"id":"ADV-1","affected":[{"package":{"ecosystem":%q,"name":%q},"ecosystem_specific":{"severity":"CRITICAL"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0.0"}]}]}]}`,
			one.eco, one.advisoryName)
		out := classify([]any{object(t, raw)}, one.eco, one.queryName, catalog, nil)
		if len(out.Affecting) != 1 || out.Affecting[0].Severity != "critical" || out.Affecting[0].Fixed != "2.0.0" {
			t.Errorf("%s (%s vs %s): %+v", one.eco, one.queryName, one.advisoryName, out.Affecting)
		}
		if fixes := remediates([]any{object(t, raw)}, one.eco, one.queryName, []string{"2.0.0"}); !slices.Equal(fixes, []string{"ADV-1"}) {
			t.Errorf("remediates %s (%s vs %s): %v", one.eco, one.queryName, one.advisoryName, fixes)
		}
	}
	// Malformed optional ranges or events must not alter a valid severity band.
	for _, one := range []struct{ raw, want string }{
		{`{"id":"GHSA-crit-range","database_specific":{"severity":"CRITICAL"},"affected":[{"package":{"ecosystem":"npm","name":"left"},"ranges":7}]}`, "critical"},
		{`{"id":"GHSA-crit-events","database_specific":{"severity":"CRITICAL"},"affected":[{"package":{"ecosystem":"npm","name":"left"},"ranges":[{"type":"SEMVER","events":7}]}]}`, "critical"},
		{`{"id":"GHSA-low-range","database_specific":{"severity":"LOW"},"affected":[{"package":{"ecosystem":"npm","name":"left"},"ranges":[7]}]}`, "low"},
	} {
		out := classify([]any{object(t, one.raw)}, "npm", "left", catalog, nil)
		if len(out.Affecting) != 1 || out.Affecting[0].Severity != one.want || out.Affecting[0].Fixed != nil || out.Affecting[0].Ambiguous {
			t.Errorf("%s: %+v", one.raw, out.Affecting)
		}
	}
}
