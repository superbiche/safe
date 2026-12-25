package scanreport

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func emptyInputs() Artifacts {
	return Artifacts{SBOM: []byte(`{"components":[]}`), OSV: []byte(`{"results":[]}`), Grype: []byte(`{"matches":[]}`), Audits: []byte("[]")}
}

func build(t *testing.T, in Artifacts) Report {
	t.Helper()
	r, err := Build(Metadata{Machine: "host", Date: "today", Strategy: "local-direct", ScanMode: "deps"}, in)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestReportCountsOccurrencesAndPreservesEvidence(t *testing.T) {
	in := emptyInputs()
	in.SBOM = []byte(`{"components":[{"name":"a","purl":"pkg:npm/a"},{"name":"a","purl":"pkg:npm/a"},{"name":"b","version":"2","purl":"pkg:pypi/b"},{"name":"c","purl":"pkg:composer/c"},{"name":"d","purl":"pkg:cargo/d"},{"name":"e","purl":"pkg:golang/e"},{"name":"file","type":"file"}]}`)
	in.OSV = []byte(`{"results":[{"packages":[{"package":{"name":"a","version":"1","ecosystem":"npm"},"vulnerabilities":[
 {"id":"A","database_specific":{"severity":"HIGH"},"summary":"first\nline\u001b"},
 {"id":"A","database_specific":{"severity":"HIGH"},"summary":"second"},
 {"aliases":["B"],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],"summary":" ","details":"long form"},
 {"id":"C","severity":[{"type":"CVSS_V3"}]}]}]}]}`)
	in.Grype = []byte(`{"matches":[
 {"artifact":{"type":"php-composer","name":"c","version":"2"},"vulnerability":{"id":"D","severity":"CrItIcAl"},"relatedVulnerabilities":[{"description":"related"}]},
 {"artifact":{"type":"binary"},"vulnerability":{"id":"A","severity":"Low"}}]}`)
	in.Audits = []byte(`[{"scanner":"composer-audit","status":"ok","total":1,"high":1},{"scanner":"composer-audit","status":"partial","total":2,"critical":1,"unknown":1,"root":"a"},{"scanner":"npm-audit","status":"covered","root":"m","covered_by":".","critical":90},{"scanner":"npm-audit","status":"covered","root":"n","covered_by":"."}]`)
	in.Source = []byte(`{"scanned_files":7,"total":1,"findings":[{"severity":"high","file":"x","line":2,"rule":"fixture","summary":"text","extra":true}]}`)
	in.Previous = &Previous{Result: []byte(`{"timestamp":"yesterday","cve_scan":{"findings":[{"id":"D"}]}}`), SBOM: []byte(`{"components":[{"name":"b","version":"2"},{"name":"old"}]}`)}
	r := build(t, in)
	if r.Summary.Packages != 6 || r.Summary.Ecosystems["npm"] != 2 {
		t.Fatal(r.Summary)
	}
	for _, k := range []string{"python", "php", "go", "rust"} {
		if r.Summary.Ecosystems[k] != 1 {
			t.Fatal(r.Summary)
		}
	}
	if r.Verdict != "WARN" || r.CVE.Bands != (Bands{2, 2, 1, 1}) || len(r.CVE.Findings) != 5 || r.Totals.Counts != (Counts{Bands{3, 3, 1, 1}, 1}) || r.Totals.Deduplicated {
		t.Fatalf("%+v", r)
	}
	by := r.Totals.ByEcosystem
	if by["npm"].Critical != 1 || by["composer"].Critical != 2 || by["other"].Low != 1 || len(r.Totals.Ecosystem) != 2 || r.Totals.Ecosystem[0].Root != "." {
		t.Fatal(r.Totals)
	}
	if d := r.Delta; d.Previous == nil || *d.Previous != "yesterday" || d.Added != 6 || d.Removed != 1 || !slices.Equal(d.New, []string{"A", "B", "C"}) {
		t.Fatal(d)
	}
	raw, err := json.Marshal(r)
	if err != nil || !bytes.Contains(raw, []byte(`"extra":true`)) || !bytes.Contains(raw, []byte(`"covered_by":"."`)) || bytes.Contains(raw, []byte("private_npm_filter")) {
		t.Fatalf("%s %v", raw, err)
	}
	cached, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	text, err := cached.Render("/report")
	if err != nil || strings.ContainsAny(text, "\x1b") || strings.Contains(text, "second") || strings.Index(text, "[HIGH]") < strings.Index(text, "[CRITICAL]") {
		t.Fatal(text, err)
	}
	for _, line := range []string{"[HIGH] A a@1 (osv) — first line", "[CRITICAL] B a@1 (osv) — long form", "[CRITICAL] D c@2 (grype) — related", "npm-audit: covered across 2 roots", "composer-audit 3 (critical 1, high 1, medium 0, low 0, unknown 1) across 2 roots", "composer-audit [a]: partial", "[high] fixture x:2 - text", "Details: /report"} {
		if !strings.Contains(text, line) {
			t.Errorf("missing %q in %s", line, text)
		}
	}
}

func TestCoverageAndVerdict(t *testing.T) {
	for _, tc := range []struct {
		name, osv, sbom, grype, audits, source string
		lock                                   bool
		verdict, degraded                      string
	}{
		{"empty", "", "", "", "", "", false, "GO", ""},
		{"no lock", `{"skip_reason":"no_lockfiles","skipped":"no locks"}`, "", "", "", "", false, "GO", ""},
		{"partial", `{"partial":"partial input"}`, `{"metadata":{"tools":[{"name":"safe-audit","note":"syft failed"}]}}`, `{"skipped":"absent"}`, "", "", false, "WARN", "osv-scanner partial (partial input); syft error (syft failed); grype skipped (absent)"},
		{"unavailable", `{"skip_reason":"scanner_unavailable"}`, `{"metadata":{"tools":{"components":[{"name":"safe-audit","note":"syft unavailable"}]}}}`, `{"error":"broken"}`, "", "", false, "WARN", "osv-scanner skipped (scanner unavailable); syft skipped (syft unavailable); grype error (broken)"},
		{"covered", "", "", "", `[{"scanner":"npm-audit","status":"unsupported"}]`, "", true, "GO", ""},
		{"uncovered", "", "", "", `[{"scanner":"npm-audit","status":"unsupported"}]`, "", false, "WARN", ""},
		{"lockless beside locked", "", "", "", `[{"scanner":"npm-audit","root":"web","status":"unsupported","note":"npm audit cannot read pnpm/yarn lockfiles; osv-scanner covers that evidence"},{"scanner":"npm-audit","root":"api","status":"unsupported","note":"no lockfile: these npm dependencies are not audited"}]`, "", true, "WARN", ""},
		{"scanner error", "", "", "", `[{"scanner":"cargo-audit","status":"error"}]`, "", false, "WARN", ""},
		{"source only", "", "", "", "", `{"total":1}`, false, "WARN", ""},
		{"unknown only", "", "", "", `[{"scanner":"pip-audit","status":"ok","unknown":1,"total":1}]`, "", false, "WARN", ""},
		{"grype missing matches", "", "", `{}`, "", "", false, "WARN", "grype error (grype output missing matches array)"},
		{"syft missing components", "", `{}`, "", "", "", false, "WARN", "syft error (syft output missing components array)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := emptyInputs()
			for dst, v := range map[*[]byte]string{&in.OSV: tc.osv, &in.SBOM: tc.sbom, &in.Grype: tc.grype, &in.Audits: tc.audits, &in.Source: tc.source} {
				if v != "" {
					*dst = []byte(v)
				}
			}
			in.HasNPMLock = tc.lock
			r := build(t, in)
			if r.Verdict != tc.verdict || r.Tools.DegradedSummary() != tc.degraded {
				t.Fatal(r.Verdict, r.Tools.DegradedSummary())
			}
			if r.Delta.New == nil || r.Delta.Previous != nil || r.CVE.Findings == nil || r.Totals.Ecosystem == nil {
				t.Fatal("empty arrays or previous scan changed")
			}
		})
	}
}

func TestCachedAdvisories(t *testing.T) {
	r, err := Parse([]byte(`{"verdict":"WARN","ecosystem_audits":[],"cve_scan":{"findings":[{"source":"osv","severity":"HIGH","id":"old","package":"p","version":"1"},{"source":"grype","severity":"critical","id":"a","summary":"` + strings.Repeat("é", 241) + `"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	text, err := r.Render("cache")
	if err != nil || !strings.Contains(text, "[CRITICAL] a unknown@unknown (grype)") || !strings.Contains(text, strings.Repeat("é", 237)+"...\n") || !strings.Contains(text, "[HIGH] old p@1 (osv) — summary unavailable from scanner") {
		t.Fatal(text, err)
	}
}

func TestMalformedEvidence(t *testing.T) {
	for _, bad := range []string{`null`, `[]{}`, `[{"scanner":"x","status":"ok","critical":1,"critical":0}]`, `[{"scanner":"x","status":"ok","critical":1,"Critical":0}]`, `[{"scanner":"x","status":"ok","critical":-1}]`, `[{"scanner":"x","status":"ok","high":9223372036854775807},{"scanner":"x","status":"ok","high":1}]`} {
		in := emptyInputs()
		in.Audits = []byte(bad)
		if _, err := Build(Metadata{}, in); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	in := emptyInputs()
	in.Source = []byte{}
	if _, err := Build(Metadata{}, in); err == nil {
		t.Fatal("accepted empty source document")
	}
}

func TestScannerExtensionFields(t *testing.T) {
	in := emptyInputs()
	in.OSV = []byte(`{"results":[{"packages":[{"vulnerabilities":[
 {"id":"A","database_specific":{"severity":"CRITICAL","custom":{"Foo":1,"foo":2}}},
 {"id":"B","database_specific":{"severity":{"band":"other"}},"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}]}
 ]}]}]}`)
	in.SBOM = []byte(`{"components":[],"metadata":{"vendor":{"A":"a","a":"b"}}}`)
	in.Previous = &Previous{Result: []byte("{}"), SBOM: in.SBOM}
	r := build(t, in)
	if r.CVE.Critical != 1 || r.CVE.High != 1 || r.CVE.Findings[0].Severity != "CRITICAL" || r.Delta.Previous != nil {
		t.Fatal(r)
	}
	for _, bad := range []string{`{"results":[],"Results":[]}`, `{"results":[],"extra":{"a":1,"a":2}}`} {
		in.OSV = []byte(bad)
		if _, err := Build(Metadata{}, in); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// The scanner readers use their own folding for the names they bind; it is the
// decoder's (Unicode simple folding, ticket 1646), and names nothing binds stay
// case-sensitive.
func TestDecodeRefusesUnicodeFoldedRepeats(t *testing.T) {
	for name, tc := range map[string]struct {
		dst any
		raw string
		ok  bool
	}{
		"osv, long s in results":            {&osvDocument{}, "{\"results\":[],\"re\u017fults\":[]}", false},
		"osv, Kelvin sign in packages":      {&osvDocument{}, "{\"results\":[{\"packages\":[],\"pac\u212aages\":[]}]}", false},
		"grype, long s in severity":         {&grypeDocument{}, "{\"matches\":[{\"vulnerability\":{\"severity\":\"Critical\",\"\u017feverity\":\"Low\"}}]}", false},
		"inventory, long s in components":   {&inventory{}, "{\"components\":[],\"component\u017f\":[]}", false},
		"the default rule, long s in total": {&struct{ Status string }{}, "{\"status\":\"ok\",\"\u017ftatus\":\"no\"}", false},
		"a name nothing binds keeps case":   {&osvDocument{}, `{"results":[],"Skin":1,"skin":2}`, true},
	} {
		t.Run(name, func(t *testing.T) {
			if err := decode([]byte(tc.raw), tc.dst); (err == nil) != tc.ok {
				t.Fatalf("decode(%s) = %v, want accepted: %v", tc.raw, err, tc.ok)
			}
		})
	}
}

func TestTheSummarySaysWhatWasNotAsked(t *testing.T) {
	zero, two := 0, 2
	r, err := Build(Metadata{Date: "2026-01-01"}, Artifacts{SBOM: []byte(`{"components":[]}`), OSV: []byte(`{"results":[]}`), Grype: []byte(`{"matches":[]}`),
		Audits: []byte(`[]`), Source: []byte(`{"scanned_files":0,"total":0,"findings":[]}`), PrivateOmitted: map[string]int{"npm": 4, "python": 1, "go": 2, "composer": 3},
		Lockfiles:  []LockfileCount{{Path: "a/bun.lock", OSV: &zero, Syft: &two}, {Path: "b/uv.lock", OSV: &two, Syft: &two}, {Path: "c/go.mod", Syft: &two}},
		NotEntered: []string{"/home/u/mnt/a\nb"}})
	if err != nil {
		t.Fatal(err)
	}
	text, err := r.Render("/report.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"left out of the public advisory questions: python: 1, go: 2, composer: 3\n", "  a/bun.lock: osv-scanner read no package, the inventory has 2\n",
		"\nNot scanned: /home/u/mnt/a b (a network"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}
	if strings.Contains(text, "b/uv.lock") || strings.Contains(text, "c/go.mod") {
		t.Error(text)
	}
}
