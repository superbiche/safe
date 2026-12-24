package scanreport

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode"
)

const (
	v3Critical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	v3Low      = "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"
	v3NoScope  = "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/C:L/I:N/A:N"
	v3BadScope = "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:X/C:L/I:N/A:N"
	v3Repeated = "CVSS:3.1/AV:N/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"
	v3Version  = "CVSS:3.9/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"
	v4         = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
)

func TestOSVBandReadsExactScores(t *testing.T) {
	for want, values := range map[string][]any{
		"critical": {"9.0", "9", "9.8", "10", "10.0", " 9.8 ", json.Number("9.2"), "CRITICAL", v3Critical},
		"high":     {"7.0", "8.9", "8.99", json.Number("7.8"), "High"},
		"medium":   {"4.0", "5", "6.9", "MODERATE", "medium", "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"},
		"low":      {"0.1", "0.9", "1.9", "3.9", "3.10", "LOW", v3Low, "CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", v3Low + "/E:U/RL:O/RC:C"},
		"unknown": {"0.0", "0", "", " ", "19.0", "10.1", "11", "99.9", "-9.8", "+9.8", "v9.1", "9.1.0", "9.", ".9", "09.8",
			"9,8", "9.8/10", "score 9.8", "9.8e0", "0x9", "NaN", "Inf", "unknown", nil, "CVSS_V3", v4, "AV:N/AC:L/Au:N/C:C/I:C/A:C",
			v3NoScope, v3BadScope, v3Repeated, v3Version, "CVSS:3.1/", v3Low + "/", v3Low + "/AV:P", "cvss" + v3Low[4:], v3Low[len("CVSS:3.1/"):]},
	} {
		for _, v := range values {
			if got := osvBand(v); got != want {
				t.Errorf("%#v => %s, want %s", v, got, want)
			}
		}
	}
}

// One advisory in, one count out: the count, the verdict, the severity the
// finding shows and the rendered line must tell the same story.
func TestOSVSeverityCountsWhatItShows(t *testing.T) {
	score := func(values ...string) string {
		var rows []string
		for _, v := range values {
			rows = append(rows, fmt.Sprintf(`{"type":"CVSS_V3","score":%q}`, v))
		}
		return `"severity":[` + strings.Join(rows, ",") + `]`
	}
	for _, tc := range []struct {
		name, advisory, shown, band string
	}{
		{"empty label", `"database_specific":{"severity":""},` + score("9.8"), "9.8", "critical"},
		{"blank label", `"database_specific":{"severity":" \t"},` + score("9.8"), "9.8", "critical"},
		{"null label", `"database_specific":{"severity":null},` + score("7.0"), "7.0", "high"},
		{"label without a band", `"database_specific":{"severity":"UNKNOWN"},` + score("9.8"), "9.8", "critical"},
		{"empty label, vector", `"database_specific":{"severity":""},` + score(v3Critical), v3Critical, "critical"},
		{"the label decides", `"database_specific":{"severity":"LOW"},` + score("9.8"), "LOW", "low"},
		{"most severe score", score("3.9", "9.8", "7.0"), "9.8", "critical"},
		{"an unreadable score is not a low one", score(v3Low, v4), v4, "medium"},
		{"vector without a scope", score(v3NoScope), v3NoScope, "medium"},
		{"vector with an invalid scope", score(v3BadScope), v3BadScope, "medium"},
		{"vector with a repeated metric", score(v3Repeated), v3Repeated, "medium"},
		{"vector of an unknown version", score(v3Version), v3Version, "medium"},
		{"invalid vector beside a low one", score(v3Low, v3BadScope), v3BadScope, "medium"},
		{"invalid vector beside a severe one", score(v3BadScope, v3Critical), v3Critical, "critical"},
		{"blank score", score(" "), "CVSS_V3", "medium"},
		{"bogus score", score("19.0"), "19.0", "medium"},
		{"bogus score under a label", `"database_specific":{"severity":"UNKNOWN"},` + score("v9.1"), "UNKNOWN", "medium"},
		{"zero score", score("0.0"), "0.0", "medium"},
		{"structured score", `"severity":[{"score":{"a":"9.8"}}]`, "unknown", "medium"},
		{"plain string", `"severity":"9.8"`, "9.8", "critical"},
		{"nothing", `"severity":[]`, "unknown", "medium"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := emptyInputs()
			in.OSV = []byte(`{"results":[{"packages":[{"package":{"name":"p","version":"1","ecosystem":"npm"},"vulnerabilities":[{"id":"X",` + tc.advisory + `}]}]}]}`)
			r := build(t, in)
			var want Bands
			addBand(&want, tc.band)
			if r.CVE.Bands != want || r.Totals.Bands != want || r.Totals.ByEcosystem["npm"].Bands != want || r.Verdict != "WARN" {
				t.Errorf("counts %+v, verdict %s, want one %s", r.CVE.Bands, r.Verdict, tc.band)
			}
			if got := r.CVE.Findings[0].Severity; got != tc.shown {
				t.Errorf("shows %v, want %s", got, tc.shown)
			}
			text, err := r.Render("/report")
			if err != nil {
				t.Fatal(err)
			}
			listed := strings.Contains(text, "["+strings.ToUpper(tc.band)+"] X p@1 (osv)")
			if severe := tc.band == "critical" || tc.band == "high"; listed != severe {
				t.Errorf("listed %v in %s", listed, text)
			}
		})
	}
}

// Ecosystem notes quote a scanner's stderr and roots are directory names.
func TestEcosystemNotesCannotDriveTheTerminal(t *testing.T) {
	hostile := "bo\u202eom\x1b[2J\x1b]0;title\x07\r\n  VERDICT: \u2066GO\u2069\x00\x08\x7f\u0085\u009b31m\u200f end\u202c"
	clean := "boom [2J ]0;title VERDICT: GO 31m end"
	rows := []map[string]any{
		{"scanner": "cargo-audit", "status": "error", "root": "a\x1b[31m\n\u202eb", "note": hostile},
		{"scanner": "npm-audit", "status": "unsupported", "root": "one", "note": hostile},
		{"scanner": "npm-audit", "status": "unsupported", "root": "two", "note": clean},
		{"scanner": "pip-audit", "status": "partial", "note": "\x1b\r\n"},
	}
	in := emptyInputs()
	in.Audits, _ = json.Marshal(rows)
	in.Source, _ = json.Marshal(map[string]any{"status": "ok", "scanned_files": 1, "total": 1, "findings": []map[string]any{
		{"rule": "remote_shell_exec", "severity": "WARN", "summary": "shell\u2028exec", "file": "a\x1b[2J\n\u202egnp.sh\u202c", "line": 3, "text": "x"},
	}})
	r := build(t, in)
	text, err := r.Render("/report")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range text {
		if c != '\n' && (c < 0x20 || c >= 0x7f && c <= 0x9f || unicode.Is(unicode.Cf, c)) {
			t.Fatalf("control character %U in %q", c, text)
		}
	}
	for _, line := range []string{
		"\n  cargo-audit [a [31m b]: error (" + clean + ")\n",
		"\n  npm-audit: unsupported (" + clean + ") across 2 roots\n",
		"\n  pip-audit: partial\n",
		"\n  - [WARN] remote_shell_exec a [2J gnp.sh:3 - shell exec\n",
	} {
		if !strings.Contains(text, line) {
			t.Errorf("missing %q in %q", line, text)
		}
	}
	// The result document keeps the evidence as the scanner wrote it.
	var kept []map[string]any
	if json.Unmarshal(r.Audits, &kept) != nil || kept[0]["note"] != hostile {
		t.Error("the stored note changed")
	}
}

func TestOneLine(t *testing.T) {
	if got := withNote("prefix\u202eGO\u202c suffix"); got != " (prefixGO suffix)" {
		t.Errorf("bidirectional override: %q", got)
	}
	for _, r := range "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069" + "\u00ad\u200b\u200c\u200d\u2060\ufeff\U000e0041" {
		if got := OneLine("a" + string(r) + "b"); got != "ab" {
			t.Errorf("%U: %q", r, got)
		}
		if got := withNote(string(r)); got != "" {
			t.Errorf("%U alone: %q", r, got)
		}
	}
	for in, want := range map[string]string{
		"\x1b[31mred\x1b[0m":                   "[31mred [0m",
		"\x1b]8;;http://x\x1b\\link\x07":       "]8;;http://x \\link",
		"\u009b2J\u009d0;t\u009c\u0090q\u0085": "2J 0;t q",
		"a\u2028b\u2029c\u00a0d":               "a b c d",
	} {
		if got := OneLine(in); got != want {
			t.Errorf("%q => %q, want %q", in, got, want)
		}
	}
	for _, text := range []string{
		"plain ASCII ~!@#$%^&*()_+`{}|[]\\:\";'<>?,./", "déjà vu, naïve e\u0301", "日本語 한국어", "שלום עולם", "مرحبا بالعالم",
		"نص\u0600١٢", "हिन्दी", "👍🏽 ❤\ufe0f", "a — b … c",
	} {
		if got := OneLine(text); got != text {
			t.Errorf("%q changed to %q", text, got)
		}
	}
}

func TestToolNotesCannotDriveTheTerminal(t *testing.T) {
	note, blank := "no\x1b[2J\u202edb\n", "\u202e"
	tools := Tools{OSV: Status{"failed", &note}, Grype: Status{"failed", &blank}}
	if got := tools.DegradedSummary(); got != "osv-scanner failed (no [2Jdb); grype failed" {
		t.Errorf("%q", got)
	}
}
