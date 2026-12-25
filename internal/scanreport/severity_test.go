package scanreport

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	"github.com/superbiche/safe/internal/kev"
)

const (
	v3Critical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	v3Low      = "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"
	v3NoScope  = "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/C:L/I:N/A:N"
	v3BadScope = "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:X/C:L/I:N/A:N"
	v3Repeated = "CVSS:3.1/AV:N/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"
	v3Version  = "CVSS:3.9/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"
	v4         = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	v4Max      = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
	v4Bad      = "CVSS:4.0/AV:N"
)

func TestOSVBandReadsExactScores(t *testing.T) {
	for want, values := range map[string][]any{
		"critical": {"9.0", "9", "9.8", "10", "10.0", " 9.8 ", json.Number("9.2"), "CRITICAL", v3Critical, v4, v4Max},
		"high":     {"7.0", "8.9", "8.99", json.Number("7.8"), "High"},
		"medium":   {"4.0", "5", "6.9", "MODERATE", "medium", "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"},
		"low":      {"0.1", "0.9", "1.9", "3.9", "3.10", "LOW", v3Low, "CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", v3Low + "/E:U/RL:O/RC:C"},
		"unknown": {"0.0", "0", "", " ", "19.0", "10.1", "11", "99.9", "-9.8", "+9.8", "v9.1", "9.1.0", "9.", ".9", "09.8",
			"9,8", "9.8/10", "score 9.8", "9.8e0", "0x9", "NaN", "Inf", "unknown", nil, "CVSS_V3", v4Bad, "AV:N/AC:L/Au:N/C:C/I:C/A:C",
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
	unlisted, err := kev.Parse([]byte(`{"count":1,"vulnerabilities":[{"cveID":"CVE-2014-0160"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	listed, err := kev.Parse([]byte(`{"count":1,"vulnerabilities":[{"cveID":"CVE-2026-9999"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	score := func(values ...string) string {
		var rows []string
		for _, v := range values {
			kind := "CVSS_V3"
			if strings.HasPrefix(v, "CVSS:4.0/") {
				kind = "CVSS_V4"
			}
			rows = append(rows, fmt.Sprintf(`{"type":%q,"score":%q}`, kind, v))
		}
		return `"severity":[` + strings.Join(rows, ",") + `]`
	}
	for _, tc := range []struct {
		name, advisory, shown, band string
		catalog                     *kev.Catalog
	}{
		{"empty label", `"database_specific":{"severity":""},` + score("9.8"), "9.8", "critical", unlisted},
		{"blank label", `"database_specific":{"severity":" \t"},` + score("9.8"), "9.8", "critical", unlisted},
		{"null label", `"database_specific":{"severity":null},` + score("7.0"), "7.0", "high", unlisted},
		{"label without a band", `"database_specific":{"severity":"UNKNOWN"},` + score("9.8"), "9.8", "critical", unlisted},
		{"empty label, vector", `"database_specific":{"severity":""},` + score(v3Critical), v3Critical, "critical", unlisted},
		{"the label decides with KEV read", `"database_specific":{"severity":"LOW"},` + score("9.8"), "LOW", "low", unlisted},
		{"KEV unread never lowers a band", `"database_specific":{"severity":"LOW"},` + score("9.8"), "9.8", "critical", nil},
		{"KEV listing raises a label to high", `"aliases":["CVE-2026-9999"],"database_specific":{"severity":"LOW"}`, "high", "high", listed},
		{"most severe score", score("3.9", "9.8", "7.0"), "9.8", "critical", unlisted},
		{"CVSS v4 critical vector", score(v4Max), v4Max, "critical", unlisted},
		{"CVSS v4 critical beside low v3", score(v3Low, v4), v4, "critical", unlisted},
		{"invalid CVSS v4 vector is high", score(v4Bad), "high", "high", unlisted},
		{"ecosystem label decides without database label", `"affected":[{"package":{"ecosystem":"npm","name":"p"},"ecosystem_specific":{"severity":"MODERATE"}}],` + score(v3Critical), "MODERATE", "medium", unlisted},
		{"ecosystem label with KEV unread keeps vector", `"affected":[{"package":{"ecosystem":"npm","name":"p"},"ecosystem_specific":{"severity":"MODERATE"}}],` + score(v3Critical), v3Critical, "critical", nil},
		{"vector without a scope", score(v3NoScope), v3NoScope, "medium", unlisted},
		{"vector with an invalid scope", score(v3BadScope), v3BadScope, "medium", unlisted},
		{"invalid vector beside a low one", score(v3Low, v3BadScope), v3BadScope, "medium", unlisted},
		{"invalid vector beside a severe one", score(v3BadScope, v3Critical), v3Critical, "critical", unlisted},
		{"blank score", score(" "), "CVSS_V3", "medium", unlisted},
		{"bogus score", score("19.0"), "19.0", "medium", unlisted},
		{"bogus score under a label", `"database_specific":{"severity":"UNKNOWN"},` + score("v9.1"), "UNKNOWN", "medium", unlisted},
		{"zero score", score("0.0"), "0.0", "medium", unlisted},
		{"structured score", `"severity":[{"score":{"a":"9.8"}}]`, "unknown", "medium", unlisted},
		{"plain string", `"severity":"9.8"`, "9.8", "critical", unlisted},
		{"nothing", `"severity":[]`, "unknown", "medium", unlisted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := emptyInputs()
			in.KEV = tc.catalog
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

func TestOSVSeverityMatchesFixtureLadder(t *testing.T) {
	unlisted, err := kev.Parse([]byte(`{"count":1,"vulnerabilities":[{"cveID":"CVE-2014-0160"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	fixtures := filepath.Join("..", "..", "tests", "audit", "fixtures", "severity-source")
	for _, tc := range []struct {
		id, pkg, unlisted, listed, unread string
	}{
		{"GHSA-w5hq-g745-h8pq", "uuid", "medium", "high", "high"},
		{"GHSA-wf6x-7x77-mvgw", "immutable", "high", "high", "critical"},
		{"GHSA-fx01-0000-0001", "fixture-pkg", "medium", "high", "medium"},
		{"GHSA-fx02-0000-0002", "fixture-pkg", "medium", "high", "critical"},
		{"GHSA-fx03-0000-0003", "fixture-pkg", "high", "high", "high"},
		{"GHSA-fx04-0000-0004", "fixture-pkg", "high", "high", "high"},
	} {
		raw, err := os.ReadFile(filepath.Join(fixtures, tc.id+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var meta struct {
			ID      string   `json:"id"`
			Aliases []string `json:"aliases"`
		}
		if err := json.Unmarshal(raw, &meta); err != nil {
			t.Fatal(err)
		}
		var entries []map[string]string
		for _, id := range append([]string{meta.ID}, meta.Aliases...) {
			if strings.HasPrefix(id, "CVE-") {
				entries = append(entries, map[string]string{"cveID": id})
			}
		}
		kevRaw, _ := json.Marshal(map[string]any{"count": len(entries), "vulnerabilities": entries})
		listed, err := kev.Parse(kevRaw)
		if err != nil {
			t.Fatal(err)
		}
		for state, pair := range map[string]struct {
			cat  *kev.Catalog
			want string
		}{
			"unlisted": {unlisted, tc.unlisted},
			"listed":   {listed, tc.listed},
			"unread":   {nil, tc.unread},
		} {
			t.Run(tc.id+"/"+state, func(t *testing.T) {
				in := emptyInputs()
				in.KEV = pair.cat
				in.OSV = []byte(fmt.Sprintf(`{"results":[{"packages":[{"package":{"name":%q,"version":"1.0.0","ecosystem":"npm"},"vulnerabilities":[%s]}]}]}`, tc.pkg, raw))
				r := build(t, in)
				var want Bands
				addBand(&want, pair.want)
				if r.CVE.Bands != want {
					t.Errorf("%s (%s): got %+v, want %+v", tc.id, state, r.CVE.Bands, want)
				}
			})
		}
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
