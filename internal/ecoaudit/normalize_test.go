package ecoaudit

import (
	"strings"
	"testing"
)

func TestNormalize(t *testing.T) {
	for _, tc := range []struct {
		scanner, raw                         string
		exit                                 int
		critical, high, medium, low, unknown int
	}{
		{"npm-audit", `{"metadata":{"vulnerabilities":{"critical":3,"high":4,"moderate":5,"low":6,"info":7,"total":25}}}`, 1, 3, 4, 5, 6, 7},
		{"npm-audit", `{"metadata":{"vulnerabilities":{"high":2000000000}}}`, 1, 0, 2000000000, 0, 0, 0},
		{"composer-audit", `{"advisories":{"p/a":[{"severity":"CRITICAL"},{}],"p/b":[{"severity":"Moderate"}]}}`, 1, 1, 0, 1, 0, 1},
		{"composer-audit", `{"advisories":[{"severity":"medium"},{"severity":"low"}]}`, 0, 0, 0, 1, 1, 0},
		{"cargo-audit", `{"vulnerabilities":{"list":[{"advisory":{"severity":"low","cvss":"incomplete"}},{"advisory":{"cvss":"incomplete"}},{"advisory":{}},{"advisory":{"cvss":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}}]}}`, 1, 1, 1, 0, 1, 1},
		{"govulncheck", `{
  "config":{}
}{"osv":{"id":"other"}} {"finding":{"osv":"A"}} {"finding":{"osv":"A"}} {"finding":{"osv":"B"}}`, 0, 0, 0, 0, 0, 2},
		{"govulncheck", `{"progress":{}}`, 0, 0, 0, 0, 0, 0},
	} {
		r := Normalize(tc.scanner, Output{Raw: []byte(tc.raw), Exit: tc.exit}, "lock", "")
		if r.Status != "ok" || r.Scanner != tc.scanner || r.Total != tc.critical+tc.high+tc.medium+tc.low+tc.unknown || r.Critical != tc.critical || r.High != tc.high || r.Medium != tc.medium || r.Low != tc.low || r.Unknown != tc.unknown || r.Note != nil {
			t.Errorf("%s => %+v", tc.raw, r)
		}
	}
}

func TestCargoBands(t *testing.T) {
	for vector, want := range map[string]string{
		"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": "critical",
		"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N": "high",
		"AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N": "medium",
		"AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N": "low",
		"AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": "unknown",
		"AV:N/AC:L/PR:N/UI:N/S:U/C:X/I:H/A:H": "high",
	} {
		if got := cargoBand(vector); got != want {
			t.Errorf("%s => %s, want %s", vector, got, want)
		}
	}
}

func TestInvalidOutput(t *testing.T) {
	for _, tc := range []struct {
		scanner, raw string
		exit         int
	}{
		{"npm-audit", `{"metadata":{"vulnerabilities":{"critical":-1}}}`, 1},
		{"npm-audit", `{"metadata":{"vulnerabilities":{"high":1.5}}}`, 0},
		{"npm-audit", `{"metadata":{"vulnerabilities":{"critical":1,"critical":0}}}`, 0},
		{"npm-audit", `{"metadata":{"vulnerabilities":{"high":9223372036854775807,"low":1}}}`, 0},
		{"npm-audit", `{"metadata":{"vulnerabilities":{}}}{}`, 0},
		{"composer-audit", `{"advisories":{"p":[{},false]}}`, 0},
		{"composer-audit", "", 1},
		{"cargo-audit", `{"vulnerabilities":{"list":false}}`, 1},
		{"govulncheck", `{"config":{}}`, 1},
		{"govulncheck", `{"progress":{}} {`, 0},
		{"govulncheck", `{"other":{}}`, 0},
		{"govulncheck", "", 0},
	} {
		detail := strings.Repeat("x", 160)
		r := Normalize(tc.scanner, Output{Raw: []byte(tc.raw), Stderr: []byte("first\n" + detail + "end\r\n \n"), Exit: tc.exit}, "installed", "")
		if r.Status != "error" || r.Total != 0 || r.Note == nil || !strings.HasSuffix(*r.Note, ": "+detail) || strings.Contains(*r.Note, "validation") != (tc.exit == 0) {
			t.Errorf("%s => %+v", tc.raw, r)
		}
	}
}

func TestComposerEvidence(t *testing.T) {
	for _, ev := range []string{"installed", "lock"} {
		r := Normalize("composer-audit", Output{Raw: []byte(`{"advisories":[]}`)}, ev, "fallback")
		if r.Status != "ok" || r.Evidence != ev || r.Note == nil || *r.Note != "fallback" {
			t.Fatal(r)
		}
	}
	o := Output{Stderr: []byte("No packages - skipping audit.\n")}
	r := Normalize("composer-audit", o, "installed", "")
	if r.Status != "ok" || r.Evidence != "none" || r.Note == nil {
		t.Fatal(r)
	}
	o.Exit = 1
	if Normalize("composer-audit", o, "installed", "").Status != "error" {
		t.Fatal("failed invocation reported complete")
	}
}

func TestPipTargets(t *testing.T) {
	target := func(name, raw string) PipTarget { return PipTarget{name, Output{Raw: []byte(raw), Exit: 1}} }
	a := target("a", `[{"name":"p","version":"1","vulns":[{"id":"A","severity":"HIGH"}]},{"name":"q","vulns":[]}]`)
	b := target("b", `{"dependencies":[{"name":"p","version":"1","vulns":[{"id":"A","severity":"low"},{"id":"B"}]},{"name":"p","version":"2","vulns":[{"id":"A"}]}]}`)
	bad := target("broken target", `{"dependencies":null}`)
	r := NormalizePip([]PipTarget{a, b})
	if r.Status != "ok" || r.Total != 3 || r.High != 1 || r.Unknown != 2 || r.Note != nil {
		t.Fatal(r)
	}
	r = NormalizePip([]PipTarget{bad, a})
	if r.Status != "partial" || r.High != 1 || r.Note == nil || *r.Note != "pip-audit failed for: broken target (exit 1)" {
		t.Fatal(r)
	}
	if NormalizePip([]PipTarget{bad}).Status != "error" {
		t.Fatal("every target failed")
	}
}
