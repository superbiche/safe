package projectlane

import (
	"strings"
	"testing"
)

const fullCoverage = `"tool_status":{"osv-scanner":{"status":"ok","note":null}},"ecosystem_audits":[{"scanner":"npm-audit","root":".","status":"ok","critical":1},{"scanner":"npm-audit","root":"nested","status":"covered","critical":2}]`

func readInstall(t *testing.T, doc string, audit bool) InstallScan {
	t.Helper()
	s, err := ReadInstallScan(strings.NewReader(doc), audit)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestInstallTotalIsNeverDefaultedToZero(t *testing.T) {
	for _, doc := range []string{
		``, `[]`, `{}`, `{"audit_totals":{"critical":0}`, `{"audit_totals":{"critical":0}} {}`,
		`{"audit_totals":{"critical":2,"criti\u0063al":0}}`,
		`{"audit_totals":{"critical":1},"audit_totals":{"critical":0}}`,
		`{"audit_totals":{"Critical":0}}`, `{"audit_totals":{"critical":0},"ignored":[1,]}`,
	} {
		if _, err := ReadInstallScan(strings.NewReader(doc), false); err == nil {
			t.Errorf("accepted %q", doc)
		}
	}
	for _, n := range []string{"-1", "1.5", "false", `"0"`, "9223372036854775808"} {
		doc := `{"audit_totals":{"critical":` + n + `},"cve_scan":{"critical":0}}`
		if _, err := ReadInstallScan(strings.NewReader(doc), false); err == nil {
			t.Errorf("accepted %s", doc)
		}
		if _, err := ReadScanSummary([]byte(doc)); err == nil {
			t.Errorf("report accepted %s", doc)
		}
	}
	for _, doc := range []string{`{"cve_scan":{"critical":1}}`, `{"audit_totals":{"critical":null},"cve_scan":{"critical":1}}`} {
		if s := readInstall(t, doc, false); s.Total != 1 || s.primary {
			t.Fatal("CVE fallback")
		}
	}
}

func TestInstallPreflight(t *testing.T) {
	s := readInstall(t, `{"inventory":[{"x":true},[],null],"audit_totals":{"critical":6,"by_ecosystem":{"rust":{"critical":2},"npm":{"critical":1},"unknown":{"critical":3}}},`+fullCoverage+`}`, false)
	for tool, want := range map[string]string{"npm": "npm", "pnpm": "npm", "pnpx": "npm", "yarn": "npm", "bun": "npm", "vp": "npm", "composer": "composer", "pip": "python", "pip3": "python", "uv": "python", "cargo": "rust", "go": "go", "other": ""} {
		scope, n, names, warning := s.Preflight(tool)
		count, others := 3, "rust, npm"
		switch want {
		case "npm":
			count, others = 4, "rust"
		case "rust":
			count, others = 5, "npm"
		case "":
			count, others = 6, ""
		}
		if scope != want || n != count || strings.Join(names, ", ") != others || warning != "" {
			t.Errorf("%s: %q %d %v %q", tool, scope, n, names, warning)
		}
	}
	for _, by := range []string{`{}`, `{"go":{"critical":2},"go":{"critical":1}}`, `{"go":{"critical":1,"padding":"` + strings.Repeat("x", 1<<20) + `"}}`} {
		s = readInstall(t, `{"audit_totals":{"critical":1,"by_ecosystem":`+by+`}}`, false)
		if _, n, names, w := s.Preflight("npm"); n != 1 || len(names) != 0 || !strings.Contains(w, "unknown") {
			t.Fatalf("fallback: %d %v %s", n, names, w)
		}
	}
}

func TestProjectedScan(t *testing.T) {
	doc := `{"audit_totals":{"critical":4,"by_ecosystem":{"composer":{"critical":3},"other":{"critical":1}}},` + fullCoverage + `}`
	for _, tc := range []struct {
		from, to string
		count    int
		covered  bool
		broken   string
	}{
		{"", "", 1, true, ""},
		{"audit_totals", "cve_scan", 4, false, ""},
		{`"root":"."`, `"root":"sub"`, 1, false, ""},
		{"osv-scanner", "syft", 1, false, ""},
		{"null", `"no lockfiles"`, 1, false, ""},
		{`"ok"`, `"covered"`, 1, false, "osv-scanner"},
		{`"critical":4`, `"critical":1000000000`, -1, true, ""},
	} {
		s := readInstall(t, strings.Replace(doc, tc.from, tc.to, 1), false)
		p, err := s.Projected()
		if err != nil || p.Critical != tc.count || p.NpmCovered != tc.covered || p.NpmCritical != 3 || strings.Join(p.Broken, ", ") != tc.broken {
			t.Errorf("%+v: %+v %v", tc, p, err)
		}
	}
	for _, bad := range []string{
		`"tool_status":{}`, `"tool_status":{"x":{}},"ecosystem_audits":[]`,
		`"tool_status":{},"ecosystem_audits":[{"status":"ok"}]`,
		strings.Replace(fullCoverage, "null", "false", 1),
		strings.Replace(fullCoverage, `"ok"`, `"error","status":"ok"`, 1),
		strings.Replace(fullCoverage, `"critical":2`, `"critical":-1`, 1),
		strings.Replace(fullCoverage, `"critical":2`, `"critical":999999999`, 1),
	} {
		s := readInstall(t, `{"audit_totals":{"critical":0},`+bad+`}`, false)
		if _, err := s.Projected(); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestProjectAuditSummary(t *testing.T) {
	doc := `{"verdict":"WARN","summary":{"packages_total":6},"audit_totals":{"critical":3,"high":4,"ecosystem":[{"scanner":"composer-audit","total":3,"critical":2,"medium":1}]},"cve_scan":{"critical":1,"high":4,"findings":[{"severity":"HIGH","id":"second"},{"severity":"critical","id":"first"}]},"tool_status":{"syft":{"status":"partial","note":"could not read\none file"}},"ecosystem_audits":[{"scanner":"npm-audit","status":"covered"}]}`
	a, err := readInstall(t, doc, true).Audit()
	if err != nil || a.Verdict != "WARN" || a.Critical != 3 || len(a.Broken) != 0 || strings.Join(a.Sources, ", ") != "osv/grype 1, composer-audit 2" {
		t.Fatalf("%+v %v", a, err)
	}
	if a.Summary != `  packages:  6
  cve scan:  critical 1, high 4, medium 0, low 0
  ecosystem: composer-audit (3: critical 2, high 0, medium 1, low 0, unknown 0)
  verdict:   WARN
  not run:   syft (could not read one file)` {
		t.Fatal(a.Summary)
	}
	if a.Findings != `  top findings:
    - [critical] unknown@unknown  first (?)
    - [HIGH] unknown@unknown  second (?)` {
		t.Fatal(a.Findings)
	}
	a, err = readInstall(t, strings.Replace(doc, "partial", "error", 1), true).Audit()
	if err != nil || strings.Join(a.Broken, ", ") != "syft" {
		t.Fatalf("%+v %v", a, err)
	}
	for _, bad := range []string{strings.Replace(doc, "WARN", "OTHER", 1), strings.Replace(doc, `"high":4`, `"high":false`, 1)} {
		if _, err := readInstall(t, bad, true).Audit(); err == nil {
			t.Error("accepted invalid project audit")
		}
	}
}
