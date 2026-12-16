package runstore

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"testing"
)

const statementHead = `{"schema":"safe-host-allow-export/2","host":"alpha","exported_at":"2026-03-01T01:00:00+01:00",`
const statementEmpty = statementHead + `"packages":{}}`

func TestStatementEnvelope(t *testing.T) {
	for _, raw := range []string{statementEmpty, statementEmpty + "\n\n"} {
		got, err := ReadStatement([]byte(raw), "alpha")
		if err != nil || got.Digest != fmt.Sprintf("%x", sha256.Sum256([]byte(raw))) || got.Stamp != "2026-03-01T01:00:00+01:00" || got.Host != "alpha" ||
			got.Pins == nil || got.Installs.Valid == nil || got.Closures.Valid == nil || len(got.Installs.Errors)+len(got.Closures.Errors) != 0 {
			t.Fatal(got, err)
		}
	}
	for _, raw := range []string{"null", statementEmpty + statementEmpty, statementHead + `"packages":null}`, statementHead + `"packages":[]}`,
		strings.Replace(statementEmpty, "/2", "/1", 1), strings.Replace(statementEmpty, "alpha", "other", 1), strings.Replace(statementEmpty, "+01:00", "", 1),
		strings.Replace(statementEmpty, "+01:00", `Z\n`, 1), statementHead + "\"x\":\"\xff\",\"packages\":{}}"} {
		if _, err := ReadStatement([]byte(raw), "alpha"); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
}

func TestStatementRows(t *testing.T) {
	raw := statementHead + `"packages":{"z":false,"A":{"version":"1"},"A":{"version":"2","block_override":{"advisories":["STUB:1"],"accepted":"2026-02-30"}},"b":{"version":"1","sha":"bad\u0000"},"c":{"version":"1\n"}},
 "install_allowances":[
 {"ecosystem":"go","name":"example.org/x","version":"v1.0.0","verdict":"GO"},
 {"ecosystem":"uv","name":"Foo","version":"1!2.3","verdict":"WARN_TOLERATED"},
 {"ecosystem":"python","name":"Foo","version":"1!2.3","verdict":"GO"},
 {"ecosystem":"npm","name":"x","version":"1.X","verdict":"GO"},
 {"ecosystem":"npm","name":"x","version":"1","verdict":"GO_PENDING_SOCKET"},
 {"ecosystem":"npm","name":"x\n","version":"1","verdict":"GO"}, false]}`
	s, err := ReadStatement([]byte(raw), "alpha")
	if err != nil || len(s.Pins) != 4 || s.Pins[0].Name != "a" || s.Pins[0].State != "ready" || s.Pins[0].Version != "2" || s.Pins[0].Override == nil ||
		s.Pins[1].State != "fields" || s.Pins[2].State != "fields" || s.Pins[3].State != "object" {
		t.Fatal(s, err)
	}
	if !slices.Equal(s.Installs.Valid, []string{"go:example.org/x@v1.0.0", "python:Foo@1!2.3"}) || len(s.Installs.Errors) != 4 || s.Installs.Errors[3] != "skipped malformed install allowance (ecosystem=? name=? version=? verdict=?)" {
		t.Fatal(s.Installs)
	}
}

func TestStatementClosures(t *testing.T) {
	const row = `{"ecosystem":"npm","name":"x","version":"1","allowed":"","wait":false,"advisories":["Z","A"]}`
	const prefix = statementHead + `"packages":{},"install_allowances":null,"closure_allowances":`
	fixture := prefix + `[` + row + `,{"ecosystem":"npm","name":"x","version":"1"},` + strings.Replace(row, `"x"`, `"y"`, 1) + `,{"private":"not-for-diagnostics"}]}`
	s, err := ReadStatement([]byte(fixture), "alpha")
	if err != nil || len(s.Installs.Errors) != 1 || len(s.Closures.Valid) != 1 || !slices.Equal(s.Closures.Valid["npm:y@1"].Advisories, []string{"A", "Z"}) || len(s.Closures.Errors) != 2 ||
		!strings.Contains(s.Closures.Errors[0], "entry 4 of 4") || !strings.Contains(s.Closures.Errors[1], "entries 1, 2 of 4") || strings.Contains(strings.Join(s.Closures.Errors, " "), "private") {
		t.Fatal(s, err)
	}
	for _, tail := range []string{`[],"closure_\u0061llowances":[` + row + `]`, `[` + row + `,{"a":1,"\u0061":2}]`} {
		s, err = ReadStatement([]byte(prefix+tail+"}"), "alpha")
		if err != nil || len(s.Closures.Valid) != 0 || !slices.Equal(s.Closures.Errors, []string{"closure_allowances contains repeated JSON keys; ignoring the field"}) {
			t.Fatal(s, err)
		}
	}
	for _, tail := range []string{"null", "{}", `[null]`, `[` + strings.Replace(row, "\"Z\"", "\"A\"", 1) + "]", `[` + strings.Replace(row, "\"1\"", "\"1.x\"", 1) + "]", `[` + strings.Replace(row, "[\"Z\",\"A\"]", "[]", 1) + "]"} {
		s, err = ReadStatement([]byte(prefix+tail+"}"), "alpha")
		if err != nil || len(s.Closures.Valid) != 0 || len(s.Closures.Errors) != 1 {
			t.Fatal(s, err)
		}
	}
}
