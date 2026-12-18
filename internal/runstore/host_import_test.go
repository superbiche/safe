package runstore

import (
	"fmt"
	"strings"
	"testing"
)

func TestHostImport(t *testing.T) {
	for _, schema := range []string{"1", "2"} {
		raw := fmt.Sprintf(`{"schema":"safe-host-allow-export/%s","install_allowances":[{}],"closure_allowances":[{}],"packages":{
 "Z":{"version":"1.x","added":"2026-02-30","reason":"legacy","origin":"elsewhere"},
 "Py_Name":{"version":"1!2.3","ecosystem":"pipx","added":"0004-02-29","sha":"sha"},
 " @Pack/Tool ":{"version":"1.0.0","ecosystem":"bun","added":"2024-02-29","block_override":{"advisories":["STUB:1"],"accepted":"2024-02-29"}},
 "end":{"version":"0","ecosystem":null,"sha":null,"block_override":null}
 }}`, schema)
		rows, err := HostImport([]byte(raw))
		if err != nil || len(rows) != 4 {
			t.Fatal(rows, err)
		}
		for i, key := range []string{"@pack/tool", "Py_Name", "z", "end"} {
			if rows[i].Name != key || rows[i].State != "ready" {
				t.Fatalf("row %d: %+v", i, rows[i])
			}
		}
		if string(rows[0].Override) != `{"advisories":["STUB:1"],"accepted":"2024-02-29"}` || rows[0].Added != "2024-02-29" ||
			rows[1].SHA != "sha" || rows[1].Ecosystem != "pipx" || rows[1].Added != "0004-02-29" ||
			rows[2].Added != "" || rows[2].Version != "1.x" || rows[2].Ecosystem != "npm" || rows[3].Override != nil {
			t.Fatal(rows)
		}
	}
}

func TestHostImportSkip(t *testing.T) {
	for _, tc := range []struct{ name, value, state string }{
		{"a", `null`, "object"}, {"a", `3`, "object"}, {"a", `{}`, "fields"}, {"a", `{"version":null}`, "fields"},
		{"a", `{"version":"1","added":3}`, "fields"}, {"a", `{"version":"1","reason":false}`, "fields"},
		{"a", `{"version":"1","sha":"a\u0000b"}`, "fields"}, {"a", `{"version":"1\n"}`, "fields"},
		{"a", `{"version":"1","ecosystem":"npm\r"}`, "fields"},
		{"a", `{"version":"1","block_override":{"advisories":["X"],"accepted":"2026-02-29"}}`, "fields"},
		{"a", `{"version":"1","block_override":{"advisories":["a\n"],"accepted":"2026-02-28"}}`, "fields"},
		{"a", `{"version":"^1","ecosystem":"other"}`, "ecosystem"},
		{"a", `{"version":"^1"}`, "version"}, {"a", `{"version":""}`, "version"},
		{"bad@1", `{"version":"1"}`, "name"}, {"bad-", `{"version":"1","ecosystem":"py"}`, "name"},
		{strings.Repeat("x", 215), `{"version":"1"}`, "name"}, {`bad\n`, `{"version":"1"}`, "fields"},
	} {
		rows, err := HostImport([]byte(fmt.Sprintf(`{"schema":"safe-host-allow-export/1","packages":{"%s":%s}}`, tc.name, tc.value)))
		if err != nil || len(rows) != 1 || rows[0].State != tc.state || rows[0].SHA != "" || rows[0].Override != nil || strings.ContainsAny(rows[0].Name, "\x00\r\n") {
			t.Errorf("%+v => %+v %v", tc, rows, err)
		}
	}
}

func TestHostImportInvalid(t *testing.T) {
	const doc = `{"schema":"safe-host-allow-export/1","packages":`
	for _, s := range []string{"", `{}`, doc + `null}`, doc + `[]}`, doc + `{}}{}`, doc + `{},"packages":{}}`, doc + `{"n":{"v":1,"\u0076":2}}}`, doc + "{\"\xff\":{}}}", strings.Replace(doc, "/1", "/3", 1) + `{}}`} {
		if rows, err := HostImport([]byte(s)); err == nil || rows != nil {
			t.Errorf("%q => %v %v", s, rows, err)
		}
	}
}

func TestReviewHostImport(t *testing.T) {
	const override = `{"advisories":["STUB:1"],"accepted":"2024-02-29"}`
	row := importRow("pkg", []byte(`{"version":"1","ecosystem":"bun","sha":"sha-ok","block_override":`+override+`}`), false)
	for _, tc := range []struct {
		pin, conflict string
		present       bool
	}{
		{`{"version":"1","ecosystem":"py"}`, "ecosystem", false},
		{`{"version":"2"}`, "version", false},
		{`{"version":"1","block_override":{"accepted":"2024-02-29","advisories":["STUB:1"]}}`, "", true},
		{`{"version":"1","ecosystem":"npm"}`, "", false},
	} {
		raw := []byte(`{"packages":{"pkg":` + tc.pin + `}}`)
		review, err := ReviewHostImport(raw, row)
		if err != nil || review.Registry != "npm" || review.Conflict != tc.conflict || review.Present != tc.present {
			t.Fatal(tc, review, err)
		}
		if _, err := review.Apply(raw, "sha-other", "2026-03-01"); err == nil {
			t.Fatal("accepted mismatched hash")
		}
		if _, err := review.Apply(raw, "sha-ok", "2026-03-01"); (err == nil) != (tc.conflict == "" && !tc.present) {
			t.Fatal(tc, err)
		}
		if tc.conflict == "" && !tc.present {
			for _, changed := range []string{`{"packages":{}}`, `{"packages":{"pkg":{"version":"1","sha":"new"}}}`} {
				if _, err := review.Apply([]byte(changed), "sha-ok", "2026-03-01"); err != ErrImportConflict {
					t.Fatal(changed, err)
				}
			}
		}
	}
}
