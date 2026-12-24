package runstore

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const exportDay = "2026-03-01"
const emptyStore = `{"packages":{}}`

func TestHostExportPortableFields(t *testing.T) {
	host := []byte(`{"packages":{"z":{"legacy":1,"followed_from":"other","version":"1","sha":"sha","ecosystem":"npm","added":"2026-02-01","block_override":{"advisories":["STUB-1"],"accepted":"2026-02-01"}},"a":{"block_override":null,"reason":"old"}}}`)
	got, _, err := LocalHostExport(exportDay, host, []byte(emptyStore), false)
	const want = `{"schema":"safe-host-allow-export/1","exported":"2026-03-01","packages":{"z":{"version":"1","sha":"sha","ecosystem":"npm","added":"2026-02-01","block_override":{"advisories":["STUB-1"],"accepted":"2026-02-01"}},"a":{"version":null,"sha":null,"ecosystem":null,"added":null}},"install_allowances":[],"closure_allowances":[]}`
	if err != nil || string(got) != want {
		t.Fatalf("%v %s", err, got)
	}
}

func TestHostExportInstalls(t *testing.T) {
	known := []byte(`{"packages":{
		"uv:a":{"version":"1!2.0","verdict":"GO_SOCKET_DECLINED","first_allowed":"first"},
		"npm:z":{"version":"1.0.0-x","verdict":"WARN_TTY_OVERRIDE","source":"implicit-default"},
		"python:a":{"version":"1!2.0","verdict":"GO","first_allowed":"second"},
		"go:example.org/mod:sub":{"version":"v1.0.0+build","verdict":"WARN_TOLERATED"},
		"bun:a":{"version":"2","verdict":"GO_PENDING_CONFIRMED","source":false,"first_allowed":false},
		"npm:excluded1":{"version":"1","verdict":"ALLOWED_VIA_FOLLOWED_GRANT"},
		"npm:excluded2":{"version":"1","verdict":"ALLOWED_VIA_FOLLOWED_INSTALL"},
		"npm:excluded3":{"version":"1","verdict":"GO_PENDING_SOCKET"},
		"npm:excluded4":{"version":"1","verdict":"GO","source":"custom"},
		"npm:excluded5":{"version":"1","verdict":["GO"]},
		"npm:excluded6":{"version":"1","verdict":"BLOCK"},
		"npm:excluded7":false,"npm:excluded8":null,"npm:excluded9":[],
		"npm:bad name":{"version":"1","verdict":"GO"},"no-colon":{"version":"1","verdict":"GO"}
	}}`)
	got, _, err := LocalHostExport(exportDay, []byte(emptyStore), known, false)
	var doc hostExport
	if err != nil || json.Unmarshal(got, &doc) != nil || len(doc.Installs) != 5 {
		t.Fatalf("%v %s", err, got)
	}
	want := []string{"go:example.org/mod:sub@v1.0.0+build", "npm:a@2", "npm:z@1.0.0-x", "python:a@1!2.0", "python:a@1!2.0"}
	for i, a := range doc.Installs {
		if a.Ecosystem+":"+a.Name+"@"+a.Version != want[i] {
			t.Fatalf("order: %s", got)
		}
	}
	if string(doc.Installs[1].Allowed) != `""` || string(doc.Installs[3].Allowed) != `"first"` || string(doc.Installs[4].Allowed) != `"second"` {
		t.Fatalf("defaults or ties: %s", got)
	}
	for _, v := range []string{"", "dev", "1.x", "v1.X.3-rc", "^1.0", "1 2", "x", "1.*", "vX", "1.0\n"} {
		if exactAllowance(v) {
			t.Errorf("accepted %q", v)
		}
	}
	for _, e := range []string{"py", "uv", "python", "pypi", "pipx"} {
		a, ok := installRow(e+":pkg", json.RawMessage(`{"version":"1","verdict":"GO"}`))
		if !ok || a.Ecosystem != "python" {
			t.Error(e)
		}
	}
}

func TestHostExportClosureKeys(t *testing.T) {
	known := []byte(`{"packages":{},"closure_confirmed":{
		"npm:z@1":{"name":"z","version":"1","source":"implicit-default","ecosystem":"npm","advisories":[],"wait":true,"first_allowed":"2026-03-01T13:00:00+01:00","last_used":"2026-03-01"},
		"npm:a@2":{"name":"a","version":"2","source":"implicit-default","ecosystem":"npm","advisories":["STUB-1"],"wait":false,"first_allowed":"2026-02-01T03:00:00-03:00","last_used":"2026-02-01"},
		"broken":5}}`)
	got, skipped, err := LocalHostExport(exportDay, []byte(emptyStore), known, true)
	want := `"closure_allowances":[{"ecosystem":"npm","name":"a","version":"2","advisories":["STUB-1"],"wait":false,"allowed":"2026-02-01T03:00:00-03:00"},{"ecosystem":"npm","name":"z","version":"1","advisories":[],"wait":true,"allowed":"2026-03-01T13:00:00+01:00"}]`
	if err != nil || skipped.Hidden != 1 || !strings.Contains(string(got), want) {
		t.Fatalf("%v %s", err, got)
	}
	if got, _, err := LocalHostExport(exportDay, []byte(emptyStore), known, false); err != nil || !strings.Contains(string(got), `"closure_allowances":[]`) {
		t.Fatal(err)
	}
}

func TestHostExportFailuresAndScale(t *testing.T) {
	for _, s := range []string{`{}`, `{"packages":false}`, `{"packages":[]}`, emptyStore + "{}", `{"packages":{"x":{},"\u0078":{}}}`, "{\"packages\":{},\"x\":\"\xff\"}"} {
		for _, pair := range [][2]string{{s, emptyStore}, {emptyStore, s}} {
			if b, _, err := LocalHostExport(exportDay, []byte(pair[0]), []byte(pair[1]), false); err == nil || b != nil {
				t.Errorf("accepted %q", pair)
			}
		}
	}
	var store strings.Builder
	store.WriteString(`{"packages":{`)
	for i := range 5000 {
		if i > 0 {
			store.WriteByte(',')
		}
		fmt.Fprintf(&store, `"npm:pkg%d":{"version":"1","verdict":"GO"}`, i)
	}
	store.WriteString("}}")
	b, _, err := LocalHostExport(exportDay, []byte(emptyStore), []byte(store.String()), false)
	if err != nil || strings.Count(string(b), `"verdict":"GO"`) != 5000 {
		t.Fatal(err)
	}
}

func TestLocalHostExport(t *testing.T) {
	const record = `{"ecosystem":"npm","source":"implicit-default","name":"@org/dep","version":"1.0","first_allowed":"2024-02-29T23:59:60+24:59","last_used":"2024-02-29","wait":false,"advisories":["A","Z"]}`
	for _, tc := range []struct {
		old, new string
		valid    bool
	}{
		{"", "", true}, {`"A","Z"`, "", false}, {`"A","Z"`, `"Z","A"`, false},
		{`"A","Z"`, `"A","A"`, false}, {`"Z"`, `"MAL-1"`, false},
		{"implicit-default", "private", false}, {"2024", "2023", false}, {"23:59", "24:00", false},
		{"60+24", "61+24", false}, {"60+24", "59+25", false}, {"@org/dep", "other", false},
		{`"wait"`, `"extra":1,"wait"`, false}, {"false", "null", false}, {"false", "true", true},
	} {
		raw := strings.Replace(record, tc.old, tc.new, 1)
		known := []byte(`{"packages":{},"closure_confirmed":{"npm:@org/dep@1.0":` + raw + `,"private\nmarker":null}}`)
		body, skips, err := LocalHostExport(exportDay, []byte(emptyStore), known, true)
		if err != nil || skips.Hidden != 1 || (len(skips.Keys) == 0) != tc.valid || strings.Contains(string(body), "private") || strings.Contains(string(body), `"name":"@org/dep"`) != tc.valid {
			t.Errorf("%+v: %s %+v %v", tc, body, skips, err)
		}
	}
	known := []byte(`{"packages":{},"closure_confirmed":false}`)
	if body, _, err := LocalHostExport(exportDay, []byte(emptyStore), known, true); err == nil || body != nil {
		t.Fatal("accepted malformed collection")
	}
	if body, _, err := LocalHostExport(exportDay, []byte(emptyStore), known, false); err != nil || !strings.Contains(string(body), `"closure_allowances":[]`) {
		t.Fatal(err)
	}
}

// The slot of a package holds its last check. An answer of the operator about
// another version is still stated, while it stands.
func TestHostExportStatesTheApprovalsThatTravel(t *testing.T) {
	known := []byte(`{"packages":{"npm:left":{"version":"1.0.1","verdict":"GO","source":"implicit-default","first_allowed":"check"}},"approvals":{
		"npm:left":[
			{"version":"1.0.0","source":"implicit-default","decision":"WARN_TTY_OVERRIDE","allowed":"answer"},
			{"version":"1.0.1","source":"implicit-default","decision":"WARN_TTY_OVERRIDE","allowed":"again"},
			{"version":"0.0.1","source":"implicit-default","decision":"WARN_TTY_OVERRIDE"},
			{"version":"0.0.2","source":"explicit:https://npm.example","decision":"WARN_TTY_OVERRIDE","allowed":"a"},
			{"version":"0.0.3","source":"implicit-default","decision":"WARN_TTY_OVERRIDE","allowed":"a","scope":"closure"},
			{"version":"0.0.4","source":"implicit-default","decision":"BLOCK_TTY_OVERRIDE","allowed":"a"},
			{"version":"0.0.5","source":"implicit-default","allowed":"a"},
			{"version":"0.0.6","source":"implicit-default","decision":"INFRA_TTY_OVERRIDE","allowed":"a"}],
		"npm:damaged":7,
		"uv:right":[{"version":"2.0","source":"implicit-default","decision":"TOLERATED_WARN_TTY_OVERRIDE","allowed":"answer"}]}}`)
	got, _, err := LocalHostExport(exportDay, []byte(emptyStore), known, false)
	var doc hostExport
	if err != nil || json.Unmarshal(got, &doc) != nil {
		t.Fatalf("%v %s", err, got)
	}
	var stated []string
	for _, a := range doc.Installs {
		stated = append(stated, a.Ecosystem+":"+a.Name+"@"+a.Version+" "+string(a.Allowed))
	}
	if want := `npm:left@1.0.0 "answer", npm:left@1.0.1 "check", python:right@2.0 "answer"`; strings.Join(stated, ", ") != want {
		t.Errorf("stated %s", strings.Join(stated, ", "))
	}
}
