package runstore

import (
	"encoding/json"
	"strings"
	"testing"
)

func testGrant() *ScriptGrant {
	return &ScriptGrant{Version: "1.2.3-beta.1+build", SHA: "sha512-STUB", Ecosystem: "npm", Added: "2026-03-01", Scripts: json.RawMessage(`{"prepare":"a & b","install":"echo \"hi\"\n"}`)}
}

func TestScriptsOrderedEdits(t *testing.T) {
	raw := []byte(`{"extra":9007199254740993,"packages":{"Z":{"x":1},"z":{"old":7},"@org/pkg":{}}}`)
	e, err := PrepareScripts(raw, "z", testGrant())
	if err != nil || e.Count != 3 || e.Key != "z" || string(e.Document["extra"]) != "9007199254740993" {
		t.Fatal(e, err)
	}
	if got := string(e.Document["packages"]); got != `{"Z":{"x":1},"z":{"version":"1.2.3-beta.1+build","sha":"sha512-STUB","ecosystem":"npm","added":"2026-03-01","scripts":{"prepare":"a \u0026 b","install":"echo \"hi\"\n"}},"@org/pkg":{}}` {
		t.Fatal(got)
	}
	g := testGrant()
	g.Scripts = json.RawMessage("{}")
	e, err = PrepareScripts(raw, "end", g)
	if err != nil || e.Count != 4 || !strings.HasSuffix(string(e.Document["packages"]), `"scripts":{}}}`) {
		t.Fatal(e, err)
	}
	for _, tc := range []struct{ name, key, want string }{
		{"Z", "Z", `{"z":{"old":7},"@org/pkg":{}}`},
		{" @Org/PKG ", "@org/pkg", `{"Z":{"x":1},"z":{"old":7}}`},
		{"absent", "absent", `{"Z":{"x":1},"z":{"old":7},"@org/pkg":{}}`},
	} {
		e, err := PrepareScripts(raw, tc.name, nil)
		if err != nil || e.Key != tc.key || string(e.Document["packages"]) != tc.want {
			t.Errorf("%+v => %v %v", tc, e, err)
		}
	}
}

func TestScriptsRejectsInvalidEdits(t *testing.T) {
	raw := []byte(`{"packages":{}}`)
	reject := func(store []byte, name string, g *ScriptGrant) {
		t.Helper()
		if e, err := PrepareScripts(store, name, g); err == nil || e.Document != nil {
			t.Errorf("accepted %q %q %+v", store, name, g)
		}
	}
	for _, bad := range []string{"", "Foo", "@s/*", "x@1.2.3", " bad ", "\xff"} {
		reject(raw, bad, testGrant())
	}
	for _, bad := range []string{"1", "1.2", "^1.2.3", "tag", "1.2.3\n", ""} {
		g := testGrant()
		g.Version = bad
		reject(raw, "foo", g)
	}
	for _, bad := range []string{"", `{} {}`, "null", "[]", `{"test":"no"}`, `{"install":null}`, `{"install":2}`, `{"install":"a","\u0069nstall":"b"}`, "\xff"} {
		g := testGrant()
		g.Scripts = []byte(bad)
		reject(raw, "foo", g)
	}
	for _, bad := range []string{"{}", "null", `{"packages":[]}`, `{"packages":{"x":false}}`, `{"packages":{},"packages":{}}`, `{"packages":{}} {}`} {
		reject([]byte(bad), "foo", nil)
		reject([]byte(bad), "foo", testGrant())
	}
	g := testGrant()
	g.SHA = ""
	reject(raw, "foo", g)
	g = testGrant()
	g.Added = "2026-02-29"
	reject(raw, "foo", g)
	g = testGrant()
	g.Ecosystem = "python"
	reject(raw, "foo", g)
}
