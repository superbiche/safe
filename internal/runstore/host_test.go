package runstore

import (
	"encoding/json"
	"strings"
	"testing"
)

const oldHost = `{"extra":9007199254740993,"packages":{"Z":{"followed_from":"test","version":"1","reason":"old","block_override":{}},"z":{"note":3}}}`

func TestHostEdits(t *testing.T) {
	g := &HostGrant{Version: "1!2.0", SHA: "sha256-STUB", Ecosystem: "python", Added: "2026-03-01"}
	prior := []byte(`{ "version":"1", "reason":"old", "block_override":{}, "followed_from":"test" }`)
	edit, err := PrepareHost([]byte(oldHost), "Z", g, prior)
	if err != nil || edit.Count != 2 || edit.Key != "Z" || string(edit.Document["extra"]) != "9007199254740993" ||
		string(edit.Document["packages"]) != `{"Z":{"version":"1!2.0","sha":"sha256-STUB","ecosystem":"python","added":"2026-03-01"},"z":{"note":3}}` {
		t.Fatal(edit, err)
	}
	g.Override = json.RawMessage(`{"advisories":["A:1","B-2"],"accepted":"2026-03-01"}`)
	for _, eco := range []string{"npm", "bun", "py", "python", "uv", "pipx"} {
		g.Ecosystem = eco
		edit, err = PrepareHost([]byte(oldHost), "end", g, nil)
		if err != nil || edit.Count != 3 || !strings.HasSuffix(string(edit.Document["packages"]), `"block_override":`+string(g.Override)+`}}`) {
			t.Fatal(eco, edit, err)
		}
	}
	for name, want := range map[string]string{"Z": `{"z":{"note":3}}`, " Z ": `{"Z":{"followed_from":"test","version":"1","reason":"old","block_override":{}}}`} {
		edit, err = PrepareHost([]byte(oldHost), name, nil, nil)
		if err != nil || edit.Count != 1 || string(edit.Document["packages"]) != want {
			t.Fatal(name, edit, err)
		}
	}
}

func TestHostRefusesStaleAndMalformed(t *testing.T) {
	g := HostGrant{Version: "1.2.3", SHA: "sha-STUB", Ecosystem: "npm", Added: "2026-03-01"}
	reject := func(raw, name string, g HostGrant, reviewed []byte) {
		t.Helper()
		if e, err := PrepareHost([]byte(raw), name, &g, reviewed); err == nil || e.Document != nil {
			t.Fatal("accepted invalid edit", name, g, reviewed)
		}
	}
	for _, raw := range []string{`{}`, `{"packages":{"x":false}}`, `{"packages":{"x":{},"\u0078":{}}}`, oldHost + "{}", strings.Replace(oldHost, "old", "\xff", 1)} {
		reject(raw, "x", g, nil)
	}
	for _, prior := range []string{"", `null`, `{"note":4}`, `{"note":3,"note":3}`, `{"note":3} {}`} {
		reject(oldHost, "z", g, []byte(prior))
	}
	reject(oldHost, "missing", g, []byte(`{}`))
	for _, v := range []string{"", "latest", "\xff"} {
		bad := g
		bad.Version = v
		reject(oldHost, "z", bad, nil)
	}
	for _, override := range []string{`null`, `{}`, `{"advisories":[],"accepted":"2026-03-01"}`, `{"advisories":["a b"],"accepted":"2026-03-01"}`, `{"advisories":["a"],"accepted":"yesterday"}`} {
		g.Override = json.RawMessage(override)
		reject(oldHost, "z", g, nil)
	}
	g.Override = json.RawMessage(`{"advisories":["a"],"accepted":"2026-03-01"}`)
	reject(oldHost, "z", g, []byte(`{"note":3}`))
}

func TestHostImportWrite(t *testing.T) {
	const override = `{"advisories":["STUB:1"],"accepted":"2024-02-29"}`
	const pin = `{"version":"1","sha":"original","meta":7}`
	const store = `{"packages":{"a":` + pin + `,"b":{"unrelated":9007199254740993}}}`
	g := HostGrant{Version: "1", Ecosystem: "bun", SHA: "verified", Added: "2024-01-02"}
	fresh, err := PrepareHostImport([]byte(store), "c", g, []byte("null"))
	if err != nil || fresh.Count != 3 || string(fresh.Document["packages"]) != `{"a":`+pin+`,"b":{"unrelated":9007199254740993},"c":{"version":"1","sha":"verified","ecosystem":"bun","added":"2024-01-02"}}` {
		t.Fatal(fresh, err)
	}
	reject := func(raw, prior string, g HostGrant) {
		t.Helper()
		if edit, err := PrepareHostImport([]byte(raw), "a", g, []byte(prior)); err == nil || edit.Document != nil {
			t.Errorf("unexpected edit %v (%s)", edit, prior)
		}
	}
	reject(store, pin, g) // existing pins require an override
	g.Override = json.RawMessage(override)
	edit, err := PrepareHostImport([]byte(store), "a", g, []byte(pin))
	if err != nil || edit.Count != 2 || string(edit.Document["packages"]) != `{"a":{"version":"1","sha":"verified","ecosystem":"bun","added":"2024-01-02","block_override":`+override+`},"b":{"unrelated":9007199254740993}}` {
		t.Fatal(edit, err)
	}
	for _, prior := range []string{"null", "", `{"version":"1","sha":"original","meta":6}`, pin + pin} {
		reject(store, prior, g)
	}
	const empty = `{"packages":{}}`
	reject(empty, pin, g)
	reject(empty, "", g)
	reject(strings.Replace(store, "original", "changed", 1), pin, g)
	reject(strings.Replace(store, "original", "changed", 1), "null", g)
	reject(`{"packages":{"a":{},"a":{}}}`, `{}`, g)
	for _, eco := range []string{"py", "python", "uv", "pipx"} {
		g.Ecosystem = eco
		reject(store, pin, g)
		py := `{"version":"1","ecosystem":"pypi"}`
		if _, err := PrepareHostImport([]byte(strings.Replace(store, pin, py, 1)), "a", g, []byte(py)); err != nil {
			t.Error(eco, err)
		}
	}
	g.Ecosystem = "npm"
	g.Version = "2"
	reject(store, pin, g)
	g.Version = "^1"
	reject(empty, "null", g)
	g.Version = "1"
	g.Override = json.RawMessage(`{}`)
	reject(store, pin, g)
}
