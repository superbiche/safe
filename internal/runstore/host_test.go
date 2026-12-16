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
