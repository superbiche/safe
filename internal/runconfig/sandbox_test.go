package runconfig

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

func TestSandboxMembership(t *testing.T) {
	file := t.TempDir() + "/store"
	if found, err := SandboxKnown(file, "missing"); found || err != nil {
		t.Fatal(found, err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("lookup seeded a store")
	}
	raw := `{"packages":{"Foo":{"last_version":"1"},"@org/item":{},"nil":null,"off":false,"bad":true}}`
	if err := os.WriteFile(file, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"foo": false, "Foo": true, "@org/item": true, "@org": false, "off": false, "nil": false} {
		if got, err := SandboxKnown(file, name); err != nil || got != want {
			t.Errorf("%q => %v, %v", name, got, err)
		}
	}
	for _, key := range []string{"bad", "", "\xff"} {
		if found, err := SandboxKnown(file, key); found || err == nil {
			t.Errorf("accepted %q", key)
		}
	}
	for _, v := range []string{"{}", `{"packages":null}`, `{"packages":[]}`, raw + raw, `{"packages":{"a":{},"\u0061":{}}}`, "\xff"} {
		if err := os.WriteFile(file, []byte(v), 0600); err != nil {
			t.Fatal(err)
		}
		if found, err := SandboxKnown(file, "a"); found || err == nil {
			t.Errorf("accepted %s", v)
		}
	}
}

func TestSandboxUse(t *testing.T) {
	file := t.TempDir() + "/store"
	const day = "2026-03-01"
	for _, tc := range []struct {
		value    string
		remember bool
		count    int64
	}{
		{"null", false, 0}, {"null", true, 1}, {"false", true, 1}, {"{}", false, 1},
		{`{"times_used":false}`, false, 1}, {`{"times_used":null}`, false, 1},
		{`{"times_used":3,"legacy":"old"}`, false, 4},
		{`{"times_used":9007199254740990}`, true, 9007199254740991},
		{`{"times_used":9007199254740991}`, false, 0}, {`{"times_used":1.5}`, false, 0},
		{`{"times_used":"5"}`, true, 0}, {`{"times_used":-1}`, false, 0},
	} {
		raw := `{"extra":9007199254740993,"packages":{"n":` + tc.value + `,"N":{"x":1}}}`
		if err := os.WriteFile(file, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := SandboxUse(file, "n", "v\n", day, tc.remember)
		if tc.count == 0 {
			if err == nil || cfg != nil {
				t.Errorf("accepted %+v", tc)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		p := cfg["packages"].(map[string]any)
		if cfg["extra"] != json.Number("9007199254740993") || p["N"].(map[string]any)["x"] != json.Number("1") ||
			!reflect.DeepEqual(p["n"], map[string]any{"last_version": "v\n", "last_used": day, "times_used": tc.count}) {
			t.Errorf("%+v => %v", tc, cfg)
		}
		if b, err := os.ReadFile(file); err != nil || string(b) != raw {
			t.Fatal("snapshot changed")
		}
	}
	if _, err := SandboxUse(file, "missing", "1", day, false); !os.IsNotExist(err) {
		t.Fatal("resurrected missing entry", err)
	}
	if _, err := SandboxUse(file, "missing", "1", "2026-02-29", true); err == nil {
		t.Fatal("invalid date accepted")
	}
}
