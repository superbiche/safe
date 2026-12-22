package runconfig

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestEditRunner(t *testing.T) {
	const original = `{"runners":{"keep":true,"npx-volta_real":"old","pipx_real":"old"},"install":{"project_lane":false},"large":123456789012345678901234567890}`
	file := t.TempDir() + "/config"
	if err := os.WriteFile(file, []byte(original), 0644); err != nil {
		t.Fatal(err)
	}
	for _, runner := range []string{"npx", "bunx", "uvx"} {
		value := "/a b\n[one]/" + runner + ".original"
		if err := EditRunner(file, "save", runner, value); err != nil {
			t.Fatal(err)
		}
		cfg, err := Read(file)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := cfg.Setting(runner); err != nil || got != value {
			t.Fatal(got, err)
		}
		if err := EditRunner(file, "clear", runner, ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := EditRunner(file, "clear", "pipx", ""); err != nil {
		t.Fatal(err)
	}
	if err := EditRunner(file, "retire", "npx-volta", ""); err != nil {
		t.Fatal(err)
	}
	cfg, err := Read(file)
	if err != nil {
		t.Fatal(err)
	}
	runners := cfg["runners"].(map[string]any)
	if len(runners) != 5 || runners["keep"] != true || cfg["install"].(map[string]any)["project_lane"] != false {
		t.Fatal(cfg)
	}
	for _, key := range []string{"npx", "bunx", "uvx", "pipx"} {
		if v, ok := runners[key+"_real"]; !ok || v != nil {
			t.Fatal(key)
		}
	}
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
	if raw, err := os.ReadFile(file); err != nil || !strings.Contains(string(raw), "123456789012345678901234567890") {
		t.Fatal(err, string(raw))
	}
}

func TestEditRunnerInvalid(t *testing.T) {
	file := t.TempDir() + "/candidate"
	for _, raw := range []string{"{}", `{"runners":null}`, `{"runners":[]}`, `{"runners":{},"runners":{}}`, `{} {}`, ""} {
		if err := os.WriteFile(file, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][3]string{{"save", "pipx", "a.original"}, {"save", "npx", "bad"}, {"save", "bunx", "\xff.original"}, {"clear", "npx", "bad"}, {"clear", "other", ""}, {"retire", "npx", ""}, {"unknown", "npx", ""}} {
			if EditRunner(file, args[0], args[1], args[2]) == nil {
				t.Fatal(args)
			}
		}
		if raw == "{}" || raw == `{"runners":null}` {
			if err := EditRunner(file, "save", "npx", "p.original"); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if EditRunner(file, "clear", "npx", "") == nil {
			t.Fatal(raw)
		}
		if b, err := os.ReadFile(file); err != nil || string(b) != raw {
			t.Fatal(err, string(b))
		}
	}
}

func TestEditSigners(t *testing.T) {
	a, b, c := strings.Repeat("A", 40), strings.Repeat("B", 64), strings.Repeat("C", 40)
	for _, raw := range []string{`{}`, `{"follow":null}`, `{"follow":{"signers":null}}`} {
		for _, action := range []string{"add", "remove"} {
			cfg, err := EditSigners([]byte(raw), action, strings.ToLower(a))
			if err != nil {
				t.Fatal(err)
			}
			keys := cfg["follow"].(map[string]any)["signers"].([]string)
			if keys == nil || (action == "add" && (len(keys) != 1 || keys[0] != a)) || (action == "remove" && len(keys) != 0) {
				t.Fatal(action, keys)
			}
		}
	}
	raw := `{"runners":{"npx_real":"saved"},"install":{"project_lane":false},"n":9007199254740993,"follow":{"auto_export":false,"signers":["` + strings.ToLower(c) + `","` + a + `","` + c + `","` + strings.ToLower(a) + `"]}}`
	for _, tc := range []struct{ op, fp, want string }{
		{"add", b, a + "," + b + "," + c}, {"add", a, a + "," + c}, {"remove", strings.ToLower(a), c + "," + c}, {"remove", b, c + "," + a + "," + c + "," + a},
	} {
		cfg, err := EditSigners([]byte(raw), tc.op, tc.fp)
		if err != nil {
			t.Fatal(err)
		}
		follow := cfg["follow"].(map[string]any)
		keys := follow["signers"].([]string)
		if strings.Join(keys, ",") != tc.want || follow["auto_export"] != false || cfg["runners"].(map[string]any)["npx_real"] != "saved" ||
			cfg["install"].(map[string]any)["project_lane"] != false || cfg["n"].(json.Number).String() != "9007199254740993" {
			t.Fatal(tc, cfg)
		}
	}
}

func TestEditSignersRejectsInvalid(t *testing.T) {
	a := strings.Repeat("A", 40)
	for _, raw := range []string{`null`, `{} {}`, `{"follow":false}`, `{"follow":{"signers":"bad"}}`,
		`{"follow":{"signers":["` + a + `",null]}}`, `{"follow":{"signers":["` + a + `\n"]}}`,
		`{"follow":{"signers":[],"sign\u0065rs":[]}}`, "{\"other\":\"\xff\"}"} {
		for _, op := range []string{"add", "remove"} {
			if cfg, err := EditSigners([]byte(raw), op, a); err == nil || cfg != nil {
				t.Fatalf("accepted %q", raw)
			}
		}
	}
	for _, args := range [][2]string{{"other", a}, {"add", a + "\n"}, {"remove", a[1:]}, {"add", "X" + a[1:]}} {
		if cfg, err := EditSigners([]byte("{}"), args[0], args[1]); err == nil || cfg != nil {
			t.Fatal(args)
		}
	}
}

func TestVerifyRunnerEdit(t *testing.T) {
	const original = `{"runners":{"npx_real":"old","extra":"keep"},"n":9007199254740993}`
	const saved = `{"n":9007199254740993,"runners":{"extra":"keep","npx_real":"a\nb.original"}}`
	const cleared = `{"n":9007199254740993,"runners":{"extra":"keep","npx_real":null}}`
	for _, tc := range []struct {
		before, proposal, op, runner, value string
		valid                               bool
	}{
		{original, saved, "save", "npx", "a\nb.original", true},
		{original, cleared, "clear", "npx", "", true},
		{cleared, cleared, "clear", "npx", "", true},
		{original, original, "retire", "npx-volta", "", true},
		{`{}`, `{"runners":{"bunx_real":"b.original"}}`, "save", "bunx", "b.original", true},
		{`{"runners":null}`, `{"runners":{"pipx_real":null}}`, "clear", "pipx", "", true},
		{`{"runners":{"npx-volta_real":"old"}}`, `{"runners":{}}`, "retire", "npx-volta", "", true},
		{`{}`, `{}`, "retire", "npx-volta", "", true},
		{`{}`, `{"runners":{}}`, "retire", "npx-volta", "", false},
		{`{}`, `{"runners":{"npx-volta_real":null}}`, "retire", "npx-volta", "", false},
		{`{}`, `{"runners":{}}`, "clear", "npx", "", false},
		{original, saved, "save", "npx", "other.original", false},
		{original, saved, "save", "pipx", "a\nb.original", false},
		{original, cleared, "clear", "npx", "x", false},
		{original, original, "bogus", "npx", "", false},
		{original, original, "retire", "npx", "", false},
		{original, strings.Replace(cleared, "keep", "drop", 1), "clear", "npx", "", false},
		{original, strings.Replace(cleared, "0993", "0992", 1), "clear", "npx", "", false},
		{original, strings.Replace(cleared, `"n":`, `"n":0,"n":`, 1), "clear", "npx", "", false},
	} {
		if err := VerifyRunnerEdit([]byte(tc.before), []byte(tc.proposal), tc.op, tc.runner, tc.value); (err == nil) != tc.valid {
			t.Errorf("%+v: %v", tc, err)
		}
	}
	for _, bad := range []string{"", "null", "[]", "{} {}", `{"runners":false}`, `{"a":1,"a":1}`, "{\"k\":\"\xff\"}"} {
		if VerifyRunnerEdit([]byte(bad), []byte(bad), "retire", "npx-volta", "") == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
