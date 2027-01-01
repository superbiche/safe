package runconfig

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestManagerCheckConfigEdit(t *testing.T) {
	file := t.TempDir() + "/config.json"
	for _, input := range []string{`{"install":{"project_lane":false},"large":123456789012345678901234567890}`, `{"large":123456789012345678901234567890}`} {
		if err := os.WriteFile(file, []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		for _, mode := range []string{"warn", "enforce"} {
			if err := SetManagerChecks(file, mode); err != nil {
				t.Fatal(err)
			}
			cfg, err := Read(file)
			if err != nil {
				t.Fatal(err)
			}
			install := cfg["install"].(map[string]any)
			if install["manager_checks"] != mode || strings.Contains(input, "project_lane") && install["project_lane"] != false || cfg["large"] != json.Number("123456789012345678901234567890") {
				t.Fatal("other settings changed")
			}
		}
	}
	for _, input := range []string{`{"install":null}`, `{"install":false}`, `{"install":{},"install":{}}`, "{"} {
		if err := os.WriteFile(file, []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		if err := SetManagerChecks(file, "warn"); err == nil {
			t.Fatal("accepted malformed configuration")
		}
		if raw, _ := os.ReadFile(file); string(raw) != input {
			t.Fatal("overwrote invalid configuration")
		}
	}
	if err := SetManagerChecks(file, "disable"); err == nil {
		t.Fatal("accepted unknown mode")
	}
}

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
	cfg, err := Read(file)
	if err != nil {
		t.Fatal(err)
	}
	runners := cfg["runners"].(map[string]any)
	if len(runners) != 6 || runners["pipx_real"] != "old" || runners["npx-volta_real"] != "old" || runners["keep"] != true || cfg["install"].(map[string]any)["project_lane"] != false {
		t.Fatal(cfg)
	}
	for _, key := range []string{"npx", "bunx", "uvx"} {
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
		for _, args := range [][3]string{{"save", "pipx", "a.original"}, {"save", "npx", "bad"}, {"save", "bunx", "\xff.original"}, {"clear", "npx", "bad"}, {"clear", "other", ""}, {"retire", "npx-volta", ""}, {"clear", "pipx", ""}, {"unknown", "npx", ""}} {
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
