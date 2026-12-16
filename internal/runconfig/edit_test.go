package runconfig

import (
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
