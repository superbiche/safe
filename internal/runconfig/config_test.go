package runconfig

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestConfigConcurrentInit(t *testing.T) {
	root := t.TempDir()
	cfg, data := root+"/run", root+"/data"
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			<-start
			if err := Init(cfg, data); err != nil {
				t.Error(err)
				return
			}
			if b, err := os.ReadFile(cfg + "/config.json"); err != nil || string(b) != defaults {
				t.Error("incomplete config")
			}
		})
	}
	close(start)
	wg.Wait()
	for _, dir := range []string{cfg, data} {
		if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0700 {
			t.Fatal("directory mode", err)
		}
		files, err := os.ReadDir(dir)
		if err != nil || (dir == cfg && len(files) != 6) || (dir == data && len(files) != 1) {
			t.Fatalf("unexpected seeds: %v, %v", files, err)
		}
		for _, f := range files {
			info, err := f.Info()
			if err != nil || info.Mode().Perm() != 0600 {
				t.Fatal("file mode", err)
			}
			want := "{\"packages\":{}}\n"
			switch f.Name() {
			case "config.json":
				want = defaults
			case "audit.log":
				want = ""
			}
			b, err := os.ReadFile(filepath.Join(dir, f.Name()))
			if err != nil || string(b) != want {
				t.Errorf("wrong contents for %s", f.Name())
			}
		}
	}
	if _, err := Read(cfg + "/config.json"); err != nil {
		t.Fatal(err)
	}
	// The standalone heredoc must seed exactly the same document.
	b, err := os.ReadFile("../../bin/safe-run")
	if err != nil || !strings.Contains(string(b), "default_config_json() {\n  cat <<'JSON'\n"+defaults+"JSON\n}") {
		t.Fatal("standalone config differs from the embedded seed")
	}
}

func TestConfigPreservesState(t *testing.T) {
	d := t.TempDir()
	file := d + "/operator"
	link := d + "/config.json"
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if Init(d, d+"/data") == nil {
		t.Fatal("dangling link accepted")
	}
	if _, err := os.Lstat(file); !os.IsNotExist(err) {
		t.Fatal("created link target")
	}
	if err := os.WriteFile(file, []byte(`{"operator":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Init(d, d+"/data"); err != nil {
		t.Fatal(err)
	}
	old := time.Unix(123456, 0)
	for _, path := range []string{file, d + "/blocked.json", d + "/data/audit.log"} {
		if err := os.WriteFile(path, []byte("existing\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
		if err := Init(d, d+"/data"); err != nil {
			t.Fatal(err)
		}
		after, err := os.Stat(path)
		b, readErr := os.ReadFile(path)
		if err != nil || readErr != nil || string(b) != "existing\n" || !after.ModTime().Equal(old) {
			t.Fatal("changed existing file", path)
		}
	}
	if err := os.Remove(d + "/data/audit.log"); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(d+"/data/audit.log", 0600); err != nil {
		t.Fatal(err)
	}
	if Init(d, d+"/data") == nil {
		t.Fatal("FIFO accepted")
	}
}

func TestConfigRead(t *testing.T) {
	d := t.TempDir()
	file := d + "/config.json"
	c, err := Read(file)
	if err != nil || len(c) != 0 {
		t.Fatal(c, err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("read seeded config")
	}
	for _, bad := range []string{"", "[]", "null", "1", "{} {}", "{}x", "{\"x\":\"\xff\"}", `{"x":1,"\u0078":2}`} {
		if err := os.WriteFile(file, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Read(file); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if err := syscall.Mkfifo(d+"/fifo", 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(d+"/absent", d+"/link"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{d, d + "/fifo", d + "/link", "relative"} {
		if _, err := Read(bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestConfigSettings(t *testing.T) {
	for _, c := range []struct{ raw, key, want string }{
		{`{}`, "npx", ""},
		{`{"runners":{"npx_real":"one","bunx_real":"two"}}`, "bunx", "two"},
		{`{"runners":{"uvx_real":"a\nb\n"}}`, "uvx", "a\nb"},
		{`{"runners":{"pipx_real":"null"}}`, "pipx", "null"},
		{`{"Runners":{"npx_real":"other"}}`, "npx", ""},
		{`{"follow":{"signing_key":"null"}}`, "signing-key", ""},
		{`{"follow":{"signing_key":"selector"}}`, "signing-key", "selector"},
		{`{"follow":{"auto_export":false}}`, "auto-export", "false"},
		{`{"follow":{"auto_export":"false"}}`, "auto-export", "true"},
		{`{"warn_env_files":false}`, "warn-env", "true"},
		{`{"warn_env_files":"false"}`, "warn-env", "false"},
		{`{}`, "warn-env", "true"},
	} {
		path := t.TempDir() + "/config"
		if err := os.WriteFile(path, []byte(c.raw), 0600); err != nil {
			t.Fatal(err)
		}
		doc, err := Read(path)
		if err != nil {
			t.Fatal(err)
		}
		got, err := doc.Setting(c.key)
		if err != nil || got != c.want {
			t.Errorf("%s: %q, %v", c.key, got, err)
		}
	}
	doc := Config{"runners": map[string]any{"npx_real": "a\x00b", "uvx_real": true}, "follow": 123}
	for _, k := range []string{"unknown", "npx", "uvx", "signing-key", "auto-export"} {
		if _, err := doc.Setting(k); err == nil {
			t.Error("accepted", k)
		}
	}
}

func TestFollowSigners(t *testing.T) {
	a, b := strings.Repeat("a", 40), strings.Repeat("b", 64)
	for _, raw := range []string{`{}`, `{"follow":null}`, `{"follow":{"signers":[]}}`, `{"follow":{"signers":null}}`, `{"Follow":{"signers":1},"follow":{"Signers":false}}`} {
		got, err := FollowSigners([]byte(raw))
		if err != nil || got == nil || len(got) != 0 {
			t.Fatalf("%s: %v %v", raw, got, err)
		}
	}
	input := `{"follow":{"signers":["` + b + `","` + a + `","` + strings.ToUpper(a) + `"]}}`
	got, err := FollowSigners([]byte(input))
	if err != nil || len(got) != 2 || got[0] != strings.ToUpper(a) || got[1] != strings.ToUpper(b) {
		t.Fatalf("%v %v", got, err)
	}
	for _, raw := range []string{
		``, `null`, `[]`, `{} {}`, `{"follow":false}`, `{"follow":{"signers":false}}`,
		`{"follow":{"signers":[null]}}`, `{"follow":{"signers":["` + a + `",123]}}`,
		`{"follow":{"signers":["` + a + `","` + b + `\n"]}}`,
		`{"follow":{"signers":["` + a + `0"]}}`, `{"follow":{"signers":["` + a[1:] + `"]}}`,
		`{"follow":{"signers":["g` + b[1:] + `"]}}`, `{"follow":{"signers":["` + a + `\u0000"]}}`,
		`{"follow":{"signers":[],"sign\u0065rs":[]}}`, "{\"extra\":\"\xff\"}",
	} {
		if got, err := FollowSigners([]byte(raw)); err == nil || got != nil {
			t.Fatalf("accepted %q", raw)
		}
	}
}

func TestVerifyStartup(t *testing.T) {
	root := t.TempDir()
	cfg, data := root+"/cfg", root+"/data"
	if Verify(cfg, data) == nil || Verify(".", data) == nil || Verify(cfg, ".") == nil {
		t.Fatal("accepted missing or relative directories")
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
		t.Fatal("verification created state", entries, err)
	}
	if err := Init(cfg, data); err != nil {
		t.Fatal(err)
	}
	// Name every required file independently of the production seed list.
	for _, path := range []string{
		cfg + "/host-allow.json", cfg + "/scripts-allow.json", cfg + "/sandbox-known.json",
		cfg + "/install-known.json", cfg + "/blocked.json", cfg + "/config.json", data + "/audit.log",
	} {
		t.Run(filepath.Base(path), func(t *testing.T) {
			if err := os.Rename(path, path+".saved"); err != nil {
				t.Fatal(err)
			}
			if Verify(cfg, data) == nil {
				t.Fatal("accepted missing store")
			}
			if err := os.Symlink(path+".saved", path); err != nil {
				t.Fatal(err)
			}
			if err := Verify(cfg, data); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(path + ".saved"); err != nil {
				t.Fatal(err)
			}
			if Verify(cfg, data) == nil {
				t.Fatal("accepted dangling link")
			}
			if err := syscall.Mkfifo(path+".saved", 0600); err != nil {
				t.Fatal(err)
			}
			if Verify(cfg, data) == nil {
				t.Fatal("accepted FIFO")
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
			if Verify(cfg, data) == nil {
				t.Fatal("accepted directory")
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := Init(cfg, data); err != nil {
				t.Fatal(err)
			}
		})
	}
}
