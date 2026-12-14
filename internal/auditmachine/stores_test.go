package auditmachine

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestConcurrentInitStores(t *testing.T) {
	root := t.TempDir()
	cfg, data := root+"/config", root+"/data"
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			<-start
			if _, err := InitStores(cfg, data, i%2 == 0); err != nil {
				t.Error(err)
				return
			}
			if ms, err := Load(cfg + "/machines.json"); err != nil || ms.Local() != "local" {
				t.Errorf("incomplete seed: %v", err)
			}
		})
	}
	close(start)
	wg.Wait()
	for _, d := range []string{"config", "data", "data/results", "data/sbom", "data/checks", "data/ioc", "data/ioc/catalogs", "data/tool-bundles"} {
		info, err := os.Stat(root + "/" + d)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
			t.Errorf("%s: %v %v", d, info, err)
		}
	}
	for name, want := range map[string]string{cfg + "/machines.json": defaultMachines, data + "/host-allow-log.jsonl": "", cfg + "/tools.json": "{}"} {
		b, err := os.ReadFile(name)
		if err != nil || strings.TrimSpace(string(b)) != strings.TrimSpace(want) {
			t.Errorf("%s: %q %v", name, b, err)
		}
		if info, err := os.Stat(name); err != nil || info.Mode().Perm() != 0600 {
			t.Errorf("%s: %v %v", name, info, err)
		}
	}
	if matches, err := filepath.Glob(root + "/*/.safe-seed-*"); err != nil || len(matches) != 0 {
		t.Fatal(matches, err)
	}
}

func TestInitPreservesOperatorFiles(t *testing.T) {
	cfg, data := t.TempDir(), t.TempDir()
	machines, history, tools := cfg+"/machines.json", data+"/host-allow-log.jsonl", cfg+"/tools.json"
	if err := os.Symlink("operator", machines); err != nil {
		t.Fatal(err)
	}
	if cache, err := InitStores(cfg, data, true); err == nil || cache {
		t.Fatal("dangling config accepted")
	}
	if _, err := os.Lstat(cfg + "/operator"); !os.IsNotExist(err) {
		t.Fatal("created symlink target")
	}
	past := time.Unix(1000, 0)
	files := []string{cfg + "/operator", history, tools}
	for _, name := range files {
		if err := os.WriteFile(name, []byte("existing"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(name, past, past); err != nil {
			t.Fatal(err)
		}
	}
	for _, all := range []bool{false, true} {
		if _, err := InitStores(cfg, data, all); err != nil {
			t.Fatal(err)
		}
		for _, name := range files {
			if name == tools && all {
				continue
			}
			b, err := os.ReadFile(name)
			info, statErr := os.Stat(name)
			if err != nil || statErr != nil || string(b) != "existing" || !info.ModTime().Equal(past) {
				t.Errorf("changed %q", name)
			}
		}
	}
	if _, err := ReadCache(tools); err != nil {
		t.Fatal(err)
	}
	if link, err := os.Readlink(machines); err != nil || link != "operator" {
		t.Fatal(link, err)
	}
	if err := os.Remove(history); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(history, 0700); err != nil {
		t.Fatal(err)
	}
	if cache, err := InitStores(cfg, data, true); err == nil || cache {
		t.Fatal("directory accepted as history")
	}
}
