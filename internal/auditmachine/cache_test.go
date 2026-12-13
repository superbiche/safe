package auditmachine

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
)

func TestProbe(t *testing.T) {
	data := "header\nosv-scanner\t/bin/a b\ngrype\t\nsyft\t/a\tb\ngovulncheck\t\ncargo-audit\t\npip-audit\t\nsocket\t"
	e, err := ParseProbe([]byte(data))
	if err != nil || len(e) != 7 || e.Path("osv-scanner") != "/bin/a b" || e.Path("syft") != "/a\tb" || e["grype"] != nil {
		t.Fatal(e, err)
	}
	for _, bad := range []string{"", strings.TrimSuffix(data, "\t"), data + "\nosv-scanner\t", data + "\x00", data + "\xff"} {
		if _, err := ParseProbe([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
func TestCacheRepair(t *testing.T) {
	d := t.TempDir()
	file := filepath.Join(d, "tools.json")
	for _, bad := range []string{"absent", "", "null", "[]", "{} {}", "broken", `{"m":{},"m":{}}`} {
		if bad != "absent" {
			if err := os.WriteFile(file, []byte(bad), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := Ensure(file); err != nil {
			t.Fatal(bad, err)
		}
		c, err := ReadCache(file)
		if err != nil || len(c) != 0 || c.Has("local") {
			t.Fatal(c, err)
		}
		e, err := c.Get("local")
		if err != nil || len(e.Missing([]string{"grype"})) != 1 {
			t.Fatal(e, err)
		}
	}
	link := filepath.Join(d, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(d, "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(d, "directory")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{link, dir, fifo} {
		if Ensure(path) == nil {
			t.Fatalf("reset %s", path)
		}
		if _, err := Update(path, "m", []byte("{}"), false); err == nil {
			t.Fatalf("replaced %s", path)
		}
	}
}
func TestLocalRefresh(t *testing.T) {
	d := t.TempDir()
	file := filepath.Join(d, "tools.json")
	executable := filepath.Join(d, "tool")
	if err := os.WriteFile(executable, nil, 0700); err != nil {
		t.Fatal(err)
	}
	old, _ := json.Marshal(map[string]string{"syft": executable, "grype": executable + "-gone"})
	update := func(raw []byte, local, changed bool) {
		t.Helper()
		if got, err := Update(file, "m", raw, local); err != nil || got != changed {
			t.Fatal(got, err)
		}
	}
	update(old, false, true)
	absent := []byte(`{"syft":null,"grype":null}`)
	update(absent, true, true)
	c, err := ReadCache(file)
	if err != nil {
		t.Fatal(err)
	}
	e, err := c.Get("m")
	if err != nil || e.Path("syft") != executable || !reflect.DeepEqual(e.Missing([]string{"grype", "syft", "missing"}), []string{"grype", "missing"}) || !reflect.DeepEqual(c.Names(), []string{"syft"}) {
		t.Fatal(e, err)
	}
	before, err := os.Stat(file)
	if err != nil || before.Mode().Perm() != 0600 {
		t.Fatal(before, err)
	}
	update(absent, true, false)
	after, err := os.Stat(file)
	if err != nil || !os.SameFile(before, after) {
		t.Fatal(after, err)
	}
	update(absent, false, true)
	c, err = ReadCache(file)
	if err != nil || !c.Has("m") || len(c.Names()) != 0 {
		t.Fatal(c, err)
	}
	for _, bad := range []string{"null", `{"syft":true}`, `{"syft":"a\u0000b"}`} {
		if _, err := Update(file, "m", []byte(bad+" "), false); err == nil {
			t.Fatal(bad)
		}
	}
}
func TestParallelUpdatesPreserveOtherMachines(t *testing.T) {
	file := filepath.Join(t.TempDir(), "tools.json")
	const n = 12
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Go(func() {
			<-start
			if err := Ensure(file); err != nil {
				t.Error(err)
				return
			}
			if _, err := Update(file, fmt.Sprint(i), []byte(`{"syft":"/bin/syft"}`), false); err != nil {
				t.Error(err)
			}
		})
	}
	close(start)
	wg.Wait()
	c, err := ReadCache(file)
	if err != nil || len(c) != n {
		t.Fatal(len(c), err)
	}
}
