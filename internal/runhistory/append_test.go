package runhistory

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
)

func TestAppend(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/new/audit.log"
	ts := "2026-03-01T01:00:00+01:00"
	for _, extra := range []string{"", "path=a\r\nb\xff\n\n"} {
		if err := Append(path, "audit", []string{ts, "npx", "@s/a@1", "LOCAL_BIN", "non-tty", "OK", extra}); err != nil {
			t.Fatal(err)
		}
	}
	line := ts + " | npx | @s/a@1 | LOCAL_BIN | non-tty | OK"
	if raw, err := os.ReadFile(path); err != nil || string(raw) != line+"\n"+line+" | path=a  b\xff\n" {
		t.Fatalf("%q %v", raw, err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
	exec := dir + "/execution"
	if err := os.WriteFile(exec, []byte("existing\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(exec, exec+".link"); err != nil {
		t.Fatal(err)
	}
	if err := Append(exec+".link", "execution", []string{ts, "p<>&\"", "v\n\r", "npx"}); err != nil {
		t.Fatal(err)
	}
	want := `{"timestamp":"2026-03-01T01:00:00+01:00","package":"p<>&\"","version":"v\n\r","runner":"npx"}`
	if raw, err := os.ReadFile(exec); err != nil || string(raw) != "existing\n"+want+"\n" {
		t.Fatalf("%q %v", raw, err)
	}
}

func TestAppendInvalid(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/absent"
	if err := syscall.Mkfifo(dir+"/pipe", 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, dir+"/link"); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{dir, dir + "/pipe", dir + "/link", "relative"} {
		if Append(file, "execution", []string{"a", "b", "c", "d"}) == nil {
			t.Fatal(file)
		}
	}
	for _, kind := range []string{"audit", "execution", "invalid"} {
		if Append(path, kind, []string{"short"}) == nil {
			t.Fatal(kind)
		}
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

func TestAppendExecutionEscapes(t *testing.T) {
	file := t.TempDir() + "/exec"
	if err := Append(file, "execution", []string{"ts", "p\\u2028", "1\u2028\u2029\x7f\xff", "npx"}); err != nil {
		t.Fatal(err)
	}
	want := "{\"timestamp\":\"ts\",\"package\":\"p\\\\u2028\",\"version\":\"1\u2028\u2029\\u007f\ufffd\",\"runner\":\"npx\"}\n"
	if b, err := os.ReadFile(file); err != nil || string(b) != want {
		t.Fatal(string(b), err)
	}
}

func TestAppendConcurrent(t *testing.T) {
	path := t.TempDir() + "/data/log"
	const n = 32
	var wg sync.WaitGroup
	lines := make(map[string]bool)
	for i := range n {
		extra := fmt.Sprint(i) + strings.Repeat("x", 70000)
		fields := []string{"ts", "npx", "pkg", "tier", "tty", "OK", extra}
		lines[strings.Join(fields, " | ")] = true
		wg.Go(func() {
			if err := Append(path, "audit", fields); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	b, err := os.ReadFile(path)
	if err != nil || bytes.Count(b, []byte{'\n'}) != n {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(b)) {
		key := strings.TrimSuffix(line, "\n")
		if !lines[key] {
			t.Fatal("interleaved or repeated event")
		}
		delete(lines, key)
	}
	if len(lines) != 0 {
		t.Fatal("missing events")
	}
}

func TestAppendRecordedRoot(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(dir+"/data/sub", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir+"/data/sub", dir+"/link"); err != nil {
		t.Fatal(err)
	}
	if err := Append(dir+"/link/../run/audit.log", "audit", []string{"now", "host-allow", "pkg", "TRUST", "non-tty", "HOST_ALLOW_WRITE", "op=remove entries=0"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir + "/data/run/audit.log"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir + "/run"); !os.IsNotExist(err) {
		t.Fatal("wrong run directory", err)
	}
}
