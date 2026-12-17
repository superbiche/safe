package jsonfile

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestReplaceSnapshot(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "state.json")
	before := []byte("{\n  \"ext\":9007199254740993\n}\n\n")
	after := []byte("{}\n")
	if err := ReplaceSnapshot(file, before, after); err == nil {
		t.Fatal("recreated missing file")
	}
	var winners atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if ReplaceSnapshot(file, nil, before) == nil {
				winners.Add(1)
			}
		})
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatalf("%d first writers", winners.Load())
	}
	check := func(want []byte) {
		t.Helper()
		got, err := os.ReadFile(file)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("got %q, %v", got, err)
		}
		if fi, err := os.Stat(file); err != nil || fi.Mode().Perm() != 0600 {
			t.Fatalf("mode: %v %v", fi, err)
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
			t.Fatalf("staging leak: %v %v", entries, err)
		}
	}
	if ReplaceSnapshot(file, bytes.Replace(before, []byte("3"), []byte("4"), 1), after) == nil ||
		ReplaceSnapshot(file, before, []byte("{")) == nil {
		t.Fatal("accepted stale snapshot or invalid JSON")
	}
	check(before)
	if err := ReplaceSnapshot(file, before, after); err != nil {
		t.Fatal(err)
	}
	check(after)
	if err := ReplaceSnapshot(file, after, before); err != nil {
		t.Fatal(err)
	}
	check(before)
}

func TestReplaceSnapshotFileTypes(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "link")
	target := filepath.Join(dir, "target")
	fifo := filepath.Join(dir, "fifo")
	if err := os.Symlink(target, file); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	data := []byte("{}")
	for _, path := range []string{file, fifo, dir} {
		if ReplaceSnapshot(path, nil, data) == nil || ReplaceSnapshot(path, data, data) == nil {
			t.Fatalf("replaced %s", path)
		}
	}
	if err := os.WriteFile(target, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := ReplaceSnapshot(file, data, []byte("{}\n")); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(file); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("%v %v", fi, err)
	}
	if got, err := os.ReadFile(target); err != nil || !bytes.Equal(got, data) {
		t.Fatal("changed link target")
	}
}

func TestEditSnapshot(t *testing.T) {
	dir := t.TempDir()
	file := dir + "/state"
	write := func(path, s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(file, "{}\n")
	offLimits := func([]byte) (any, error) { t.Fatal("read an unavailable store"); return nil, nil }
	if err := EditSnapshot(dir+"/cold/state", offLimits); err == nil {
		t.Fatal("created root")
	}
	if err := os.Symlink(file, file+".lock"); err != nil {
		t.Fatal(err)
	}
	if err := EditSnapshot(file, offLimits); err == nil {
		t.Fatal("followed symlink lock")
	}
	if err := os.Remove(file + ".lock"); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(file+".lock", 0600); err != nil {
		t.Fatal(err)
	}
	if err := EditSnapshot(file, offLimits); err == nil {
		t.Fatal("accepted FIFO lock")
	}
	if err := os.Remove(file + ".lock"); err != nil {
		t.Fatal(err)
	}
	old := lockTimeout
	defer func() { lockTimeout = old }()
	lockTimeout = time.Millisecond
	err := EditSnapshotThen(file, func(raw []byte) (any, error) {
		if string(raw) != "{}\n" {
			t.Fatal(string(raw))
		}
		if err := EditSnapshot(file, offLimits); !errors.Is(err, ErrBusy) {
			t.Fatal("did not share lock", err)
		}
		write(file, "{\"peer\":true}\n")
		return true, nil
	}, func() { t.Fatal("reported stale write as committed") })
	if err == nil {
		t.Fatal("accepted stale snapshot")
	}
	if raw, err := os.ReadFile(file); err != nil || string(raw) != "{\"peer\":true}\n" {
		t.Fatal("lost edit", err)
	}
	calls := 0
	err = EditSnapshotThen(file, func([]byte) (any, error) { return true, nil }, func() {
		calls++
		if raw, err := os.ReadFile(file); err != nil || string(raw) != "true\n" {
			t.Fatal("not yet committed", err, string(raw))
		}
		if err := EditSnapshot(file, offLimits); !errors.Is(err, ErrBusy) {
			t.Fatal("early unlock", err)
		}
	})
	if err != nil || calls != 1 {
		t.Fatal(err, calls)
	}
}
