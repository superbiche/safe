package auditfiles

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func write(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func noTemps(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".safe-publish.") {
			t.Errorf("leftover %s", e.Name())
		}
	}
}

func TestPublish(t *testing.T) {
	d := t.TempDir()
	const data = " { \"x\" : \"A&B\" }\n\n"
	write(t, d+"/source", data)
	write(t, d+"/inventory", "inventory")
	docs := []Document{{d + "/inventory", d + "/daily"}, {d + "/source", d + "/report"}, {d + "/source", d + "/caller\n"}}
	for _, doc := range docs {
		write(t, doc.Destination, "old")
	}
	old, err := os.Stat(d + "/report")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Publish(t.Context(), docs); err != nil {
		t.Fatal(err)
	}
	for i, doc := range docs {
		info, err := os.Stat(doc.Destination)
		if err != nil || info.Mode().Perm() != 0600 || os.SameFile(info, old) || read(t, doc.Destination) != read(t, doc.Source) {
			t.Fatalf("destination %d: %v %v", i, info, err)
		}
	}
	// Replaying the caller copy alone cannot replace either daily file.
	write(t, d+"/source", "replayed")
	if _, err := Publish(t.Context(), docs[2:]); err != nil {
		t.Fatal(err)
	}
	if read(t, d+"/report") != data || read(t, d+"/caller\n") != "replayed" {
		t.Fatal("replay")
	}
	noTemps(t, d)
}

func TestInvalidPublication(t *testing.T) {
	d := t.TempDir()
	write(t, d+"/src", "new")
	write(t, d+"/old", "old")
	write(t, d+"/empty", "")
	if err := os.Symlink("old", d+"/link"); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(d+"/fifo", 0600); err != nil {
		t.Fatal(err)
	}
	for path, status := range map[string]string{"old": "ready", "new": "ready", "missing/file": "directory", "link": "regular", "fifo": "regular", ".": "regular", "": "regular"} {
		if got := CheckResult(d + "/" + path); got != status {
			t.Errorf("%q: %s", path, got)
		}
	}
	daily := Document{d + "/src", d + "/old"}
	for _, bad := range []Document{{d + "/empty", d + "/new"}, {d + "/src", d + "/link"}, {d + "/src", d + "/fifo"}, {d + "/fifo", d + "/new"}, {d + "/link", d + "/new"}, {d + "/src", d}, {d + "/missing", d + "/new"}, {d + "/old", d + "/./old"}} {
		if i, err := Publish(t.Context(), []Document{daily, bad}); err == nil || i != 1 {
			t.Fatalf("%v: %d %v", bad, i, err)
		}
		if read(t, d+"/old") != "old" {
			t.Fatal("partial publication")
		}
		noTemps(t, d)
	}
}

func TestDestinationSpelling(t *testing.T) {
	d := t.TempDir()
	t.Chdir(d)
	if err := os.MkdirAll("nested/child", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("nested/child", "alias"); err != nil {
		t.Fatal(err)
	}
	write(t, "src", "exact")
	if _, err := Publish(t.Context(), []Document{{"src", "alias/../dest"}}); err != nil {
		t.Fatal(err)
	}
	if read(t, "nested/dest") != "exact" || CheckResult("other") != "ready" {
		t.Fatal("cleaned destination")
	}
}

func TestWaitingPublisher(t *testing.T) {
	for _, cancelled := range []bool{false, true} {
		t.Run(fmt.Sprint(cancelled), func(t *testing.T) {
			d := t.TempDir()
			write(t, d+"/src", "new")
			write(t, d+"/daily", "old")
			dir, err := os.Open(d)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := Publish(ctx, []Document{{d + "/src", d + "/daily"}, {d + "/src", d + "/copy"}})
				done <- err
			}()
			deadline := time.Now().Add(5 * time.Second)
			for {
				names, _ := filepath.Glob(d + "/.safe-publish.*")
				if len(names) == 2 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("not staged")
				}
				time.Sleep(5 * time.Millisecond)
			}
			if cancelled {
				cancel()
			} else {
				if err := os.Symlink("daily", d+"/copy"); err != nil {
					t.Fatal(err)
				}
				dir.Close()
			}
			err = <-done
			if err == nil || (cancelled && !errors.Is(err, context.Canceled)) || read(t, d+"/daily") != "old" {
				t.Fatalf("publication: %v", err)
			}
			noTemps(t, d)
		})
	}
}

func TestConcurrentPublish(t *testing.T) {
	d := t.TempDir()
	a, b := strings.Repeat("a", 128<<10), strings.Repeat("b", 128<<10)
	write(t, d+"/a", a)
	write(t, d+"/b", b)
	write(t, d+"/daily", a)
	done := make(chan error, 2)
	for _, src := range []string{d + "/a", d + "/b"} {
		go func() {
			for range 8 {
				if _, err := Publish(t.Context(), []Document{{src, d + "/daily"}, {src, d + "/report"}}); err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}()
	}
	for remaining := 2; remaining > 0; {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			remaining--
		default:
			if got := read(t, d+"/daily"); got != a && got != b {
				t.Fatal("partial read")
			}
			time.Sleep(time.Millisecond)
		}
	}
	if read(t, d+"/daily") != read(t, d+"/report") {
		t.Fatal("interleaved pair")
	}
	noTemps(t, d)
}
