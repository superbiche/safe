package runconfig

import (
	"context"
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"
)

// fakeSudo makes the directory writable for one change, as sudo does, and
// refuses the change number failAt.
type fakeSudo struct {
	dir           string
	calls, failAt int
}

func (f *fakeSudo) run(change func() error) error {
	f.calls++
	if f.calls == f.failAt {
		return errors.New("sudo refused")
	}
	if err := os.Chmod(f.dir, 0700); err != nil {
		return err
	}
	defer os.Chmod(f.dir, 0500)
	return change()
}

func (f *fakeSudo) Move(from, to string) error {
	return f.run(func() error { return os.Rename(from, to) })
}

func (f *fakeSudo) Link(target, path string) error {
	return f.run(func() error { return os.Symlink(target, path) })
}

func (f *fakeSudo) Remove(path string) error {
	return f.run(func() error { return os.Remove(path) })
}

func systemFixture(t *testing.T) (file, bin, path string) {
	t.Helper()
	file, bin, path = linkFixture(t)
	if err := os.Chmod(path, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(path, 0700) })
	if syscall.Access(path, 2) == nil {
		t.Skip("a privileged process can write a read-only directory")
	}
	return
}

func TestSystemLinks(t *testing.T) {
	file, bin, path := systemFixture(t)
	var notes strings.Builder
	change := func(verb string) error {
		t.Helper()
		notes.Reset()
		// The ordinary change refuses before its first move.
		if err := ChangeLinks(t.Context(), file, bin, path, verb, &notes); !errors.Is(err, ErrSystemDir) || notes.Len() != 0 {
			t.Fatal(verb, err, notes.String())
		}
		return SystemLinks(t.Context(), file, bin, path, verb, &fakeSudo{dir: path}, &notes)
	}
	if err := change("link"); err != nil {
		t.Fatal(err)
	}
	for _, k := range linkNames {
		if !pointsTo(path+"/"+k, bin+"/safe-run") {
			t.Fatal(k)
		}
		wantFile(t, path+"/"+k+".original", k)
	}
	if !pointsTo(bin+"/safe-npx", bin+"/safe-run") {
		t.Fatal("alias")
	}
	// A runner replaced since then is its owner's: it stays, the others are
	// restored.
	os.Chmod(path, 0700)
	os.Remove(path + "/npx")
	putRunner(t, path+"/npx", "replacement")
	os.Chmod(path, 0500)
	if err := change("unlink"); err != nil || strings.Count(notes.String(), "skipping restore") != 1 {
		t.Fatal(err, notes.String())
	}
	wantFile(t, path+"/npx", "replacement")
	wantFile(t, path+"/bunx", "bunx")
	missingPath(t, path+"/bunx.original")
	// Only --force passes over the backup that is still there, and keeps it.
	if err := SystemLinks(t.Context(), file, bin, path, "link", &fakeSudo{dir: path}, &notes); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatal(err)
	}
	if err := change("link-force"); err != nil {
		t.Fatal(err)
	}
	wantFile(t, path+"/npx.original", "npx")
	missingPath(t, path+"/npx.safe-replaced")
	if err := change("unlink"); err != nil {
		t.Fatal(err)
	}
	for _, k := range linkNames {
		wantFile(t, path+"/"+k, k)
		missingPath(t, path+"/"+k+".original")
	}
}

// Whichever change sudo refuses, the runners and the settings are as before.
func TestSystemLinksRollback(t *testing.T) {
	for failAt := 1; failAt <= 6; failAt++ {
		file, bin, path := systemFixture(t)
		os.Chmod(path, 0700)
		putRunner(t, path+"/npx.original", "earlier")
		os.Chmod(path, 0500)
		var notes strings.Builder
		err := SystemLinks(t.Context(), file, bin, path, "link-force", &fakeSudo{dir: path, failAt: failAt}, &notes)
		if err == nil || !strings.Contains(notes.String(), "rolling back") {
			t.Fatal(failAt, err, notes.String())
		}
		for _, k := range linkNames {
			wantFile(t, path+"/"+k, k)
			missingPath(t, path+"/"+k+".safe-replaced")
		}
		wantFile(t, path+"/npx.original", "earlier")
		missingPath(t, path+"/bunx.original")
		missingPath(t, path+"/uvx.original")
		wantFile(t, file, linkConfig)
	}
	file, bin, path := systemFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	ops := &fakeSudo{dir: path}
	if err := SystemLinks(ctx, file, bin, path, "link", ops, &strings.Builder{}); !errors.Is(err, context.Canceled) || ops.calls != 0 {
		t.Fatal(err, ops.calls)
	}
}
