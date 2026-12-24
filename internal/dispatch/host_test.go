package dispatch

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/roots"
)

// testHost is a program started in a scratch installation: its programs are
// beside each other in Roots.Bin, its input is not a terminal. The functions
// read what it printed.
func testHost(t *testing.T, environ ...string) (h *host.Host, stdout, stderr func() string) {
	t.Helper()
	dir := t.TempDir()
	open := func(name string) (*os.File, func() string) {
		file, err := os.Create(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { file.Close() })
		return file, func() string {
			raw, err := os.ReadFile(file.Name())
			if err != nil {
				t.Fatal(err)
			}
			return string(raw)
		}
	}
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { null.Close() })
	h = &host.Host{
		Name: "safe", Version: "1.2.3", Dir: dir + "/home/.local/bin", Exe: dir + "/home/.local/bin/safe",
		Caller: callerenv.Capture(environ), Roots: roots.Defaults(dir + "/home"), Stdin: null,
	}
	h.Roots.Source, h.Roots.Record = "record", h.Dir+"/safe-roots"
	for _, path := range []string{h.Roots.Bin, h.Roots.Config + "/run", h.Roots.Data, h.Roots.Cache} {
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	h.Stdout, stdout = open("stdout")
	h.Stderr, stderr = open("stderr")
	return h, stdout, stderr
}

// program writes an executable shell file.
func program(t *testing.T, path, text string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+text+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}
