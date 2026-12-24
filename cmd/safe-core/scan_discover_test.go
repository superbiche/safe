package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanDiscover(t *testing.T) {
	dir := t.TempDir()
	invoke := func(want int, args ...string) string {
		t.Helper()
		var out, diagnostic bytes.Buffer
		rc := run(append([]string{"scan-discover"}, args...), strings.NewReader(""), &out, &diagnostic)
		if rc != want || rc != 0 && out.Len() != 0 {
			t.Fatalf("%v => rc %d, out %q, err %q", args, rc, out.String(), diagnostic.String())
		}
		return out.String()
	}
	invoke(2)
	invoke(2, "relative", dir, "source", "1")
	invoke(2, dir, dir, "other", "1")
	invoke(2, dir, dir, "deps", "2")
	invoke(3, filepath.Join(dir, "missing"), dir, "deps", "1")
	if out := invoke(0, dir, dir, "source", "0"); out != "end\x00" {
		t.Fatal(out)
	}
	file := filepath.Join(dir, "go.sum")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	invoke(3, file, dir, "deps", "1")
	expected := "root\x00" + dir + "\x00manifest\x00" + file + "\x00lock\x00" + file + "\x00"
	for _, mode := range []string{"full", "deps", "source", "first-party"} {
		extra := ""
		if mode == "source" || mode == "first-party" {
			extra = "source\x00" + file + "\x00"
		}
		if got := invoke(0, dir, dir, mode, "0"); got != expected+extra+"end\x00" {
			t.Errorf("%s: %q", mode, got)
		}
	}
	if rc := scanDiscover([]string{dir, dir, "full", "0"}, failedDiscoveryWriter{}, io.Discard); rc != 3 {
		t.Fatal(rc)
	}
}

type failedDiscoveryWriter struct{}

func (failedDiscoveryWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
