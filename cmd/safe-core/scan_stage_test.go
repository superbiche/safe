package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestScanStage(t *testing.T) {
	dir := t.TempDir()
	dest := dir + "/out"
	call := func(rc int, input string, args ...string) {
		t.Helper()
		var out, diag bytes.Buffer
		got := run(append([]string{"scan-stage"}, args...), strings.NewReader(input), &out, &diag)
		want := ""
		if rc == 0 {
			want = "staged\n"
		}
		if got != rc || out.String() != want {
			t.Errorf("%v: status %d output %q diagnostic %q", args, got, out.String(), diag.String())
		}
	}
	call(2, "")
	call(2, "", "local", dir, "relative")
	call(2, "", "archive", "relative")
	call(3, "bad", "archive", dest)
	for _, bad := range []string{"", "end", "end\x00tail", "file\x00/a\x00", "omit\x00/x\x00end\x00", "root\x00/x\x00end\x00", "replace\x00/x\x00relative\x00end\x00", "file\x00" + dir + "/missing\x00end\x00"} {
		call(3, bad, "local", dir, dest)
	}
	src := dir + "/package.json"
	if err := os.WriteFile(src, []byte("filtered"), 0600); err != nil {
		t.Fatal(err)
	}
	call(0, "replace\x00"+dir+"/child/package.json\x00"+src+"\x00end\x00", "local", dir, dest)
	data, err := os.ReadFile(dest + "/child/package.json")
	if err != nil || string(data) != "filtered" {
		t.Fatalf("result %q: %v", data, err)
	}
	call(3, "end\x00", "local", dir, dest)
}
