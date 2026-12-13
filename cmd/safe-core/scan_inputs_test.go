package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestScanInputs(t *testing.T) {
	dir := t.TempDir()
	call := func(rc int, expected, input string, args ...string) {
		t.Helper()
		var out, diag bytes.Buffer
		got := run(append([]string{"scan-inputs"}, args...), strings.NewReader(input), &out, &diag)
		if got != rc || out.String() != expected {
			t.Errorf("%v: got status %d, output %q, diagnostic %q", args, got, out.String(), diag.String())
		}
	}
	call(2, "", "")
	call(2, "", "", "unknown")
	call(2, "", "", "locks", "extra")
	call(2, "", "", "stage", dir, "relative")
	call(2, "", "", "pip", "relative")
	for _, bad := range []string{"", "end", "end\x00more", "file\x00/x\x00", "file\x00\x00end\x00", "file\x00relative\x00end\x00", "bad\x00/x\x00end\x00", "omit\x00/x\x00replace\x00/x\x00/y\x00end\x00", "replace\x00/x\x00", "replace\x00/x\x00y\x00end\x00"} {
		call(3, "", bad, "locks")
	}
	call(3, "", "omit\x00/x\x00end\x00", "pip", dir)
	call(3, "", "root\x00/x\x00end\x00", "locks")
	call(3, "", "replace\x00/x\x00/y\x00end\x00", "private")
	call(0, "filter\x00/package-lock.json\x00omit\x00/yarn.lock\x00end\x00", "root\x00"+dir+"\x00file\x00/package-lock.json\x00file\x00/yarn.lock\x00end\x00", "private")
	call(0, "end\x00", "end\x00", "pip", dir)
	call(0, "end\x00", "end\x00", "locks")
	call(0, "omit\x00/x\x00lock\x00/y\x00duplicate\x00/y\x00end\x00",
		"file\x00/x\x00file\x00/z\x00file\x00/y\x00omit\x00/x\x00replace\x00/z\x00/y\x00end\x00", "locks")
	file := dir + "/requirements.txt"
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	request := "file\x00" + file + "\x00end\x00"
	call(0, "requirement\x00"+file+"\x00end\x00", request, "pip", dir)
	list := dir + "/list"
	call(3, "", "file\x00/other\x00end\x00", "stage", dir, list)
	call(0, "end\x00", request, "stage", dir, list)
	call(3, "", request, "stage", dir, list)
	data, err := os.ReadFile(list)
	if err != nil || string(data) != "./requirements.txt\x00" {
		t.Fatal(data, err)
	}
	if info, err := os.Stat(list); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
	if rc := scanInputs([]string{"locks"}, strings.NewReader(request), failedDiscoveryWriter{}); rc != 3 {
		t.Fatal(rc)
	}
}
