package main

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"
)

func TestAuditFiles(t *testing.T) {
	d := t.TempDir()
	src, one, two := d+"/src", d+"/one", d+"/two"
	if err := os.WriteFile(src, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		rc   int
		want string
	}{
		{nil, 2, ""},
		{[]string{"scratch", d}, 0, "ready\x00"},
		{[]string{"scratch", "."}, 3, ""},
		{[]string{"check", one}, 0, "ready"},
		{[]string{"publish", src, one}, 2, ""},
		{[]string{"deliver", src, one}, 0, "published"},
		{[]string{"publish", src, one, src, two, d + "/out"}, 0, "published"},
		{[]string{"deliver", src, d}, 3, ""},
		{[]string{"publish", src, one, src, d}, 4, ""},
		{[]string{"publish", src, one, src, two, d}, 5, ""},
	} {
		var out bytes.Buffer
		rc := run(append([]string{"audit-files"}, tc.args...), strings.NewReader(""), &out, io.Discard)
		if rc != tc.rc || out.String() != tc.want {
			t.Errorf("%v: %d %q", tc.args, rc, out.String())
		}
	}
}
