package main

import (
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestReleaseTag(t *testing.T) {
	commit := strings.Repeat("c", 40)
	tag := "object " + commit + "\ntype commit\ntag v2.0.0\n\n-----BEGIN PGP SIGNATURE-----\nabc\n-----END PGP SIGNATURE-----"
	for _, tc := range []struct {
		args      []string
		raw, want string
	}{
		{[]string{"select", "1.2.3"}, "v1.9.0\nv2.0.0\n", "v2.0.0"},
		{[]string{"select", "2.0.0"}, "v2.0.0\n", ""},
		{[]string{"metadata", "v2.0.0", commit}, tag, "5"},
		{[]string{"metadata", "v3.0.0", commit}, tag, ""},
	} {
		var out strings.Builder
		want := "release-tag\x00" + tc.args[0] + "\x00" + tc.want + "\x00end\x00"
		if rc := releaseTag(tc.args, strings.NewReader(tc.raw), &out); rc != 0 || out.String() != want {
			t.Errorf("got %d %q, want %q", rc, out.String(), want)
		}
		if releaseTag(tc.args, iotest.ErrReader(io.ErrUnexpectedEOF), io.Discard) != 3 ||
			releaseTag(tc.args, strings.NewReader(tc.raw), releaseTagWriter{}) != 3 {
			t.Error("I/O error status")
		}
	}
	for _, args := range [][]string{nil, {"invalid", "1.2.3"}, {"select"}, {"select", "1.2.3", "x"}, {"metadata", "v2.0.0"}} {
		if releaseTag(args, strings.NewReader(""), io.Discard) != 2 {
			t.Error("accepted", args)
		}
	}
	var out strings.Builder
	if rc := releaseTag([]string{"select", "invalid"}, strings.NewReader(""), &out); rc != 3 || out.Len() != 0 {
		t.Error("invalid base")
	}
}

type releaseTagWriter struct{}

func (releaseTagWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
