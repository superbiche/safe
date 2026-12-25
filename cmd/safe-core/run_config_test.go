package main

import (
	"strings"
	"testing"
)

func TestRunConfigUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"start", "relative", "data"}, {"unknown", t.TempDir(), "x"}} {
		var out strings.Builder
		if rc := runConfig(args, nil, &out); rc != 2 || out.Len() != 0 {
			t.Errorf("%v: %d %q", args, rc, out.String())
		}
	}
}

func TestRunConfigSigners(t *testing.T) {
	args := []string{"signers"}
	for _, tc := range []struct {
		input string
		rc    int
		want  string
	}{
		{"{}\x00end\x00", 0, "signers\x00[]\x00end\x00"},
		{"{}\x00end", 3, ""}, {"{}\x00{}\x00end\x00", 3, ""}, {"end\x00", 3, ""},
		{`{"follow":{"signers":["invalid"]}}` + "\x00end\x00", 1, ""},
	} {
		var out strings.Builder
		if code := runConfig(args, strings.NewReader(tc.input), &out); code != tc.rc || out.String() != tc.want {
			t.Fatalf("%q: %d %q", tc.input, code, out.String())
		}
	}
	if runConfig(args, strings.NewReader("{}\x00end\x00"), failedDiscoveryWriter{}) != 3 {
		t.Fatal("write error")
	}
}
