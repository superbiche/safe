package main

import (
	"strings"
	"testing"
)

func TestGateTargets(t *testing.T) {
	huge := strings.Repeat("x", 160000)
	for _, tc := range []struct {
		args  []string
		input string
		rc    int
		want  string
	}{
		{nil, "end|", 2, ""},
		{[]string{"other"}, "end|", 2, ""},
		{[]string{"go-run"}, "x|", 3, ""},
		{[]string{"cargo-install"}, "x|end", 3, ""},
		{[]string{"go-install"}, "end|", 0, "gate-targets/1|go-install|end|"},
		{[]string{"go-run"}, "end||foo\nbar|end|", 0, "gate-targets/1|go-run|local|end|rest||rest|foo\nbar|end|"},
		{[]string{"cargo-install"}, "--bin|" + huge + "|one|end|", 0, "gate-targets/1|cargo-install|option|--bin|value|" + huge + "|package|one|end|"},
	} {
		var out strings.Builder
		rc := run(append([]string{"gate-targets"}, tc.args...), strings.NewReader(strings.ReplaceAll(tc.input, "|", "\x00")), &out, &out)
		if rc != tc.rc || out.String() != strings.ReplaceAll(tc.want, "|", "\x00") {
			t.Errorf("%v rc=%d output length=%d", tc.args, rc, out.Len())
		}
	}
}
