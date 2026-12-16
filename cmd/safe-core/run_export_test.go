package main

import (
	"strings"
	"testing"
)

func TestRunHostExport(t *testing.T) {
	const empty = `{"packages":{}}`
	const frame = "2026-03-01\x00" + empty + "\x00" + empty + "\x00[]\x00end\x00"
	const reply = "host-export\x00" + `{"schema":"safe-host-allow-export/1","exported":"2026-03-01","packages":{},"install_allowances":[],"closure_allowances":[]}` + "\x00end\x00"
	for _, tc := range []struct {
		args  []string
		frame string
		rc    int
		out   string
	}{
		{nil, frame, 0, reply},
		{[]string{"extra"}, frame, 2, ""},
		{nil, frame + "end\x00", 3, ""},
		{nil, strings.TrimSuffix(frame, "\x00"), 3, ""},
		{nil, strings.Replace(frame, "03-01", "02-30", 1), 3, ""},
		{nil, strings.Replace(frame, empty, `{"packages":{"end":false}}`, 1), 3, ""},
	} {
		var out strings.Builder
		if rc := runHostExport(tc.args, strings.NewReader(tc.frame), &out); rc != tc.rc || out.String() != tc.out {
			t.Errorf("got %d %q", rc, out.String())
		}
	}
}
