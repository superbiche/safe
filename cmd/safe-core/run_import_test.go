package main

import (
	"strings"
	"testing"
)

func TestRunHostImport(t *testing.T) {
	const empty = `{"schema":"safe-host-allow-export/2","packages":{}}`
	const response = "host-import\x00[]\x00end\x00"
	for _, tc := range []struct {
		args  []string
		doc   string
		rc    int
		reply string
	}{
		{nil, empty, 0, response}, {nil, empty + empty, 1, ""}, {[]string{"extra"}, empty, 2, ""},
		{nil, strings.Replace(empty, "{}", `{"end":{"version":"1"}}`, 1), 0, "host-import\x00" + `[{"state":"ready","name":"end","version":"1","ecosystem":"npm","sha":"","added":"","override":null}]` + "\x00end\x00"},
	} {
		var out strings.Builder
		if rc := runHostImport(tc.args, strings.NewReader(tc.doc), &out); rc != tc.rc || out.String() != tc.reply {
			t.Errorf("%d %q", rc, out.String())
		}
	}
}
