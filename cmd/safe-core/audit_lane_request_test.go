package main

import (
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestAuditLaneRequest(t *testing.T) {
	const id = `"name":"n","host":"h","version":"v"`
	for _, tc := range []struct {
		verb, input string
		rc          int
		want        string
	}{
		{"lane-revoke", `{"identities":[{` + id + `},{` + id + `,"own_cleared":true}]}`, 0, "lane-revoke\x002\x00n\x00v\x00h\x00false\x00n\x00v\x00h\x00true\x00end\x00"},
		{"lane-acceptances", `{"candidates":[{` + id + `,"blocking_advisories":[]}]}`, 0, "lane-acceptances\x001\x00n\x00v\x00h\x00[]\x00end\x00"},
		{"lane-acceptances", `{"candidates":[]}`, 0, "lane-acceptances\x000\x00end\x00"},
		{"lane-revoke", `{"identities":[{` + id + `},{}]}`, 1, ""},
		{"lane-acceptances", `{"identities":[]}`, 1, ""},
		{"record-installed", "", 2, ""},
	} {
		var out strings.Builder
		rc := run([]string{"audit-lane-request", tc.verb}, strings.NewReader(tc.input), &out, io.Discard)
		if rc != tc.rc || out.String() != tc.want {
			t.Fatalf("%s: %d %q", tc.verb, rc, out.String())
		}
	}
	if auditLaneRequest([]string{"lane-revoke"}, iotest.ErrReader(io.ErrUnexpectedEOF), io.Discard) != 3 {
		t.Fatal("read failure")
	}
	if auditLaneRequest([]string{"lane-revoke"}, strings.NewReader(`{"identities":[]}`), laneWriteError{}) != 3 {
		t.Fatal("write failure")
	}
}

type laneWriteError struct{}

func (laneWriteError) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
