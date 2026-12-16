package main

import (
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestRunFollowLedger(t *testing.T) {
	const stamp = "2026-03-01T00:00:00Z"
	const raw = `{"origins":{}}`
	args := []string{"end", stamp, ""}
	var out strings.Builder
	for _, tc := range []struct {
		argv []string
		in   io.Reader
		rc   int
	}{
		{args[:2], strings.NewReader(raw), 2}, {args, strings.NewReader("{}"), 1},
		{args, iotest.ErrReader(io.ErrUnexpectedEOF), 3},
	} {
		if rc := runFollowLedger(tc.argv, tc.in, &out); rc != tc.rc || out.Len() != 0 {
			t.Fatal(rc, out.String())
		}
	}
	if rc := runFollowLedger(args, strings.NewReader(raw), failedDiscoveryWriter{}); rc != 3 {
		t.Fatal(rc)
	}
	if rc := runFollowLedger(args, strings.NewReader(raw), &out); rc != 0 || out.String() != "follow-ledger\x00end\x00"+stamp+"\x00\x00new\x00\x00end\x00" {
		t.Fatal(rc, out.String())
	}
}
