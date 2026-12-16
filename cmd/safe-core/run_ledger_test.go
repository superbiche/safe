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

func TestRunFollowEdit(t *testing.T) {
	const input = "{\"origins\":{}}\x002026-03-01T00:00:00Z\x00\x00end\x00"
	args := []string{"reset", "end"}
	var out strings.Builder
	for _, tc := range []struct {
		args []string
		in   io.Reader
		rc   int
	}{
		{args[:1], strings.NewReader(input), 2},
		{[]string{"wrong", "end"}, strings.NewReader(input), 2},
		{args, iotest.ErrReader(io.ErrUnexpectedEOF), 3},
		{args, strings.NewReader(strings.TrimSuffix(input, "\x00")), 3},
		{args, strings.NewReader(input + "end\x00"), 1},
		{args, strings.NewReader(strings.Replace(input, "origins", "other", 1)), 1},
	} {
		if rc := runFollowEdit(tc.args, tc.in, &out); rc != tc.rc || out.Len() != 0 {
			t.Fatal(rc, out.String())
		}
	}
	if rc := runFollowEdit(args, strings.NewReader(input), failedDiscoveryWriter{}); rc != 3 {
		t.Fatal(rc)
	}
	want := "follow-edit\x00reset\x00end\x00" + `{"accepted":"2026-03-01T00:00:00Z","applied":[],"replaced":[],"refused":[]}` + "\x00end\x00"
	if rc := runFollowEdit(args, strings.NewReader(input), &out); rc != 0 || out.String() != want {
		t.Fatal(rc, out.String())
	}
}
