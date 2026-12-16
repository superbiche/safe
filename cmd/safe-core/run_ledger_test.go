package main

import (
	"io"
	"os"
	"path/filepath"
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

func TestRunFollowPin(t *testing.T) {
	const stamp = "2026-03-01T00:00:00Z"
	const ledger = `{"origins":{"alpha":{"accepted":"2026-03-01T00:00:00Z","applied":[]}}}`
	const row = `{"name":"end","version":"2","sha":"stub","ecosystem":"npm","generation":"2026-03-01T00:00:00Z","disposition":"replace"}`
	input := strings.Join([]string{"2026-03-01", ledger, row, `{"version":"1","followed_generation":"2026-03-01T01:00:00+01:00"}`, "end", ""}, "\x00")
	args := []string{"alpha", stamp}
	var out strings.Builder
	for _, tc := range []struct {
		args []string
		in   string
		rc   int
	}{
		{args[:1], input, 2}, {args, input + "end\x00", 3}, {args, strings.TrimSuffix(input, "\x00"), 3}, {args, strings.Replace(input, ledger, "{}", 1), 1},
	} {
		if rc := runFollowPin(tc.args, strings.NewReader(tc.in), &out); rc != tc.rc || out.Len() != 0 {
			t.Fatal(rc, out.String())
		}
	}
	if rc := runFollowPin(args, strings.NewReader(input), failedDiscoveryWriter{}); rc != 3 {
		t.Fatal(rc)
	}
	if rc := runFollowPin(args, strings.NewReader(input), &out); rc != 0 || out.String() != "follow-pin\x00alpha\x00"+stamp+"\x00refuse\x002026-03-01T01:00:00+01:00\x000\x00\x00end@2\x00end\x00" {
		t.Fatal(rc, out.String())
	}
}

func TestRunFollowCollect(t *testing.T) {
	const stamp = "2026-03-01T00:00:00Z"
	args := []string{"alpha", stamp}
	const empty = "end\x00"
	input := strings.Join([]string{"end", "1", "npm", "", "", "", "absent", "verified", "end", ""}, "\x00")
	var out strings.Builder
	for _, tc := range []struct {
		args []string
		in   io.Reader
		rc   int
	}{
		{args[:1], strings.NewReader(input), 2},
		{args, iotest.ErrReader(io.ErrUnexpectedEOF), 3},
		{args, strings.NewReader(input[:len(input)-1]), 3},
		{args, strings.NewReader("extra\x00" + input), 3},
		{args, strings.NewReader(strings.Replace(input, "absent", "bad", 1)), 1},
		{[]string{"alpha", "bad"}, strings.NewReader(empty), 1},
	} {
		if rc := runFollowCollect(tc.args, tc.in, &out); rc != tc.rc || out.Len() != 0 {
			t.Fatal(rc, out.String())
		}
	}
	if rc := runFollowCollect(args, strings.NewReader(input), failedDiscoveryWriter{}); rc != 3 {
		t.Fatal(rc)
	}
	for raw, doc := range map[string]string{
		empty: `{"candidates":[],"ids":[],"overrides":{}}`,
		input: `{"candidates":[{"name":"end","version":"1","sha":"verified","ecosystem":"npm","added":"","generation":"2026-03-01T00:00:00Z","disposition":"verified","block_override":""}],"ids":["npm:end@1"],"overrides":{}}`,
	} {
		out.Reset()
		if rc := runFollowCollect(args, strings.NewReader(raw), &out); rc != 0 || out.String() != strings.Join([]string{"follow-collect", "alpha", stamp, doc, "end", ""}, "\x00") {
			t.Fatal(rc, out.String())
		}
	}
}

func TestRunFollowReport(t *testing.T) {
	args := []string{"alpha", "preview"}
	const empty = `{"origins":{}}`
	const frame = empty + "\x00" + empty + "\x00end\x00"
	var out strings.Builder
	if runFollowReport(args, strings.NewReader(frame), &out) != 0 || out.String() != "follow-report\x00alpha\x00preview\x00\x00end\x00" {
		t.Fatalf("%q", out.String())
	}
	if runFollowReport([]string{"alpha", "unknown"}, nil, io.Discard) != 2 ||
		runFollowReport(args, strings.NewReader(frame+"x"), io.Discard) != 3 ||
		runFollowReport(args, strings.NewReader("{}\x00{}\x00end\x00"), io.Discard) != 1 ||
		runFollowReport(args, strings.NewReader(frame), failedDiscoveryWriter{}) != 3 {
		t.Fatal("report error handling")
	}
}

func TestRunFollowPublish(t *testing.T) {
	path := filepath.Join(t.TempDir(), "follow-state.json")
	args := []string{path, "alpha", "2026-03-01T00:00:00Z"}
	const raw = `{"origins":{"alpha":{"accepted":"2026-02-28T19:00:00-05:00","applied":[]}}}` + "\n\n"
	const frame = "\x00" + raw + "\x00end\x00"
	var out strings.Builder
	for _, tc := range []struct {
		argv []string
		body string
		rc   int
	}{
		{[]string{"follow-state.json", "alpha", args[2]}, frame, 2},
		{[]string{path + ".other", "alpha", args[2]}, frame, 2},
		{args, frame + "bad", 3}, {args, "\x00{}\x00end\x00", 1},
		{[]string{path, "other", args[2]}, frame, 1},
		{[]string{path, "alpha", "2026-03-01T00:00:01Z"}, frame, 1},
	} {
		if rc := runFollowPublish(tc.argv, strings.NewReader(tc.body), &out); rc != tc.rc || out.Len() != 0 {
			t.Fatalf("%v rc=%d %q", tc, rc, out.String())
		}
	}
	if rc := runFollowPublish(args, strings.NewReader(frame), &out); rc != 0 || out.String() != "follow-published\x00alpha\x00"+args[2]+"\x00end\x00" {
		t.Fatalf("%d %q", rc, out.String())
	}
	out.Reset()
	if rc := runFollowPublish(args, strings.NewReader(frame), &out); rc != 1 || out.Len() != 0 {
		t.Fatal("stale publication")
	}
	next := strings.TrimSpace(raw)
	if rc := runFollowPublish(args, strings.NewReader(raw+"\x00"+next+"\x00end\x00"), failedDiscoveryWriter{}); rc != 3 {
		t.Fatalf("receipt failure rc=%d", rc)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != next {
		t.Fatalf("lost published bytes: %q %v", got, err)
	}
}
