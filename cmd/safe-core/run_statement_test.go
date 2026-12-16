package main

import (
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestRunHostStatement(t *testing.T) {
	const raw = `{"schema":"safe-host-allow-export/2","host":"end","exported_at":"2026-01-01T00:00:00Z","packages":{}}`
	args := []string{"end"}
	var out strings.Builder
	for _, tc := range []struct {
		argv []string
		in   io.Reader
		rc   int
	}{
		{nil, strings.NewReader(raw), 2}, {[]string{"other"}, strings.NewReader(raw), 1}, {args, strings.NewReader(raw + raw), 1},
		{args, iotest.ErrReader(io.ErrUnexpectedEOF), 3},
	} {
		if rc := runHostStatement(tc.argv, tc.in, &out); rc != tc.rc || out.Len() != 0 {
			t.Fatal(rc, out.String())
		}
	}
	if rc := runHostStatement(args, strings.NewReader(raw), failedDiscoveryWriter{}); rc != 3 {
		t.Fatal(rc)
	}
	if rc := runHostStatement(args, strings.NewReader(raw), &out); rc != 0 {
		t.Fatal(rc)
	}
	parts := strings.Split(out.String(), "\x00")
	if len(parts) != 4 || parts[0] != "host-statement" || !strings.HasPrefix(parts[1], `{"host":"end","exported_at":"2026-01-01T00:00:00Z","digest":"`) ||
		!strings.HasSuffix(parts[1], `"pins":[],"installs":{"valid":[],"errors":[]},"closures":{"valid":{},"errors":[]}}`) || parts[2] != "end" || parts[3] != "" {
		t.Fatal(parts)
	}
}
