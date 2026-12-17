package main

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestDispatchCommand(t *testing.T) {
	var out bytes.Buffer
	const req = "safe\x00release\x00follow\x00end\x00"
	if run([]string{"dispatch"}, strings.NewReader(req), &out, io.Discard) != 0 || out.String() != "dispatch/1\x00release-follow\x002\x00end\x00" {
		t.Fatal(out.String())
	}
	for _, bad := range []string{"", req + "x", "safe\x00run\x00end\x00", "safe\x00run\x00\x00\x00end\x00"} {
		out.Reset()
		if dispatchCommand(nil, strings.NewReader(bad), &out) != 3 || out.Len() != 0 {
			t.Fatal("bad frame")
		}
	}
	if dispatchCommand([]string{"extra"}, nil, nil) != 2 || dispatchCommand(nil, strings.NewReader(req), brokenGateOutput{}) != 3 {
		t.Fatal("status")
	}
}
