package main

import (
	"io"
	"slices"
	"strings"
	"testing"
)

// An answer that was cut, and one with something after its end, are not
// answers.
func TestFieldsEndWithTheirMark(t *testing.T) {
	for _, words := range [][]string{{}, {""}, {"a", "", "end", "b\n"}} {
		var out strings.Builder
		if rc := writeToolFields(&out, words); rc != 0 {
			t.Fatal(rc)
		}
		got, ok := toolFields(strings.NewReader(out.String()))
		if !ok || !slices.Equal(got, words) {
			t.Errorf("%q came back as %q, %v", words, got, ok)
		}
		if _, ok := toolFields(strings.NewReader(strings.TrimSuffix(out.String(), "\x00"))); ok {
			t.Errorf("%q: a cut stream was read", words)
		}
	}
	for _, bad := range []string{"", "a\x00", "end", "end\x00more"} {
		if _, ok := toolFields(strings.NewReader(bad)); ok {
			t.Errorf("%q was read", bad)
		}
	}
	if writeToolFields(failedDiscoveryWriter{}, []string{"a"}) != 3 {
		t.Error("a failed write was not said")
	}
}

type failedDiscoveryWriter struct{}

func (failedDiscoveryWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
