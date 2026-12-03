package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestLaneRedactSubcommand(t *testing.T) {
	t.Run("rejects positional arguments", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if got := run([]string{"lane-redact", "token=secret"}, strings.NewReader(""), &stdout, &stderr); got != 2 {
			t.Fatalf("run() = %d, want 2", got)
		}
		if stdout.Len() != 0 {
			t.Fatalf("unexpected stdout: %q", stdout.String())
		}
		if !strings.Contains(stderr.String(), "usage") {
			t.Fatalf("expected usage on stderr, got %q", stderr.String())
		}
	})

	t.Run("streams one record per line and handles trailing line without newline", func(t *testing.T) {
		in := "node_modules/jsonwebtoken: missing\nAuthorization: Bearer Zq7fakeSECRET0value9\ntoken=hunter2"
		want := "node_modules/jsonwebtoken: missing\nAuthorization: ***\ntoken=***\n"
		var stdout, stderr bytes.Buffer
		if got := run([]string{"lane-redact"}, strings.NewReader(in), &stdout, &stderr); got != 0 {
			t.Fatalf("run() = %d, want 0 (stderr=%q)", got, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("unexpected stderr: %q", stderr.String())
		}
		if stdout.String() != want {
			t.Fatalf("got %q, want %q", stdout.String(), want)
		}
	})

	t.Run("empty stdin produces empty stdout", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if got := run([]string{"lane-redact"}, strings.NewReader(""), &stdout, &stderr); got != 0 {
			t.Fatalf("run() = %d, want 0", got)
		}
		if stdout.Len() != 0 || stderr.Len() != 0 {
			t.Fatalf("stdout=%q stderr=%q", stdout.String(), stderr.String())
		}
	})
}
