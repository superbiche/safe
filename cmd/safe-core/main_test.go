package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestAnUnknownCommandNamesTheOnesThereAre(t *testing.T) {
	for _, args := range [][]string{nil, {"lockdiff", "a", "b"}, {"-x"}} {
		var stdout, stderr bytes.Buffer
		if got := run(args, strings.NewReader(""), &stdout, &stderr); got != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "ci-delta, ") {
			t.Errorf("run(%q) = %d, stdout %q, stderr %q; want 2 and the commands", args, got, stdout.String(), stderr.String())
		}
	}
}
