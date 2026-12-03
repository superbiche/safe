package main

import (
	"fmt"
	"io"

	"github.com/superbiche/safe/internal/laneredact"
)

const laneRedactUsage = "usage: safe-core lane-redact"

func laneRedact(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, laneRedactUsage)
		return 2
	}
	if err := laneredact.RedactStream(stdin, stdout); err != nil {
		fmt.Fprintf(stderr, "safe-core: lane-redact: %v\n", err)
		return 1
	}
	return 0
}
