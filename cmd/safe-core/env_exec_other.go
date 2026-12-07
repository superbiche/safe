//go:build !linux

package main

import (
	"fmt"
	"io"
)

func envExec(_ []string, stderr io.Writer) int {
	fmt.Fprintln(stderr, "safe-core: env-exec is only available on Linux")
	return 125
}
