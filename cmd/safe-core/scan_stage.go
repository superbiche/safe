package main

import (
	"fmt"
	"io"
	"path/filepath"

	"github.com/superbiche/safe/internal/staging"
)

// scan-stage local ROOT DEST | archive DEST
func scanStage(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var err error
	switch {
	case len(args) == 3 && args[0] == "local" && filepath.IsAbs(args[1]) && filepath.IsAbs(args[2]):
		in, ok := inputPaths(stdin, "local")
		if !ok {
			return 3
		}
		err = staging.Local(args[1], args[2], in.files, in.private)
	case len(args) == 2 && args[0] == "archive" && filepath.IsAbs(args[1]):
		err = staging.Archive(args[1], stdin)
	default:
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "safe-core: staging failed: %q\n", err.Error())
		return 3
	}
	if _, err := io.WriteString(stdout, "staged\n"); err != nil {
		return 3
	}
	return 0
}
