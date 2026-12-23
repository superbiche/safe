package main

import (
	"io"
	"path/filepath"

	"github.com/superbiche/safe/internal/runhistory"
)

func runHistory(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 3 || args[0] != "append" || (args[1] != "audit" && args[1] != "execution") || !filepath.IsAbs(args[2]) {
		return 2
	}
	fields, ok := toolFields(in)
	if !ok || runhistory.Append(args[2], args[1], fields) != nil {
		return 3
	}
	return writeToolFields(out, []string{"appended", args[1]})
}
