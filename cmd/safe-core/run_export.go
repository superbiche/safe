package main

import (
	"io"

	"github.com/superbiche/safe/internal/runstore"
)

// Never receive store data in argv. No file writes or signing here.
func runHostExport(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 0 {
		return 2
	}
	f, ok := toolFields(in)
	if !ok || len(f) != 4 {
		return 3
	}
	doc, err := runstore.HostExport(f[0], []byte(f[1]), []byte(f[2]), []byte(f[3]))
	if err != nil {
		return 3
	}
	return writeToolFields(out, []string{"host-export", string(doc)})
}
