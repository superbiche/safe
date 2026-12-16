package main

import (
	"encoding/json"
	"io"

	"github.com/superbiche/safe/internal/runstore"
)

// Read a complete snapshot from the runner. No registry or filesystem I/O.
func runHostImport(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 0 {
		return 2
	}
	data, err := io.ReadAll(in)
	if err != nil {
		return 3
	}
	rows, err := runstore.HostImport(data)
	if err != nil {
		return 1
	}
	body, err := json.Marshal(rows)
	if err != nil {
		return 3
	}
	return writeToolFields(out, []string{"host-import", string(body)})
}
