package main

import (
	"encoding/json"
	"io"

	"github.com/superbiche/safe/internal/runstore"
)

// The runner supplies only its private, signature-verified snapshot.
func runHostStatement(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 1 || args[0] == "" {
		return 2
	}
	raw, err := io.ReadAll(in)
	if err != nil {
		return 3
	}
	plan, err := runstore.ReadStatement(raw, args[0])
	if err != nil {
		return 1
	}
	body, err := json.Marshal(plan)
	if err != nil {
		return 3
	}
	return writeToolFields(out, []string{"host-statement", string(body)})
}
