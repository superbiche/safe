package main

import (
	"encoding/json"
	"io"

	"github.com/superbiche/safe/internal/runconfig"
)

// runConfig validates follow.signers for the release follower of bin/safe.
// Never copy unrelated configuration into a diagnostic.
func runConfig(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 1 || args[0] != "signers" {
		return 2
	}
	fields, ok := toolFields(in)
	if !ok || len(fields) != 1 {
		return 3
	}
	signers, err := runconfig.FollowSigners([]byte(fields[0]))
	if err != nil {
		return 1
	}
	body, err := json.Marshal(signers)
	if err != nil {
		return 3
	}
	return writeToolFields(out, []string{"signers", string(body)})
}
