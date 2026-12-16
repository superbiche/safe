package main

import (
	"io"

	"github.com/superbiche/safe/internal/runstore"
)

// The shell holds the host lock during a real read and supplies the same
// private snapshot to both readers. Only a transition and prior stamp leave.
func runFollowLedger(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 3 {
		return 2
	}
	raw, err := io.ReadAll(in)
	if err != nil {
		return 3
	}
	g, err := runstore.SelectGeneration(raw, args[0], args[1], args[2])
	if err != nil {
		return 1
	}
	return writeToolFields(out, []string{"follow-ledger", args[0], args[1], args[2], g.Action, g.Prior})
}
