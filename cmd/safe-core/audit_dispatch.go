package main

import (
	"io"

	"github.com/superbiche/safe/internal/auditcli"
)

// Only the argument vector travels down this pipe. stdin of the auditor
// itself belongs to the command (in particular, scanner-batch).
func auditDispatch(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 0 {
		return 2
	}
	argv, ok := toolFields(in)
	if !ok {
		return 3
	}
	plan, err := auditcli.Dispatch(argv)
	if err != nil {
		return commandError(out, err)
	}
	body := ""
	if plan.Command == "help" {
		body = auditcli.Help
	}
	return writeToolFields(out, []string{plan.Command, plan.Startup, body})
}
