package main

import (
	"io"
	"strconv"

	"github.com/superbiche/safe/internal/runcli"
)

func runDispatch(args []string, in io.Reader, out io.Writer) int {
	// Older shells require an empty body on every non-help response.
	commands := len(args) == 2 && args[0] == "--commands"
	if len(args) != 1 && !commands {
		return 2
	}
	argv, ok := toolFields(in)
	if !ok {
		return 3
	}
	p := runcli.Dispatch(args[len(args)-1], argv)
	body := ""
	if p.Action == "help" || p.Action == "missing" {
		body = runcli.Help
	} else if commands {
		body = p.Operation
	}
	return writeToolFields(out, []string{p.Kind, p.Startup, strconv.Itoa(p.Prefix), p.Action, strconv.Itoa(p.Flags), body})
}
