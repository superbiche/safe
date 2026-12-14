package main

import (
	"io"
	"strconv"

	"github.com/superbiche/safe/internal/runcli"
)

func runDispatch(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 1 {
		return 2
	}
	argv, ok := toolFields(in)
	if !ok {
		return 3
	}
	p := runcli.Dispatch(args[0], argv)
	body := ""
	if p.Action == "help" || p.Action == "missing" {
		body = runcli.Help
	}
	return writeToolFields(out, []string{p.Kind, p.Startup, strconv.Itoa(p.Prefix), p.Action, strconv.Itoa(p.Flags), body})
}
