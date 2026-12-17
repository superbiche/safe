package main

import (
	"io"
	"strconv"

	"github.com/superbiche/safe/internal/dispatch"
)

func dispatchCommand(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 0 {
		return 2
	}
	fields, ok := toolFields(in)
	if !ok || len(fields) != 3 {
		return 3
	}
	route := dispatch.Select(fields[0], fields[1], fields[2])
	return writeToolFields(out, []string{"dispatch/1", route.Handler, strconv.Itoa(route.Skip)})
}
