package main

import (
	"io"
	"path/filepath"
	"strconv"

	"github.com/superbiche/safe/internal/runhistory"
)

func runHistory(args []string, in io.Reader, out io.Writer) int {
	if len(args) == 0 {
		return 2
	}
	switch args[0] {
	case "follow":
		if len(args) != 2 || (args[1] != "host-allow" && args[1] != "private-registry") {
			return 2
		}
		events, ok := toolFields(in)
		if !ok {
			return 3
		}
		message, status, err := runhistory.FollowSummary(args[1], events)
		if err != nil {
			return 3
		}
		return writeToolFields(out, []string{"follow:" + args[1] + ":" + strconv.Itoa(status), message})
	case "append":
		if len(args) != 3 || (args[1] != "audit" && args[1] != "execution") || !filepath.IsAbs(args[2]) {
			return 2
		}
		fields, ok := toolFields(in)
		if !ok || runhistory.Append(args[2], args[1], fields) != nil {
			return 3
		}
		return writeToolFields(out, []string{"appended", args[1]})
	default:
		return 2
	}
}
