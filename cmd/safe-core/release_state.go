package main

import (
	"encoding/json"
	"io"
	"strconv"

	"github.com/superbiche/safe/internal/releasestate"
)

func releaseState(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 1 {
		return 2
	}
	op := args[0]
	count := 2
	switch op {
	case "archive":
		f, ok := toolFields(in)
		if !ok || len(f) < 3 {
			return 3
		}
		return writeToolFields(out, []string{op, f[0], releasestate.Archive(f[0], f[1], f[2:])})
	case "record", "union", "report":
	case "fetch":
		count = 3
	case "compose":
		count = 4
	default:
		return 2
	}
	f, ok := toolFields(in)
	if !ok || len(f) != count {
		return 3
	}
	reply := []string{op}
	switch op {
	case "fetch":
		reply = append(reply, releasestate.FetchFailure(f[0], f[1], f[2]))
	case "record":
		if f[1] != "0" && f[1] != "1" {
			return 3
		}
		checkout, flags, err := releasestate.Record(f[0], f[1] == "1")
		if err != nil {
			return 1
		}
		raw, _ := json.Marshal(flags)
		reply = append(reply, checkout, string(raw))
	case "union":
		var current, existing []string
		if json.Unmarshal([]byte(f[0]), &current) != nil || len(current) == 0 ||
			json.Unmarshal([]byte(f[1]), &existing) != nil || existing == nil {
			return 1
		}
		raw, _ := json.Marshal(releasestate.Union(current, existing))
		reply = append(reply, string(raw))
	case "report":
		now, err := strconv.ParseInt(f[1], 10, 64)
		if err != nil || now < 0 || now > 253402300799 {
			return 3
		}
		line, warning, err := releasestate.Report(f[0], now)
		if err != nil {
			return 1
		}
		reply = append(reply, line, warning)
	case "compose":
		body, err := releasestate.Compose(f[0], f[1], f[2], f[3])
		if err != nil {
			return 1
		}
		reply = append(reply, string(body))
	}
	return writeToolFields(out, reply)
}
