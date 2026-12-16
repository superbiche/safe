package main

import (
	"io"
	"path/filepath"
	"strconv"

	"github.com/superbiche/safe/internal/runconfig"
)

// Settings and limits have separate replies. Never emit a partial reading
// or copy an unrelated part of the config into a diagnostic.
func runConfig(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 3 || !filepath.IsAbs(args[1]) {
		return 2
	}
	switch args[0] {
	case "edit":
		fields, ok := toolFields(in)
		if !ok || len(fields) != 2 || runconfig.EditRunner(args[1], args[2], fields[0], fields[1]) != nil {
			return 3
		}
		return writeToolFields(out, []string{"edited", args[2], fields[0]})
	case "init":
		if !filepath.IsAbs(args[2]) {
			return 2
		}
		if runconfig.Init(args[1], args[2]) != nil {
			return 3
		}
		return writeToolFields(out, []string{"init", "ready"})
	case "setting", "limits":
	default:
		return 2
	}
	config, err := runconfig.Read(args[1])
	if err != nil {
		return 3
	}
	reply := []string{args[0], args[2]}
	if args[0] == "setting" {
		value, err := config.Setting(args[2])
		if err != nil {
			return 3
		}
		return writeToolFields(out, append(reply, value))
	}
	n, err := strconv.Atoi(args[2])
	if err != nil || n < 1 || strconv.Itoa(n) != args[2] {
		return 2
	}
	limits, err := config.Limits(n)
	if err != nil {
		return 3
	}
	for _, l := range limits {
		reply = append(reply, l.Key, l.Input, l.Value)
	}
	return writeToolFields(out, reply)
}
