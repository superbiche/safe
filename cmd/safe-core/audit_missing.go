package main

import (
	"io"
	"regexp"
	"strings"

	"github.com/superbiche/safe/internal/auditmachine"
)

var commandName = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// Arguments contain only routing flags. Names, display spellings and the
// answer arrive on stdin. The answer is never echoed back to the caller.
func auditMissing(args []string, in io.Reader, out io.Writer) int {
	if len(args) == 0 {
		return 2
	}
	switch args[0] {
	case "answer":
		if len(args) != 1 {
			return 2
		}
	case "core", "project", "setup", "recheck":
		if len(args) != 3 || (args[1] != "tty" && args[1] != "batch") || (args[2] != "0" && args[2] != "1") {
			return 2
		}
	default:
		return 2
	}
	f, ok := toolFields(in)
	if !ok || len(f) == 0 || f[0] == "" || strings.ContainsAny(f[0], "\r\n") {
		return 3
	}
	var g auditmachine.Guidance
	if args[0] == "answer" {
		if len(f) != 2 {
			return 3
		}
		g = auditmachine.ScanAnswer(f[0], f[1])
	} else {
		if len(f) < 3 || f[1] == "" || strings.ContainsAny(f[1], "\r\n") || strings.ContainsAny(f[2], "\r\n") {
			return 3
		}
		for _, name := range f[3:] {
			if !commandName.MatchString(name) {
				return 3
			}
		}
		if args[0] == "setup" || args[0] == "recheck" {
			g = auditmachine.SetupGuidance(f[0], f[3:], args[0] == "recheck")
		} else {
			check := auditmachine.ScanCheck{
				Machine: f[0], QuotedMachine: f[1], QuotedProject: f[2],
				ProjectTools: args[0] == "project", Terminal: args[1] == "tty", AllowMissing: args[2] == "1",
			}
			g = check.Guidance(f[3:])
		}
	}
	fields := []string{g.Action, g.Output, g.Info, g.Prompt}
	fields = append(fields, g.Warnings...)
	return writeToolFields(out, fields)
}

func writeToolFields(out io.Writer, fields []string) int {
	for _, value := range fields {
		if _, err := io.WriteString(out, value+"\x00"); err != nil {
			return 3
		}
	}
	if _, err := io.WriteString(out, "end\x00"); err != nil {
		return 3
	}
	return 0
}
