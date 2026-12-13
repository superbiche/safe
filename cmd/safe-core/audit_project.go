package main

import (
	"io"

	"github.com/superbiche/safe/internal/auditmachine"
	"github.com/superbiche/safe/internal/discovery"
)

// audit-project <required|select> <explicit pip requirements 0|1>.
// "required" consumes all roots in discovery order. "select" returns the
// ecosystem and scanner pairs for exactly one root. Paths stay off argv.
func auditProject(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 2 || (args[0] != "select" && args[0] != "required") || (args[1] != "0" && args[1] != "1") {
		return 2
	}
	roots, ok := toolFields(in)
	if !ok || (args[0] == "select" && len(roots) != 1) {
		return 3
	}
	var records []string
	for _, root := range roots {
		rows, err := discovery.SelectProject(root, args[1] == "1")
		if err != nil {
			return 3
		}
		for _, row := range rows {
			if args[0] == "required" {
				records = append(records, row.Scanner)
			} else {
				records = append(records, row.Ecosystem+":"+row.Scanner)
			}
		}
	}
	if args[0] == "required" {
		records = auditmachine.Requirements(records)
	}
	for _, record := range append(records, "end") {
		if _, err := io.WriteString(out, record+"\x00"); err != nil {
			return 3
		}
	}
	return 0
}
