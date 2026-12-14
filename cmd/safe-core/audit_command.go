package main

import (
	"io"
	"path/filepath"

	"github.com/superbiche/safe/internal/auditmachine"
)

// Carry paths as NUL-delimited bytes in both directions. The original
// argument vector can already be near the system exec limit.
func auditCommand(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 2 || (args[0] != "repo-audit" && args[0] != "machine-audit") || !filepath.IsAbs(args[1]) {
		return 2
	}
	argv, ok := toolFields(in)
	if !ok {
		return 3
	}
	plan, err := auditmachine.ParseScan(args[0], argv, args[1])
	if err != nil {
		if writeToolFields(out, []string{"error", err.Error()}) != 0 {
			return 3
		}
		return 1
	}
	bit := func(b bool) string {
		if b {
			return "1"
		}
		return "0"
	}
	fields := []string{args[0], plan.Mode, plan.Project, plan.Result, bit(plan.Verbose), bit(plan.NoCache), bit(plan.AllowMissing), bit(plan.FilterPrivate)}
	for _, name := range plan.Requirements {
		fields = append(fields, "pip", name)
	}
	return writeMachinePlan(out, fields, plan.Targets)
}
