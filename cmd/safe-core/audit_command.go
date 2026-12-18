package main

import (
	"io"
	"path/filepath"

	"github.com/superbiche/safe/internal/auditcli"
	"github.com/superbiche/safe/internal/auditmachine"
)

// Carry paths as NUL-delimited bytes in both directions. The original
// argument vector can already be near the system exec limit.
func auditCommand(args []string, in io.Reader, out io.Writer) int {
	if len(args) < 2 || !filepath.IsAbs(args[1]) {
		return 2
	}
	var defaultBundle string
	var parseRoles func(string, []string) ([]string, error)
	switch args[0] {
	case "setup":
		if len(args) != 3 || !filepath.IsAbs(args[2]) {
			return 2
		}
		defaultBundle = args[2]
	case "repo-audit", "machine-audit", "diff", "scanner-batch":
	case "ioc":
		parseRoles = func(_ string, words []string) ([]string, error) { return auditcli.ParseIOC(words) }
	case "package-audit", "effective-sources":
		parseRoles = auditcli.ParsePackageArgs
	case "record-installed":
		parseRoles = auditcli.ParseRecordArgs
	case "private-npm-project", "private-python-project", "private-go":
		parseRoles = auditcli.ParsePrivateArgs
	default:
		return 2
	}
	if args[0] != "setup" && len(args) != 2 {
		return 2
	}
	argv, ok := toolFields(in)
	if !ok {
		return 3
	}
	if args[0] == "scanner-batch" {
		return auditBatch(args[1], argv, out)
	}
	if parseRoles != nil {
		bindings, err := parseRoles(args[0], argv)
		if err != nil {
			return commandError(out, err)
		}
		return writeToolFields(out, append([]string{args[0]}, bindings...))
	}
	if args[0] == "setup" || args[0] == "diff" {
		plan, err := auditmachine.ParseSetupDiff(args[0], argv, args[1], defaultBundle)
		if err != nil {
			return commandError(out, err)
		}
		if args[0] == "diff" {
			return writeMachinePlan(out, []string{"diff", plan.Project, plan.Since}, plan.Targets)
		}
		if plan.Create {
			return writeToolFields(out, []string{"setup", "create", plan.Bundle})
		}
		return writeMachinePlan(out, []string{"setup", "run", plan.Bundle, plan.ValidatePath}, plan.Targets)
	}
	plan, err := auditmachine.ParseScan(args[0], argv, args[1])
	if err != nil {
		return commandError(out, err)
	}
	bit := func(b bool) string {
		if b {
			return "1"
		}
		return "0"
	}
	fields := []string{args[0], plan.Mode, plan.Project, plan.Result, bit(plan.Verbose), bit(plan.NoCache), bit(plan.AllowMissing), bit(plan.FilterPrivate)}
	if plan.LocalGrypeDB {
		fields = append(fields, "grype-local-db")
	}
	for _, name := range plan.Requirements {
		fields = append(fields, "pip", name)
	}
	return writeMachinePlan(out, fields, plan.Targets)
}

func commandError(out io.Writer, err error) int {
	if writeToolFields(out, []string{"error", err.Error()}) != 0 {
		return 3
	}
	return 1
}
