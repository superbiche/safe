// Package auditcli owns the auditor's command vocabulary and startup plans.
// It never reads the command's stdin or runs a handler.
package auditcli

import (
	_ "embed"
	"fmt"
	"maps"
	"slices"
	"strings"
)

//go:embed help.txt
var Help string

const Removed = "binary-audit was removed after safe 1.66.1: release binaries are installed and verified by mise (aqua, github, packslip backends)"

// A command's startup class is independent of the caller's --no-init.
// Scratch is needed even when persistent state must not be initialized.
type Plan struct {
	Command string
	Startup string
}

var commands = map[string]string{
	"capabilities":           "probe",
	"effective-sources":      "probe",
	"record-installed":       "probe",
	"approvals":              "probe",
	"lockfile-support":       "probe",
	"lane-acceptances":       "probe",
	"lane-revoke":            "probe",
	"sas":                    "probe",
	"relais":                 "probe",
	"package-audit":          "scratch",
	"repo-audit":             "scratch",
	"machine-audit":          "scratch",
	"private-go":             "scratch",
	"private-npm-project":    "scratch",
	"private-python-project": "scratch",
	"ioc":                    "scratch",
	"diff":                   "scratch",
	"scanner-batch":          "batch",
	"setup":                  "normal",
	"socket-prefetch":        "normal",
	"tools-scan":             "normal",
	"tools-report":           "normal",
	"status":                 "normal",
	"help":                   "probe",
	"--version":              "normal",
}

// Commands are the full names of the commands, sorted.
func Commands() []string { return slices.Sorted(maps.Keys(commands)) }

func Dispatch(args []string) (Plan, error) {
	var name string
	if len(args) > 0 {
		name, args = args[0], args[1:]
	}
	switch name {
	case "", "-h", "--help":
		name = "help"
	case "-v":
		name = "--version"
	case "check":
		name = "package-audit"
	case "binary-audit":
		return Plan{}, fmt.Errorf("%s", Removed)
	}
	mode, ok := commands[name]
	if !ok {
		return Plan{}, fmt.Errorf("unknown command: %s", name)
	}
	switch name {
	case "capabilities", "lockfile-support":
		for _, arg := range args {
			if arg == "--json" {
				continue
			}
			if name == "capabilities" && !strings.HasPrefix(arg, "-") {
				return Plan{}, fmt.Errorf("unexpected argument for capabilities: %s", arg)
			}
			return Plan{}, fmt.Errorf("unknown %s flag: %s", name, arg)
		}
	case "tools-report":
		if len(args) > 1 || len(args) == 1 && args[0] != "--json" && args[0] != "" {
			return Plan{}, fmt.Errorf("usage: safe audit tools-report [--json]")
		}
	case "status":
		if len(args) > 0 {
			return Plan{}, fmt.Errorf("usage: safe audit status")
		}
	case "package-audit":
		if evidenceOnly(args) {
			mode = "evidence"
		}
	}
	return Plan{name, mode}, nil
}

// An option value may literally be "--evidence-only". Match package-audit's
// operand consumption without interpreting package names or reading files.
func evidenceOnly(args []string) bool {
	for i := 0; i < len(args); i++ {
		if args[i] == "--evidence-only" {
			return true
		}
		if takesValue, _ := packageOption(args[i], false); takesValue {
			i++
		}
	}
	return false
}
