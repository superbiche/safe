package auditcli

import (
	"fmt"
	"strings"
)

// The first group also applies to effective-sources. Keep operand arity
// shared with startup, where an operand named --evidence-only is literal.
func packageOption(flag string, sourcesOnly bool) (takesValue, known bool) {
	switch flag {
	case "--ecosystem", "--installer", "--npm-userconfig", "--npm-globalconfig", "--registry", "--project-dir":
		return true, true
	case "--op", "--gate", "--dist-tag", "--evidence-progress":
		return true, !sourcesOnly
	case "--json", "--evidence-only", "--find-links-selected", "--python-isolated", "--uv-config-file-selected":
		return false, !sourcesOnly
	}
	return false, false
}

// ParsePackageArgs validates syntax after startup and returns only the
// ordered argument roles. The shell binds its own values and retains
// command-specific checks, including batch stdin and gate requirements.
func ParsePackageArgs(command string, args []string) ([]string, error) {
	if command != "package-audit" && command != "effective-sources" {
		return nil, fmt.Errorf("unknown package command")
	}
	var roles []string
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		if !strings.HasPrefix(arg, "-") {
			roles = append(roles, "spec")
			continue
		}
		takesValue, known := packageOption(arg, command == "effective-sources")
		if !known {
			return nil, fmt.Errorf("unknown %s flag: %s", command, arg)
		}
		if takesValue {
			if len(args) == 0 {
				if arg == "--evidence-progress" {
					return nil, fmt.Errorf("--evidence-progress needs a file")
				}
				return nil, fmt.Errorf("%s requires a value", arg)
			}
			args = args[1:]
		}
		roles = append(roles, arg)
	}
	return roles, nil
}
