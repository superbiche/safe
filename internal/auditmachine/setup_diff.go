package auditmachine

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

// Setup and diff share the machine selectors. Only setup can take a
// positional machine or request an operation with no machine at all.
type SetupDiff struct {
	Targets              []Machine
	Create               bool
	Bundle, ValidatePath string
	Project, Since       string
}

func ParseSetupDiff(command string, args []string, machinesFile, defaultBundle string) (SetupDiff, error) {
	var c SetupDiff
	setup := command == "setup"
	if !setup && command != "diff" {
		return c, os.ErrInvalid
	}
	var selectors []string
	var positional, create string
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		switch {
		case arg == "--all":
			selectors = append(selectors, arg)
		case arg == "--machine":
			if len(args) == 0 {
				return c, errors.New("--machine requires a comma-separated list")
			}
			selectors = append(selectors, arg, args[0])
			args = args[1:]
		case setup && arg == "--create-bundle":
			create = defaultBundle
			// Only the optional creation path stops at a following flag.
			if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
				if args[0] == "" {
					return c, errors.New("--create-bundle requires a nonempty path when supplied")
				}
				create = args[0]
				args = args[1:]
			}
		case setup && arg == "--bundle":
			if len(args) == 0 {
				return c, errors.New("--bundle requires a scanner bundle path")
			}
			c.Bundle, args = args[0], args[1:]
		case setup && arg == "--validate-path":
			if len(args) == 0 {
				return c, errors.New("--validate-path requires a path")
			}
			c.ValidatePath, args = args[0], args[1:]
		case setup && !strings.HasPrefix(arg, "-"):
			positional = arg
		case !setup && arg == "--project":
			if len(args) == 0 {
				return c, errors.New("--project requires a path")
			}
			c.Project, args = args[0], args[1:]
		case !setup && arg == "--since":
			if len(args) == 0 {
				return c, errors.New("--since requires a duration")
			}
			c.Since, args = args[0], args[1:]
		default:
			return c, fmt.Errorf("unknown %s flag: %s", command, arg)
		}
	}
	if create != "" {
		if positional != "" || len(selectors) > 0 || c.Bundle != "" {
			return c, errors.New("--create-bundle cannot be combined with machine targets or --bundle")
		}
		c.Create, c.Bundle = true, create
	}
	if c.Bundle == "latest" {
		c.Bundle = defaultBundle
	}
	if c.Create {
		return c, nil
	}
	if positional != "" {
		selectors = []string{"--one", positional}
	}
	var err error
	c.Targets, err = commandTargets(machinesFile, selectors)
	return c, err
}
