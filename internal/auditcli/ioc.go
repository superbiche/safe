package auditcli

import (
	"fmt"
	"strings"
)

// ParseIOC returns one binding per option or positional identifier. Operands
// stay in the original argv, including empty strings and flag-shaped paths.
// Machine selection and the missing-identifier error happen after parsing.
func ParseIOC(args []string) ([]string, error) {
	var bindings []string
	var update bool
	var id, list string
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		switch arg {
		case "--update":
			update = true
		case "--all":
		case "--list", "--since", "--root", "--machine":
			if len(args) == 0 {
				need := map[string]string{
					"--list":    "a JSON file",
					"--since":   "a duration",
					"--root":    "a directory",
					"--machine": "a comma-separated list",
				}
				return nil, fmt.Errorf("%s requires %s", arg, need[arg])
			}
			if arg == "--list" {
				list = args[0]
			}
			args = args[1:]
		default:
			if strings.HasPrefix(arg, "-") {
				return nil, fmt.Errorf("unknown ioc flag: %s", arg)
			}
			id = arg
			arg = "identifier"
		}
		bindings = append(bindings, arg)
	}
	if update && (id != "" || list != "") {
		return nil, fmt.Errorf("ioc --update cannot be combined with an identifier or --list")
	}
	return bindings, nil
}
