package auditcli

import "fmt"

// ParsePrivateArgs returns only the option names and the separator, if
// present. The caller keeps all operands and the opaque tail after --.
func ParsePrivateArgs(verb string, args []string) ([]string, error) {
	var roles []string
	for len(args) > 0 {
		flag := args[0]
		if flag == "--" {
			return append(roles, flag), nil
		}
		if !privateOption(verb, flag) {
			return nil, fmt.Errorf("unknown %s flag: %s", verb, flag)
		}
		if len(args) < 2 {
			return nil, fmt.Errorf("%s requires a value", flag)
		}
		roles = append(roles, flag)
		args = args[2:]
	}
	return roles, nil
}

func privateOption(verb, flag string) bool {
	switch flag {
	case "--gate":
		return verb == "private-npm-project" || verb == "private-python-project" || verb == "private-go"
	case "--project-dir":
		return verb == "private-npm-project" || verb == "private-go"
	case "--tool", "--class", "--npm-userconfig", "--npm-globalconfig":
		return verb == "private-npm-project"
	}
	return false
}
