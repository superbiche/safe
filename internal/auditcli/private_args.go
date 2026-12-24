package auditcli

import "fmt"

// ParsePrivateArgs returns only the option names and the separator, if
// present. The caller keeps all operands and the opaque tail after --.
func ParsePrivateArgs(verb string, args []string) ([]string, error) {
	return parsePairs(verb, args, true, privateOption)
}

// ParseRecordArgs has no positional arguments or separator.
func ParseRecordArgs(verb string, args []string) ([]string, error) {
	return parsePairs(verb, args, false, func(_ string, flag string) bool {
		return flag == "--result" || flag == "--verdict" || flag == "--source-id"
	})
}

func parsePairs(verb string, args []string, separator bool, allowed func(string, string) bool) ([]string, error) {
	var roles []string
	for len(args) > 0 {
		flag := args[0]
		if separator && flag == "--" {
			return append(roles, flag), nil
		}
		if !allowed(verb, flag) {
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

// BindPairs gives the value of each option of a command that ParsePrivateArgs
// or ParseRecordArgs reads, and the words after "--".
func BindPairs(verb string, args []string) (values map[string]string, tail []string, err error) {
	parse := ParsePrivateArgs
	if verb == "record-installed" {
		parse = ParseRecordArgs
	}
	roles, err := parse(verb, args)
	if err != nil {
		return nil, nil, err
	}
	values = map[string]string{}
	for _, role := range roles {
		if role == "--" {
			return values, args[1:], nil
		}
		values[role], args = args[1], args[2:]
	}
	return values, nil, nil
}
