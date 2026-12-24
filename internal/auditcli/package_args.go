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
	case "--json", "--evidence-only", "--batch", "--find-links-selected", "--python-isolated", "--uv-config-file-selected":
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

// PackageArgs are the words of one package command, with their values.
type PackageArgs struct {
	Spec, Ecosystem, Installer             string
	Registry                               []string
	UserConfig, GlobalConfig, ProjectDir   string
	Op, Gate, DistTag, Progress            string
	JSON, EvidenceOnly, Batch              bool
	FindLinks, PythonIsolated, UVConfigSet bool
}

// BindPackageArgs reads the words of a package command. The last of two equal
// options wins.
func BindPackageArgs(command string, args []string) (PackageArgs, error) {
	p := PackageArgs{Op: "install"}
	roles, err := ParsePackageArgs(command, args)
	if err != nil {
		return p, err
	}
	for _, role := range roles {
		value := args[0]
		args = args[1:]
		if takesValue, _ := packageOption(role, false); takesValue {
			value, args = args[0], args[1:]
		}
		// A path that starts with a dash would be an option of what reads it.
		path := value
		if strings.HasPrefix(path, "-") {
			path = "./" + path
		}
		switch role {
		case "spec":
			p.Spec = value
		case "--ecosystem":
			p.Ecosystem = value
		case "--installer":
			p.Installer = value
		case "--registry":
			p.Registry = strings.Fields(value)
		case "--npm-userconfig":
			p.UserConfig = path
		case "--npm-globalconfig":
			p.GlobalConfig = path
		case "--project-dir":
			p.ProjectDir = path
		case "--op":
			p.Op = value
		case "--gate":
			p.Gate = value
		case "--dist-tag":
			p.DistTag = value
		case "--evidence-progress":
			p.Progress = value
		case "--json":
			p.JSON = true
		case "--evidence-only":
			p.EvidenceOnly = true
		case "--batch":
			p.Batch = true
		case "--find-links-selected":
			p.FindLinks = true
		case "--python-isolated":
			p.PythonIsolated = true
		case "--uv-config-file-selected":
			p.UVConfigSet = true
		}
	}
	return p, nil
}
