package runcli

import (
	"regexp"
	"strings"
)

// Package describes only the name and the presence of a version. The
// original version bytes belong to the caller, even when they contain @.
type Package struct {
	Role string
	Name string
}

var (
	blockScope    = regexp.MustCompile(`^@[a-zA-Z0-9][a-zA-Z0-9._-]*/\*$`)
	npmPackage    = regexp.MustCompile(`^(@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$`)
	pythonPackage = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)
)

// BlockName accepts whole names only. The block writer tries npm first,
// which also covers every Python name it accepts. Scope wildcards are a
// separate grammar and historically do not use the package length limit.
func BlockName(word string) string {
	word = strings.Trim(word, " \t\r\n\v\f")
	if blockScope.MatchString(word) {
		return strings.ToLower(word)
	}
	if p := ParsePackage("npm", word); p.Role == "bare" {
		return p.Name
	}
	return ""
}

// ParsePackage uses the runner grammar, which differs from the project
// lockfile grammar. Split before trimming, and case-fold ASCII only.
func ParsePackage(kind, word string) Package {
	start := 0
	if strings.HasPrefix(word, "@") {
		slash := strings.IndexByte(word, '/')
		if slash < 2 {
			return Package{Role: "invalid-spec"}
		}
		start = slash + 1
	}
	part, version, explicit := strings.Cut(word[start:], "@")
	if part == "" || (explicit && version == "") {
		return Package{Role: "invalid-spec"}
	}
	name := strings.Trim(word[:start+len(part)], " \t\r\n\v\f")
	if len(name) > 214 {
		return Package{Role: "invalid-name"}
	}
	switch kind {
	case "npm", "bun":
		// Do not turn Unicode lookalikes into ASCII identifiers.
		for i := 0; i < len(name); i++ {
			if name[i] >= 128 {
				return Package{Role: "invalid-name"}
			}
		}
		name = strings.ToLower(name)
		if !npmPackage.MatchString(name) {
			return Package{Role: "invalid-name"}
		}
	case "uv", "pipx":
		if !pythonPackage.MatchString(name) {
			return Package{Role: "invalid-name"}
		}
	default:
		return Package{Role: "invalid-name"}
	}
	if explicit {
		return Package{"explicit", name}
	}
	return Package{"bare", name}
}

type InstallPlan struct {
	Scripts, Strict, Write, Network, Secrets, Proxy bool
	Packages                                        []Package
}

// ParseInstall recognizes switches anywhere in the list. Proxy records
// the request even without networking so the launcher can warn once.
func ParseInstall(words []string) InstallPlan {
	p, _ := InstallOperands(words)
	return p
}

// InstallOperands keeps the original operands in lockstep with the plan.
// The dispatch protocol returns names only. Version bytes never pass
// through a shell command string in the native launcher.
func InstallOperands(words []string) (InstallPlan, []string) {
	p := InstallPlan{Strict: true}
	var operands []string
	for _, word := range words {
		switch word {
		case "--allow-scripts":
			p.Scripts = true
		case "--strict":
			p.Strict, p.Write, p.Network = true, false, false
		case "-w", "--write":
			p.Write, p.Strict = true, false
		case "-n", "--network":
			p.Network, p.Strict = true, false
		case "-s", "--allow-secrets":
			p.Secrets = true
		case "--proxy":
			p.Proxy = true
		default:
			operands = append(operands, word)
			p.Packages = append(p.Packages, ParsePackage("npm", word))
		}
	}
	return p, operands
}
