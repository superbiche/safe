// Package runcli plans the runner's command line without opening its stores.
package runcli

import (
	_ "embed"
	"strings"
)

//go:embed help.txt
var Help string

// Prefix counts wrapper words. Flags counts runner switches, including a
// leading separator, but excludes the terminal word (package, help or error).
// Operands stay in the invoking shell, including arguments after the package.
type Plan struct {
	Kind, Startup, Action string
	Prefix, Flags         int
	Operation             string
	Audit                 AuditOptions
}

func kind(name string) string {
	switch {
	case strings.Contains(name, "pipx"):
		return "pipx"
	case strings.Contains(name, "bunx"):
		return "bun"
	case strings.Contains(name, "uvx"):
		return "uv"
	default:
		return "npm"
	}
}

func Dispatch(name string, args []string) Plan {
	p := Plan{Startup: "init"}
	for len(args) > 0 {
		switch args[0] {
		case "--no-init":
			p.Startup = "skip"
		case "--runner-name":
			// A dangling option consumes only itself. Only the first
			// recognized name may turn the direct entry into a shim.
			if len(args) > 1 {
				args = args[1:]
				p.Prefix++
				switch args[0] {
				case "npx", "bunx", "uvx":
					if name == "safe-run" {
						name = args[0]
					}
				}
			}
		default:
			return p.route(name, args)
		}
		args = args[1:]
		p.Prefix++
	}
	return p.route(name, args)
}

func (p Plan) route(name string, args []string) Plan {
	p.Kind = kind(name)
	if name == "safe-run" {
		if len(args) == 0 {
			p.Action = "help"
			return p
		}
		switch args[0] {
		case "host-allow", "private-registry", "scripts-allow", "one-shot-project", "block", "audit", "status", "link", "unlink", "install":
			p.Action = args[0]
			p.Operation = p.management(args[1:])
			if p.Startup == "init" && deferred(args) {
				p.Startup = "defer"
			}
			return p
		case "help", "version":
			p.Action = args[0]
			return p
		}
	}
	p.Action, p.Flags = runner(p.Kind, args)
	return p
}

// These handlers own initialization after their own read-only or terminal checks.
func deferred(args []string) bool {
	switch args[0] {
	case "private-registry", "one-shot-project":
		return true
	case "host-allow":
		if len(args) > 1 {
			switch args[1] {
			case "review", "export", "import", "follow", "follow-signer":
				return true
			}
		}
	}
	return false
}

func runner(kind string, args []string) (string, int) {
	for i, word := range args {
		switch word {
		case "--strict", "-w", "--write", "-n", "--network", "-s", "--allow-secrets",
			"--node22", "--node24", "--py312", "--py314", "--proxy", "-y", "--yes", "--force",
			"-q", "--quiet", "--silent":
		case "--no-install", "--no":
			if kind != "npm" && kind != "bun" {
				return "unknown", i
			}
		case "--":
			if i+1 == len(args) {
				return "missing", i + 1
			}
			return "package", i + 1
		case "-h", "--help":
			return "help", i
		case "-v", "--version":
			return "version", i
		case "-c", "--workspaces", "--include-workspace-root":
			return "unsupported", i
		default:
			flag, _, _ := strings.Cut(word, "=")
			switch flag {
			case "--package", "-p", "--call", "--workspace":
				return "unsupported", i
			}
			if strings.HasPrefix(word, "-") {
				return "unknown", i
			}
			return "package", i
		}
	}
	return "missing", len(args)
}
