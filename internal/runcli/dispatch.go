// Package runcli plans the runner's command line without opening its stores.
package runcli

import (
	_ "embed"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/wrapper"
)

//go:embed help.txt
var Help string

// Prefix counts wrapper words. Flags counts runner switches, including a
// leading separator, but excludes the terminal word (package, help or error).
// Operands stay in the invoking shell, including arguments after the package.
type Plan struct {
	Kind, Startup, Action string
	Prefix, Flags         int
	Operation, Target     string
	Problem               string // Local diagnostic only. Never include it in a dispatch frame.
	Audit                 AuditOptions
	Runner                RunnerOptions
}

// RunnerOptions applies only to package invocations. Separator is the
// one-based child argument to omit, or zero when no separator remains.
type RunnerOptions struct {
	Write, Network, Secrets, NoInstall bool
	Yes, Proxy, Force, Explicit        bool
	Node, Python                       string
	Separator                          int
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
		case "--manager-checks":
			p.Action, p.Startup = "manager-checks", "defer"
			return p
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
	p.Action, p.Flags = p.runner(args)
	if p.Action == "package" {
		p.Target = runnerTarget(args[p.Flags], p.Runner.NoInstall)
	}
	return p
}

// GatedTool reports a name whose own gate runs it, in place of the sandbox.
func GatedTool(name string) bool { return slices.Contains(wrapper.Tools, name) }

// Classify the original word before splitting or normalizing a package spec.
// The package parser owns scoped names, including malformed ones.
func runnerTarget(word string, noInstall bool) string {
	if !strings.HasPrefix(word, "@") && (word == "." || word == ".." || strings.Contains(word, "/")) {
		return "path"
	}
	if !noInstall && GatedTool(word) {
		return "gate"
	}
	return "package"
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

func (p *Plan) runner(args []string) (string, int) {
	var opts RunnerOptions
	for i, word := range args {
		switch word {
		case "--strict":
			opts.Write, opts.Network = false, false
		case "-w", "--write":
			opts.Write = true
		case "-n", "--network":
			opts.Network = true
		case "-s", "--allow-secrets":
			opts.Secrets = true
		case "--node22", "--node24":
			opts.Node = strings.TrimPrefix(word, "--node")
		case "--py312", "--py314":
			opts.Python = strings.TrimPrefix(word, "--py")
		case "--proxy":
			opts.Proxy = true
		case "-y", "--yes":
			opts.Yes = true
		case "--force":
			opts.Force = true
		case "-q", "--quiet", "--silent":
			continue
		case "--no-install", "--no":
			if p.Kind != "npm" && p.Kind != "bun" {
				return "unknown", i
			}
			opts.NoInstall = true
			continue
		case "--":
			if i+1 == len(args) {
				return "missing", i + 1
			}
			p.Runner = opts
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
			opts.Separator = slices.Index(args[i+1:], "--") + 1
			p.Runner = opts
			return "package", i
		}
		opts.Explicit = true
	}
	return "missing", len(args)
}
