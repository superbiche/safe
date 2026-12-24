package dispatch

import (
	_ "embed"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/reuse"
)

// installLine is a line of "safe install", read before anything is started.
type installLine struct {
	sandbox, host, project, reuse bool
	global, yes, trust, help      bool
	manager, from                 string
	rest                          []string // packages, and the flags of the package manager
}

var installManagers = []string{"npm", "pnpm", "yarn", "bun", "composer"}

func readInstall(args []string) (line installLine, err error) {
	line.manager = "npm"
	manager := func(name string) {
		line.manager, line.host = name, true
		if !slices.Contains(installManagers, name) && err == nil {
			err = fmt.Errorf("unsupported install manager: %s", name)
		}
	}
	for i := 0; i < len(args) && err == nil; i++ {
		arg := args[i]
		name, value, joined := strings.Cut(arg, "=")
		// The value of an option that takes one: joined to it, or the next word.
		take := func() bool {
			if !joined && i+1 < len(args) {
				i++
				value, joined = args[i], true
			}
			return joined
		}
		switch {
		case name == "--manager" || name == "--tool":
			if !take() {
				return line, fmt.Errorf("%s requires a value", name)
			}
			manager(value)
		case name == "--reuse-from":
			if take(); value == "" {
				return line, fmt.Errorf("--reuse-from requires a directory")
			}
			line.reuse, line.from = true, value
		case arg == "--npm", arg == "--pnpm", arg == "--yarn", arg == "--bun", arg == "--composer":
			manager(arg[2:])
		case arg == "--host":
			line.host = true
		case arg == "-g" || arg == "--global":
			line.global, line.host = true, true
		case arg == "--trust-host":
			line.trust, line.host = true, true
		case arg == "--sandbox":
			line.sandbox = true
		case arg == "--project":
			line.project = true
		case arg == "--reuse":
			line.reuse = true
		case arg == "--yes" || arg == "-y":
			line.yes = true
		case arg == "--help" || arg == "-h":
			line.help = true
			return line, nil
		case slices.Contains(sandboxFlags, arg):
			line.sandbox = true
			line.rest = append(line.rest, arg)
		default:
			line.rest = append(line.rest, arg)
		}
	}
	return line, err
}

// sandboxFlags are options of "safe run install", which only make sense there.
var sandboxFlags = []string{"--allow-scripts", "--strict", "-w", "--write", "-n", "--network", "-s", "--allow-secrets", "--proxy"}

// InstallPorted reports whether this program runs an install line itself: an
// install on the host goes through the gate of its package manager.
func InstallPorted(args []string, tools map[string]gate.Tool) bool {
	line, err := readInstall(args)
	return err != nil || line.help || line.reuse || line.project || !line.host || tools[line.manager] != nil
}

//go:embed install.txt
var installUsage string

// Install is "safe install". Without an option that says where, a package goes
// to the sandbox, and a project without one is audited.
func Install(g *gate.Gate, args []string) int {
	h := g.Host
	line, err := readInstall(args)
	switch {
	case err != nil:
		return fail(h, "%v", err)
	case line.help:
		io.WriteString(h.Stdout, installUsage)
		return 0
	case line.reuse:
		return line.runReuse(h)
	case line.project && line.sandbox:
		return fail(h, "--project cannot be used with --sandbox")
	case line.project && line.host:
		return fail(h, "--project audits this project and installs nothing; it cannot be combined with -g/--host/--manager/--trust-host")
	case line.project && len(line.rest) > 0:
		return fail(h, "--project takes no package arguments (got: %s); drop --project to install them", printable(strings.Join(line.rest, " ")))
	case line.project, !line.sandbox && !line.host && len(line.rest) == 0 && len(manifestsHere()) > 0:
		return auditProject(g, line.yes)
	case line.sandbox && line.trust:
		return fail(h, "--trust-host cannot be used with --sandbox")
	case line.host:
		return line.onHost(g)
	}
	return Run(h, append([]string{"install"}, line.rest...))
}

// runReuse takes no package and no option of an install: nothing the caller
// asked to install can be dropped without a word.
func (line installLine) runReuse(h *host.Host) int {
	h.MirrorStderr()
	defer h.FinishMirror()
	if line.sandbox || line.host || line.project {
		return fail(h, "--reuse copies an installed tree and installs no package; it cannot be combined with --project/--sandbox/-g/--host/--manager/--trust-host")
	}
	dry := false
	for _, arg := range line.rest {
		if arg != "--dry-run" {
			return fail(h, "--reuse takes no package arguments (got: %s); drop --reuse to install them", printable(arg))
		}
		dry = true
	}
	return reuse.Run(h, line.from, dry)
}
