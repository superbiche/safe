// safe-core is every program of safe in one static binary, and the few
// commands an operator, the installer or a live suite starts by themselves.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/auditremote"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/lane/uv"
	"github.com/superbiche/safe/internal/setup"
	"github.com/superbiche/safe/internal/treescan"
)

var version = "dev"

func main() {
	if code, ours := uv.Still(os.Args); ours {
		os.Exit(code)
	}
	if len(os.Args) == 2 && os.Args[1] == host.MirrorCommand {
		os.Exit(host.Mirror())
	}
	if len(os.Args) > 1 && os.Args[1] == lane.ScanCommand {
		os.Exit(runProgram("safe", func(h *host.Host, _ string, args []string) int { return lane.ScanProject(h, args[1:]) }, os.Args))
	}
	if name, start := programFor(os.Args); start != nil {
		os.Exit(runProgram(name, start, os.Args))
	}
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

type coreCommand func(args []string, stdin io.Reader, stdout, stderr io.Writer) int

// commands are the commands of safe-core. No program of safe starts one: the
// project-* and npm-reading commands put the lane's own reading beside the real
// npm in the live suites, the others are the operator's and the installer's.
var commands = map[string]coreCommand{
	"--version": func(_ []string, _ io.Reader, stdout, _ io.Writer) int {
		fmt.Fprintln(stdout, version)
		return 0
	},
	auditremote.AgentCommand: func([]string, io.Reader, io.Writer, io.Writer) int { return treescan.Agent(version) },
	"self-install":           func(args []string, _ io.Reader, _, _ io.Writer) int { return setup.Install(release(), args) },
	"self-uninstall":         func(args []string, _ io.Reader, _, _ io.Writer) int { return setup.Uninstall(release(), args) },
	"ci-delta":               reads(ciDelta),
	"install-sync":           reads(installSync),
	"lane-redact":            laneRedact,
	"npm-reading":            npmReading,
	"one-shot-store":         oneShotStore,
	"project-admit":          projectAdmit,
	"project-bind":           reads(projectBind),
	"project-lockfile-admit": reads(projectLockfileAdmit),
	"project-report":         reads(projectReport),
	"project-scripts":        reads(projectScripts),
	"project-tree":           reads(projectTree),
	"project-workspaces":     reads(projectWorkspaces),
	"repeated-members":       repeatedMembers,
	"roots":                  reads(rootsCommand),
}

// reads is a command that asks nothing of stdin.
func reads(run func(args []string, stdout, stderr io.Writer) int) coreCommand {
	return func(args []string, _ io.Reader, stdout, stderr io.Writer) int { return run(args, stdout, stderr) }
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		if start := commands[args[0]]; start != nil {
			return start(args[1:], stdin, stdout, stderr)
		}
	}
	fmt.Fprintln(stderr, "safe-core: usage: safe-core <command> [<arg>...]; the commands are "+strings.Join(slices.Sorted(maps.Keys(commands)), ", "))
	return 2
}

func printJSON(stdout io.Writer, name string, stderr io.Writer, document any) int {
	encoder := json.NewEncoder(stdout)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(document); err != nil {
		fmt.Fprintf(stderr, "safe-core: %s: write JSON: %v\n", name, err)
		return 3
	}
	return 0
}
