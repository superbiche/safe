package main

import (
	"fmt"
	"strings"

	"github.com/superbiche/safe/internal/dispatch"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/wrapper"
)

// safeCommands are the handlers of the dispatcher's routes.
var safeCommands = map[string]command{
	"audit":          sibling("safe-audit"),
	"audit-help":     func(h *host.Host, _ []string) int { return h.ExecSibling("safe-audit", "--help") },
	"doctor":         func(h *host.Host, args []string) int { return dispatch.Doctor(newGate(h), args) },
	"explain":        explainCommand,
	"gate":           gateCommand,
	"help":           dispatch.Help,
	"implicit":       dispatch.Run,
	"install":        func(h *host.Host, args []string) int { return dispatch.Install(newGate(h), args) },
	"ref":            dispatch.Ref,
	"release-follow": dispatch.Follow,
	"release-usage":  dispatch.ReleaseUsage,
	"report-fp":      dispatch.ReportFP,
	"run":            dispatch.Run,
	"setup":          sibling("safe-audit", "setup"),
	"status":         dispatch.Status,
	"vendor":         dispatch.Vendor,
	"version":        dispatch.Version,
}

func init() { programs["safe"] = safeProgram }

func safeProgram(h *host.Host, _ string, args []string) int {
	dispatch.SayIgnored(h)
	words := append(args[:len(args):len(args)], "", "")
	to := dispatch.Select(words[0], words[1])
	if to.Reports(words[1]) {
		dispatch.SayMissingTools(h)
	}
	return safeCommands[to.Handler](h, args[min(to.Skip, len(args)):])
}

// sibling hands a command to another program of safe.
func sibling(name string, first ...string) command {
	return func(h *host.Host, args []string) int {
		return h.ExecSibling(name, append(first[:len(first):len(first)], args...)...)
	}
}

const gateUsage = `usage: safe gate <tool> -- <args...>

Audits the install, update, and exec-style subcommands of <tool> with
safe audit, then delegates to the real <tool> on PATH. Called by the wrappers
in ~/.local/bin; not normally run by hand.

Supported tools: %s
`

// gateCommand is "safe gate <tool> [--] <the command>", the line a wrapper
// runs.
func gateCommand(h *host.Host, args []string) int {
	if len(args) == 0 || args[0] == "" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintf(h.Stdout, gateUsage, strings.Join(wrapper.Tools, " "))
		return 0
	}
	tool, args := args[0], args[1:]
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	h.MirrorStderr()
	return newGate(h).Dispatch(tool, args)
}
