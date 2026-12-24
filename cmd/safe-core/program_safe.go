package main

import (
	"strings"

	"github.com/superbiche/safe/internal/dispatch"
	"github.com/superbiche/safe/internal/host"
)

// safeCommands are the handlers of the dispatcher's routes, except gate. A
// route with none is not ported.
var safeCommands = map[string]command{
	"audit":          sibling("safe-audit"),
	"audit-help":     func(h *host.Host, _ []string) int { return h.ExecSibling("safe-audit", "--help") },
	"doctor":         dispatch.Doctor,
	"explain":        explainCommand,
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

// gateTools are the package managers whose gate is ported: "safe gate npm ...".
var gateTools = map[string]command{}

func init() {
	ports["safe"] = port{start: safeProgram, covers: func(_ string, args []string) bool { return safeHandler(args) != nil }}
}

func safeProgram(h *host.Host, _ string, args []string) int {
	dispatch.SayIgnored(h)
	if route(args).Reports() {
		dispatch.SayMissingTools(h)
	}
	return safeHandler(args)(h)
}

func route(args []string) dispatch.Route {
	words := append(args[:len(args):len(args)], "", "")
	return dispatch.Select("safe", words[0], words[1])
}

// safeHandler is the command a line selects, with its arguments.
func safeHandler(args []string) func(h *host.Host) int {
	to := route(args)
	rest := args[min(to.Skip, len(args)):]
	run := safeCommands[to.Handler]
	if to.Handler == "doctor" && len(rest) > 0 && strings.HasSuffix(rest[0], "-probe") {
		// The two readings of the gate that doctor starts are not ported.
		return nil
	}
	if to.Handler == "install" && !dispatch.InstallPorted(rest, newGate(nil).Tools) {
		return nil
	}
	if to.Handler == "gate" && len(rest) > 0 {
		run, rest = gateTools[rest[0]], rest[1:]
	}
	if run == nil {
		return nil
	}
	return func(h *host.Host) int { return run(h, rest) }
}

// sibling hands a command to another program of safe.
func sibling(name string, first ...string) command {
	return func(h *host.Host, args []string) int {
		return h.ExecSibling(name, append(first[:len(first):len(first)], args...)...)
	}
}

func explainCommand(h *host.Host, args []string) int {
	code := explain(args, h.Stdin, h.Stdout)
	if code == 2 {
		h.Errorf("usage: safe explain [--json]")
	}
	return code
}
