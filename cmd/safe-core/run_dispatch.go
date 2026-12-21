package main

import (
	"io"
	"strconv"

	"github.com/superbiche/safe/internal/runcli"
)

func runDispatch(args []string, in io.Reader, out io.Writer) int {
	if len(args) == 2 {
		switch args[0] {
		case "--decision", "--confirm":
			return runDecision(args[0], args[1], in, out)
		case "--spec", "--package", "--install", "--sandbox":
			return runSandboxPlan(args[0], args[1], in, out)
		}
	}
	if len(args) == 2 && args[0] == "--options" {
		return runTrustOptions(args[1], in, out)
	}
	// Older shells require an empty body on every non-help response.
	commands := len(args) == 2 && args[0] == "--commands"
	target := len(args) == 2 && args[0] == "--target"
	invocation := target || len(args) == 2 && args[0] == "--invocation"
	trust := invocation || len(args) == 2 && args[0] == "--trust"
	if len(args) != 1 && !commands && !trust {
		return 2
	}
	argv, ok := toolFields(in)
	if !ok {
		return 3
	}
	p := runcli.Dispatch(args[len(args)-1], argv)
	body := ""
	if p.Action == "help" || p.Action == "missing" {
		body = runcli.Help
	} else if trust {
		body = p.Operation
	} else if commands {
		// The first management protocol did not carry trust subcommands.
		switch p.Action {
		case "block", "audit", "status", "link", "unlink":
			body = p.Operation
		}
	}
	reply := []string{p.Kind, p.Startup, strconv.Itoa(p.Prefix), p.Action, strconv.Itoa(p.Flags)}
	if invocation && p.Action == "package" {
		o := p.Runner
		version := "runner/1"
		if target {
			version = "runner/2"
		}
		reply = appendBits(append(reply, version), o.Write, o.Network, o.Secrets, o.NoInstall,
			o.Yes, o.Proxy, o.Force, o.Explicit)
		reply = append(reply, o.Node, o.Python, strconv.Itoa(o.Separator))
		if target {
			reply = append(reply, p.Target)
		}
		return writeToolFields(out, reply)
	}
	return writeToolFields(out, append(reply, body))
}

func appendBits(fields []string, flags ...bool) []string {
	for _, on := range flags {
		if on {
			fields = append(fields, "1")
		} else {
			fields = append(fields, "0")
		}
	}
	return fields
}

func trustOptionKey(key string) bool {
	switch key {
	case "host-allow:add", "host-allow:update", "host-allow:review", "host-allow:export",
		"host-allow:import", "host-allow:follow", "scripts-allow:add",
		"private-registry:add", "private-registry:export", "private-registry:follow":
		return true
	}
	return false
}

func runTrustOptions(key string, in io.Reader, out io.Writer) int {
	if !trustOptionKey(key) {
		return 2
	}
	argv, ok := toolFields(in)
	if !ok {
		return 3
	}
	roles, valid := runcli.TrustOptions(key, argv)
	if !valid {
		return writeToolFields(out, []string{key, "invalid"})
	}
	return writeToolFields(out, append([]string{key, "ok"}, roles...))
}
