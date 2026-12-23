package main

import (
	"io"
	"strconv"

	"github.com/superbiche/safe/internal/runcli"
	"github.com/superbiche/safe/internal/runprobe"
)

func runDispatch(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 2 {
		return 2
	}
	mode, entry := args[0], args[1]
	switch mode {
	case "--decision", "--confirm":
		return runDecision(mode, entry, in, out)
	case "--spec":
		switch entry {
		case "npm", "bun", "uv", "pipx":
		default:
			return 2
		}
		fields, ok := toolFields(in)
		if !ok || len(fields) != 1 {
			return 3
		}
		spec := runcli.ParseSpec(entry, fields[0])
		return writeToolFields(out, []string{mode, entry, spec.Role, spec.Name, strconv.Itoa(len(spec.RawName))})
	case "--options":
		return runTrustOptions(entry, in, out)
	case "--target", "--info", "--trust":
	default:
		return 2
	}
	argv, ok := toolFields(in)
	if !ok {
		return 3
	}
	p := runcli.Dispatch(entry, argv)
	reply := []string{p.Kind, p.Startup, strconv.Itoa(p.Prefix), p.Action, strconv.Itoa(p.Flags)}
	// Each action has one reply shape. Reject mismatched development shells
	// before they can use an incomplete plan.
	switch p.Action {
	case "help", "missing", "version":
		if mode != "--info" {
			return 3
		}
		reply = append(reply, "info/1:"+runprobe.Version)
	case "package":
		if mode != "--target" {
			return 3
		}
		o := p.Runner
		reply = appendBits(append(reply, "runner/2"), o.Write, o.Network, o.Secrets, o.NoInstall, o.Yes, o.Proxy, o.Force, o.Explicit)
		reply = append(reply, o.Node, o.Python, strconv.Itoa(o.Separator), p.Target)
	default:
		if mode != "--trust" {
			return 3
		}
		reply = append(reply, p.Operation)
	}
	return writeToolFields(out, reply)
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
