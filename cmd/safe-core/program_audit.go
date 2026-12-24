package main

import "github.com/superbiche/safe/internal/host"

// A command is one word of a program: it gets the words after its own.
type command func(h *host.Host, args []string) int

// auditCommands are the ported commands of safe-audit. Each file that ports
// some of them adds its own from an init function.
var auditCommands = map[string]command{}

func init() {
	ports["safe-audit"] = port{
		start: func(h *host.Host, _ string, args []string) int { return auditCommands[args[0]](h, args[1:]) },
		covers: func(_ string, args []string) bool {
			return len(args) > 0 && auditCommands[args[0]] != nil
		},
	}
}
