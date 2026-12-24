package main

import "github.com/superbiche/safe/internal/host"

// safeCommands are the ported commands of the dispatcher, except gate.
var safeCommands = map[string]command{}

// gateTools are the package managers whose gate is ported: "safe gate npm ...".
var gateTools = map[string]command{}

func init() {
	ports["safe"] = port{
		start: func(h *host.Host, _ string, args []string) int {
			if args[0] == "gate" {
				return gateTools[args[1]](h, args[2:])
			}
			return safeCommands[args[0]](h, args[1:])
		},
		covers: func(_ string, args []string) bool {
			if len(args) > 1 && args[0] == "gate" {
				return gateTools[args[1]] != nil
			}
			return len(args) > 0 && safeCommands[args[0]] != nil
		},
	}
}
