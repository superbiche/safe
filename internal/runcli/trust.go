package runcli

import "strings"

// Trust commands parse in two stages. The entry point selects a verb and
// checks its leading operands. Some handlers must check the operator terminal
// before interpreting any remaining options, even malformed ones.
func trustCommand(family string, args []string) string {
	sub := "list"
	if len(args) > 0 {
		switch args[0] {
		case "", "ls":
		case "rm":
			sub = "remove"
		default:
			sub = args[0]
		}
		args = args[1:]
	}
	first := ""
	if len(args) > 0 {
		first = args[0]
	}
	switch family + ":" + sub {
	case "host-allow:list", "scripts-allow:list", "one-shot-project:list",
		"one-shot-project:add", "one-shot-project:remove",
		"host-allow:review", "host-allow:export", "host-allow:import", "host-allow:follow",
		"private-registry:export", "private-registry:follow":
	case "private-registry:list":
		if first == "--json" {
			return "list-json"
		}
	case "private-registry:add":
		if first == "" || strings.HasPrefix(first, "-") {
			return "usage"
		}
	case "host-allow:add", "host-allow:update", "host-allow:remove",
		"scripts-allow:add", "scripts-allow:remove",
		"private-registry:remove", "private-registry:forget-origin":
		if first == "" {
			return "usage"
		}
	case "host-allow:follow-signer":
		if len(args) != 2 || (first != "add" && first != "remove") {
			return "usage"
		}
	default:
		return "unknown"
	}
	return sub
}

// TrustOptions returns ordered roles, never user-supplied values. A syntax
// error discards the entire list. The shell names the original offending word.
func TrustOptions(key string, args []string) (roles []string, valid bool) {
	var file, sign, out bool
	for len(args) > 0 {
		word := args[0]
		args = args[1:]
		role := word
		switch key + ":" + word {
		case "host-allow:add:--accept-block", "host-allow:review:--json",
			"host-allow:review:--digest", "host-allow:review:--no-audit",
			"host-allow:export:--json", "host-allow:import:--dry-run",
			"host-allow:follow:--dry-run", "private-registry:follow:--dry-run":
		case "host-allow:export:--sign", "private-registry:export:--sign":
			sign = true
		case "host-allow:export:--out", "private-registry:export:--out",
			"host-allow:follow:--from", "private-registry:follow:--from":
			if len(args) == 0 || args[0] == "" {
				return nil, false
			}
			out = out || word == "--out"
			args = args[1:]
		case "host-allow:add:--ecosystem", "scripts-allow:add:--ecosystem",
			"private-registry:add:--ecosystem", "private-registry:add:--namespace",
			"private-registry:add:--owner", "private-registry:add:--origin":
			if len(args) == 0 {
				return nil, false
			}
			args = args[1:]
		default:
			switch {
			case (key == "host-allow:add" || key == "scripts-allow:add") && strings.HasPrefix(word, "--ecosystem="):
				role = "--ecosystem="
			case key == "host-allow:import" && !strings.HasPrefix(word, "-") && !file:
				role, file = "file", word != ""
			default:
				return nil, false
			}
		}
		roles = append(roles, role)
	}
	if (out && !sign) || (key == "host-allow:import" && !file) {
		return nil, false
	}
	return roles, true
}
