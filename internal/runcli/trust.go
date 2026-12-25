package runcli

import "strings"

// Trust commands parse in two stages. The entry point selects a verb and
// checks its leading operands. Some handlers must check the operator terminal
// before interpreting any remaining options, even malformed ones.
func (p *Plan) trustCommand(args []string) string {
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
	key := p.Action + ":" + sub
	switch key {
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
			return p.trustUsage(key)
		}
	case "host-allow:add", "host-allow:update", "host-allow:remove",
		"scripts-allow:add", "scripts-allow:remove",
		"private-registry:remove", "private-registry:forget-origin":
		if first == "" {
			return p.trustUsage(key)
		}
	case "host-allow:follow-signer":
		if len(args) != 2 || (first != "add" && first != "remove") {
			return p.trustUsage(key)
		}
	default:
		p.Problem = "unknown " + p.Action + " subcommand: " + sub
		if p.Action == "private-registry" {
			p.Problem += " (add|remove|list|export|follow|forget-origin)"
		}
		return "unknown"
	}
	return sub
}

func (p *Plan) trustUsage(key string) string {
	switch key {
	case "host-allow:add":
		p.Problem = "usage: safe run host-allow add <pkg>@<version> [--ecosystem <eco>] [--accept-block]"
	case "host-allow:follow-signer":
		p.Problem = "usage: safe run host-allow follow-signer add|remove <primary-key-fingerprint>"
	case "host-allow:remove":
		p.Problem = "usage: safe run host-allow remove <pkg>"
	case "host-allow:update":
		p.Problem = "usage: safe run host-allow update <pkg>@<new-version>"
	case "private-registry:add":
		p.Problem = "usage: safe run private-registry add <id> --ecosystem npm|go|python|composer --origin <https-url> --namespace <ns> [--namespace <ns>]... [--owner <owner>]"
	case "private-registry:forget-origin":
		p.Problem = "usage: safe run private-registry forget-origin <host>"
	case "private-registry:remove":
		p.Problem = "usage: safe run private-registry remove <id>"
	case "scripts-allow:add":
		p.Problem = "usage: safe run scripts-allow add <pkg>@<x.y.z>"
	case "scripts-allow:remove":
		p.Problem = "usage: safe run scripts-allow remove <pkg>"
	}
	return "usage"
}

// TrustOptions returns ordered roles, never user-supplied values. A syntax
// error discards the entire list. Only the diagnostic path reports its text.
func TrustOptions(key string, args []string) ([]string, bool) {
	roles, problem := ParseTrustOptions(key, args)
	return roles, problem == ""
}

const importUsage = "usage: safe run host-allow import <file> [--dry-run]"

func unknownTrustFlag(key, word string) string {
	message := "unknown flag: " + word
	switch key {
	case "host-allow:review":
		return "unknown host-allow review flag: " + word
	case "host-allow:import":
		return message + " (" + importUsage + ")"
	case "host-allow:export":
		return message + " (usage: safe run host-allow export [--json] [--sign [--out <dir>]])"
	case "private-registry:export":
		return message + " (usage: safe run private-registry export [--sign [--out <dir>]])"
	case "host-allow:follow", "private-registry:follow":
		return message + " (usage: safe run " + strings.TrimSuffix(key, ":follow") + " follow [--dry-run] [--from <dir>])"
	}
	return message
}

// ParseTrustOptions keeps the first error local to the caller. Its text can
// contain an offending word and must never be serialized in a dispatch plan.
func ParseTrustOptions(key string, args []string) (roles []string, problem string) {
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
				return nil, word + " requires a directory"
			}
			out = out || word == "--out"
			args = args[1:]
		case "host-allow:add:--ecosystem", "scripts-allow:add:--ecosystem",
			"private-registry:add:--ecosystem", "private-registry:add:--namespace",
			"private-registry:add:--owner", "private-registry:add:--origin":
			if len(args) == 0 {
				return nil, word + " requires a value"
			}
			args = args[1:]
		default:
			switch {
			case (key == "host-allow:add" || key == "scripts-allow:add") && strings.HasPrefix(word, "--ecosystem="):
				role = "--ecosystem="
			case key == "host-allow:import" && !strings.HasPrefix(word, "-"):
				if file {
					return nil, importUsage
				}
				role, file = "file", word != ""
			default:
				return nil, unknownTrustFlag(key, word)
			}
		}
		roles = append(roles, role)
	}
	if out && !sign {
		return nil, "--out requires --sign"
	}
	if key == "host-allow:import" && !file {
		return nil, importUsage
	}
	return roles, ""
}
