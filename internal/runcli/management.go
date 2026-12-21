package runcli

import "strconv"

// management describes the operation in the dispatch frame. Never send
// operands back to the shell. In particular, an import source can be a URL.
// "invalid" requests a usage diagnostic at the usual point after startup.
// An empty result leaves the command to its own parser.
func (p *Plan) management(args []string) string {
	switch p.Action {
	case "host-allow", "private-registry", "scripts-allow", "one-shot-project":
		return trustCommand(p.Action, args)
	case "block":
		return p.block(args)
	case "audit":
		return p.audit(args)
	case "link":
		for _, word := range args {
			if word != "--force" {
				return p.invalid("unknown flag: " + word)
			}
		}
		if len(args) > 0 {
			return "link-force"
		}
		return "link"
	case "status", "unlink":
		// Historically these consume no arguments and ignore the tail.
		return p.Action
	}
	return ""
}

func (p *Plan) invalid(problem string) string {
	p.Problem = problem
	return "invalid"
}

func (p *Plan) block(args []string) string {
	if len(args) == 0 {
		return "block-list"
	}
	switch args[0] {
	case "", "ls", "list":
		return "block-list"
	case "add":
		if len(args) < 2 || args[1] == "" {
			return p.invalid("usage: safe run block add <pkg>")
		}
		if len(args) > 2 {
			return p.invalid("unknown flag: " + args[2])
		}
		return "block-add"
	case "rm", "remove":
		if len(args) < 2 || args[1] == "" {
			return p.invalid("usage: safe run block remove <pkg>")
		}
		return "block-remove"
	case "import":
		if len(args) < 2 || args[1] == "" {
			return p.invalid("usage: safe run block import <url-or-file>")
		}
		return "block-import"
	default:
		return p.invalid("unknown block subcommand: " + args[0])
	}
}

// AuditOptions keeps the selected values in-process. The dispatcher frame
// still contains only the filter and the one-based argument position.
type AuditOptions struct {
	Blocked bool
	Since   string
}

func (p *Plan) audit(args []string) string {
	filter, since := "all", 0
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--blocked":
			filter = "blocked"
			p.Audit.Blocked = true
		case "--since":
			i++
			if i == len(args) {
				return p.invalid("--since requires a value")
			}
			since = i + 1
			p.Audit.Since = args[i]
		default:
			return p.invalid("unknown flag: " + args[i])
		}
	}
	return "audit:" + filter + ":" + strconv.Itoa(since)
}
