package main

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runcli"
)

// runRefuse reports an already denied invocation. It never consults policy
// again, prompts, or launches anything. Only the kind and reason travel on
// argv. The context and the operands for that reason come from a private pipe.
func runRefuse(args []string, in io.Reader, out, stderr io.Writer) int {
	if len(args) != 2 || runnerLabel(args[0]) == "" {
		return 2
	}
	fields, ok := toolFields(in)
	if !ok || len(fields) == 0 || (fields[0] != "interactive" && fields[0] != "non-tty") {
		return 3
	}
	var code int
	if key, ok := strings.CutPrefix(args[1], "operator:"); ok {
		if !reportOperatorRefusal(stderr, args[0], key, fields[1:]) {
			return 3
		}
		code = 102
	} else if strings.HasPrefix(args[1], "syntax-") {
		problem := syntaxProblem(args[0], args[1], fields[1:])
		if problem == "" {
			return 3
		}
		if _, err := fmt.Fprintln(stderr, runError+problem); err != nil {
			return 3
		}
		code = 1
	} else {
		r, err := loadRoots()
		if err != nil {
			return 3
		}
		code = reportRefusal(r, args[0], args[1], fields[0], fields[1:], stderr)
		if code == 0 {
			return 3
		}
	}
	return writeToolFields(out, []string{"run-refusal/1", args[0], args[1], strconv.Itoa(code)})
}

// Reparse only the stage that failed. In particular, a missing leading
// operand must never cause us to interpret later trust options.
func syntaxProblem(kind, reason string, words []string) string {
	if key, ok := strings.CutPrefix(reason, "syntax-options:"); ok {
		if kind != "npm" || !trustOptionKey(key) || len(words) == 0 || words[0] != key {
			return ""
		}
		_, problem := runcli.ParseTrustOptions(key, words[1:])
		return problem
	}
	p := runcli.Dispatch("safe-run", words)
	if p.Prefix != 0 || p.Kind != kind || "syntax-"+p.Action != reason {
		return ""
	}
	switch p.Operation {
	case "invalid", "usage", "unknown":
		return p.Problem
	}
	return ""
}

func reportRefusal(r roots.Roots, kind, reason, context string, f []string, stderr io.Writer) int {
	label := runnerLabel(kind)
	dir := r.Config + "/run/"
	say := func(line string) { fmt.Fprintln(stderr, runError+line) }
	contract := func() { say("  agent contract: safe explain") }
	// Preserve the refusal status even if logging fails. launchAudit
	// diagnoses a failed append, which must never be attempted twice.
	log := func(spec, tier, decision, extra string) {
		launchAudit(r, stderr, label, spec, tier, context, decision, extra)
	}
	// Validate the full request before emitting a diagnostic or opening a log.
	var word, spec string
	switch reason {
	case "cwd-error", "host-error", "known-error", "changed":
		if len(f) != 0 {
			return 0
		}
	case "path", "unsupported", "flag", "block-error", "invalid-spec":
		if len(f) != 1 {
			return 0
		}
		word = f[0]
	case "blocked", "no-install":
		if len(f) != 2 || f[1] == "" {
			return 0
		}
		spec = f[0] + "@" + f[1]
	case "mismatch", "unknown", "invalid-name":
		if len(f) != 3 || f[1] == "" || f[2] == "" {
			return 0
		}
		spec = f[0] + "@" + f[1]
	default:
		return 0
	}

	switch reason {
	case "cwd-error":
		say("BLOCKED: cannot locate the project directory; change to a readable directory and retry")
	case "host-error":
		say("BLOCKED: cannot verify an exact npm host pin in " + dir + "host-allow.json; check the store and the package ecosystem, then retry")
	case "known-error":
		say("BLOCKED — cannot use sandbox-known; check " + dir + "sandbox-known.json and retry with matching safe-run and safe-core; details: safe explain")
	case "changed":
		say("BLOCKED: package execution decision changed; check the blocklist, local binary and host pin, then retry")
	case "invalid-spec":
		if strings.HasPrefix(word, "@") {
			say("invalid scoped package spec: " + word)
		} else {
			say("invalid package spec: " + word)
		}
		return 1
	case "path":
		log("command-path:"+word, "REJECTED", "UNSUPPORTED_COMMAND_PATH", "")
		say("BLOCKED: command paths are unsupported; invoke the tool plainly (the shim carries the gate) or use safe run <name>")
	case "unsupported":
		say("BLOCKED: npx flag '" + word + "' is not supported through safe run")
		say("  it changes what would execute; the shim cannot honor it safely")
		say("  to run: use the wrapped npm exec, or: safe run <pkg>[@<version>] [-- args...]")
		contract()
		log("unknown@unknown", "REJECTED", "UNSUPPORTED_RUNNER_FLAG", "flag="+word)
	case "flag":
		say("BLOCKED: unrecognized flag '" + word + "' before the package name")
		say("  safe run replaces npx/bunx/uvx; runner-native flags are not forwarded")
		say("  accepted: --no-install/--no (npx/bunx, local bin only), -q/--quiet/--silent (dropped)")
		say("  to run: safe run <pkg>[@<version>] [-- args...]")
		contract()
		log("unknown@unknown", "REJECTED", "UNRECOGNIZED_FLAG", "flag="+word)
	case "block-error":
		path := dir + "blocked.json"
		say("BLOCKED: cannot read the blocklist at " + path + " (unreadable or malformed) — repair it or reinstall safe; this is audit-infrastructure breakage, not a package verdict")
		launchAudit(r, stderr, "blocklist", word, "BLOCKED", context, "BLOCKLIST_UNREADABLE", "path="+path)
	case "invalid-name":
		say("BLOCKED: invalid package name (path traversal, encoded chars, or invalid charset)")
		contract()
		log(spec, "REJECTED", "INVALID_PACKAGE_NAME", f[2])
		return 103
	case "blocked":
		say("BLOCKED: " + spec + " — operator blocklist")
		contract()
		log(spec, "BLOCKED", "REFUSED", "reason=operator blocklist")
	case "no-install":
		say("BLOCKED: " + spec + " — --no-install requested but node_modules/.bin/" + f[0] + " exists neither here nor in a parent directory")
		say("  modern npx would fetch from the registry despite --no-install; safe run refuses instead")
		say("  to run: install the package in this project first (the install is wrapped), or drop --no-install")
		contract()
		log(spec, "BLOCKED", "NO_INSTALL_NOT_LOCAL", "")
	case "mismatch":
		say("BLOCKED: " + spec + " — host-allow pinned to " + f[0] + "@" + f[2])
		say("  to update: safe run host-allow update " + spec)
		contract()
		log(spec, "BLOCKED", "VERSION_MISMATCH", "pinned="+f[2])
		return 101
	case "unknown":
		say("BLOCKED: " + spec + " is unknown and invocation is non-interactive")
		say("  to allow: ask the operator to run interactively first, or: safe run host-allow add " + f[0] + "@<version>")
		contract()
		log(spec, "UNKNOWN", "BLOCKED", f[2])
		return 102
	default:
		return 0
	}
	return 100
}
