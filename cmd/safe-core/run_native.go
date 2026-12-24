package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runcli"
	"github.com/superbiche/safe/internal/runconfig"
	"github.com/superbiche/safe/internal/runhistory"
	"github.com/superbiche/safe/internal/runprobe"
)

const runUsage = `usage: safe-core run [--no-init] {host-allow|scripts-allow|block|one-shot-project} [list|ls]
       safe-core run [--no-init] scripts-allow add <pkg>@<version> [--ecosystem npm]
       safe-core run [--no-init] scripts-allow {remove|rm} <pkg>
       safe-core run [--no-init] one-shot-project {add|remove|rm} [<dir>...]
       safe-core run [--no-init] block {add|remove|rm} <pkg>
       safe-core run [--no-init] block import <url-or-file>
       safe-core run [--no-init] host-allow add <pkg>@<version> [--ecosystem <name>] [--accept-block]
       safe-core run [--no-init] host-allow update <pkg>@<version>
       safe-core run [--no-init] host-allow {remove|rm} <pkg>
       safe-core run [--no-init] host-allow export [--json] [--sign [--out <dir>]]
       safe-core run [--no-init] host-allow import <file> [--dry-run]
       safe-core run [--no-init] host-allow follow [--dry-run] [--from <dir>]
       safe-core run [--no-init] private-registry [list|ls] [--json]
       safe-core run [--no-init] private-registry add <id> --ecosystem <name> --origin <url> --namespace <ns> [--namespace <ns>...] [--owner <name>]
       safe-core run [--no-init] private-registry {remove|rm} <id>
       safe-core run [--no-init] private-registry forget-origin <host>
       safe-core run [--no-init] private-registry export [--sign [--out <dir>]]
       safe-core run [--no-init] private-registry follow [--dry-run] [--from <dir>]
       safe-core run [--no-init] host-allow follow-signer {add|remove} <primary-key-fingerprint>
       safe-core run [--no-init] host-allow review [--json] [--no-audit] [--digest]
       safe-core run [--no-init] audit [--blocked] [--since <duration>]
       safe-core run [--no-init] link [--force]
       safe-core run [--no-init] unlink
       safe-core run [--no-init] install [--allow-scripts] [--strict] [-w] [-n] [-s] [--proxy] <pkg>...
       safe-core run [--no-init] status
       safe-core run [--no-init] {version|-v|--version}`
const runnerVersionLine = "safe run " + runprobe.Version + "\n"
const runError = "\033[31msafe run:\033[0m "
const untrustedProjects = "the one-shot project store cannot be trusted as the operator's own: it is ignored, so no project is on the one-shot route (this is not an empty list)"

func projectList(r roots.Roots) (string, error) {
	return runhistory.ProjectList(projectlane.OneShotStore{Home: r.Home, Config: r.Config})
}

// A diagnostic can contain a decoded JSON key. Keep it on one line and
// inside one field of the shell's NUL-delimited reply.
func reportError(err error) string {
	return strings.NewReplacer("\x00", "\\u0000", "\n", "\\n", "\r", "\\r").Replace(err.Error())
}

var collectRunProbes = func(r roots.Roots) (runhistory.Probes, error) {
	return runprobe.CollectFrom(r, callerValue("PATH"))
}

// Reject shim selectors, extra list operands and unsupported operations
// before opening any root.
func nativeRunWithTimeout(args []string, stdin io.Reader, out, stderr io.Writer, timeout time.Duration) int {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h" || args[0] == "help") {
		_, err := fmt.Fprintln(out, runUsage)
		if err != nil {
			return 1
		}
		return 0
	}
	plan := runcli.Dispatch("safe-run", args)
	usage := func() int {
		fmt.Fprintln(stderr, runUsage)
		return 2
	}
	if plan.Prefix > 1 || (plan.Prefix == 1 && args[0] != "--no-init") {
		return usage()
	}
	change := grantOperation(plan.Action, plan.Operation)
	var file string
	writeBlock := plan.Action == "block" && (plan.Operation == "block-add" || plan.Operation == "block-remove" || plan.Operation == "block-import")
	manual := plan.Action == "host-allow" && plan.Operation == "import"
	var dryRun, sign bool
	var dir string
	following := (plan.Action == "host-allow" || plan.Action == "private-registry") && plan.Operation == "follow"
	signer := plan.Action == "host-allow" && plan.Operation == "follow-signer"
	exporting := (plan.Action == "host-allow" || plan.Action == "private-registry") && plan.Operation == "export"
	review := plan.Action == "host-allow" && plan.Operation == "review"
	var options []string
	switch {
	case plan.Action == "version":
		if len(args) != plan.Prefix+1 {
			return usage()
		}
		if _, err := io.WriteString(out, runnerVersionLine); err != nil {
			return 1
		}
		return 0
	case plan.Action == "install":
		// Install switches may occur anywhere in the operand list.
	case linkVerb(plan.Operation):
		// Dispatch validated all link arguments. Unlink ignores its tail.
	case plan.Action == "audit" || plan.Action == "status":
		// Audit reports syntax errors after startup. Status ignores its tail.
	case manual:
		options = args[plan.Prefix+2:]
		roles, ok := runcli.TrustOptions("host-allow:import", options)
		if !ok {
			return usage()
		}
		for i, role := range roles {
			if role == "file" {
				if options[i] == "" {
					return usage()
				}
				file = options[i]
			} else if role == "--dry-run" {
				dryRun = true
			} else {
				return usage()
			}
		}
	case plan.Action == "private-registry" && privateEdit(plan.Operation):
		if plan.Operation != "add" && len(args) != plan.Prefix+3 {
			return usage()
		}
	case plan.Action == "private-registry" && plan.Operation == "list-json":
		if len(args) != plan.Prefix+3 {
			return usage()
		}
	case plan.Action == "private-registry" && plan.Operation == "list":
		if len(args) > plan.Prefix+2 {
			return usage()
		}
	case signer:
		// Dispatch checked the action and the exact operand count.
	case exporting, following:
		words := args[plan.Prefix+2:]
		roles, ok := runcli.TrustOptions(plan.Action+":"+plan.Operation, words)
		if !ok {
			return usage()
		}
		for _, role := range roles {
			words = words[1:]
			switch role {
			case "--sign":
				sign = true
			case "--dry-run":
				dryRun = true
			case "--out", "--from":
				dir = words[0]
				words = words[1:]
			}
		}
	case review:
		options = args[plan.Prefix+2:]
		for _, word := range options {
			if _, valid := runcli.TrustOptions("host-allow:review", []string{word}); !valid {
				fmt.Fprintln(stderr, runError+"unknown host-allow review flag: "+word)
				return 1
			}
		}
	case change:
		if plan.Action != "one-shot-project" && plan.Operation == "remove" && len(args) != plan.Prefix+3 {
			return usage()
		}
	case writeBlock:
		if len(args) != plan.Prefix+3 {
			return usage()
		}
	case len(args) > plan.Prefix+2:
		return usage()
	case (plan.Action == "host-allow" || plan.Action == "scripts-allow") && plan.Operation == "list":
		file = plan.Action + ".json"
	case plan.Action == "block" && plan.Operation == "block-list":
		file = "blocked.json"
	case plan.Action == "one-shot-project" && plan.Operation == "list":
		// Always read-only, even without --no-init.
	default:
		return usage()
	}
	r, err := loadRoots()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 100
	}
	if manual {
		return nativeHostImport(r, file, dryRun, plan.Prefix == 1, stdin, out, stderr)
	}
	if signer {
		return nativeSigner(r, args[plan.Prefix+2], args[plan.Prefix+3], stdin, stderr)
	}
	if following {
		return nativeFollow(r, dir, plan.Action == "private-registry", dryRun, terminalFile(stdin) && terminalFile(out), stderr)
	}
	if exporting {
		if plan.Action == "private-registry" {
			return nativePrivateExport(r, dir, sign, stdin, out, stderr)
		}
		if sign {
			return nativeHostSign(r, dir, stdin, stderr)
		}
		return nativeHostExport(r.Config+"/run", out, stderr)
	}
	if plan.Action == "private-registry" {
		if !privateEdit(plan.Operation) {
			return listPrivate(r, plan.Operation == "list-json", out, stderr)
		}
		rc := changePrivate(r, plan.Operation, args[plan.Prefix+2:], plan.Startup != "skip", stdin, stderr)
		if rc == 0 && plan.Operation != "forget-origin" {
			refreshAfterEdit(r, plan.Action, stdin, stderr)
		}
		return rc
	}
	if review {
		return nativeReview(r, options, out, stderr, timeout)
	}
	// Preserve the record's spelling through symlinks followed by "..".
	config, data := r.Config+"/run", r.Data+"/run"
	if plan.Startup == "init" && runconfig.Init(config, data) != nil {
		fmt.Fprintf(stderr, runError+"cannot initialize runner stores; check %s and %s and the installed safe-core\n", config, data)
		return 1
	}
	if linkVerb(plan.Operation) {
		return nativeLinks(r, plan.Operation, false, stderr)
	}
	if plan.Action == "install" {
		return nativeInstall(r, args[plan.Prefix+1:], stdin, out, stderr)
	}
	if change && plan.Action == "host-allow" {
		interactive := terminalFile(stdin) && terminalFile(out)
		var export bool
		var rc int
		if plan.Operation != "remove" {
			rc = changeHost(r, plan.Operation, args[plan.Prefix+2:], stdin, stderr, interactive, timeout)
			export = rc == 0
		} else {
			export, rc = revokeHost(r, args[plan.Prefix+2], interactive, stderr)
		}
		if export {
			refreshAfterEdit(r, plan.Action, stdin, stderr)
		}
		return rc
	}
	if change {
		return changeGrant(r, plan.Action, plan.Operation, args[plan.Prefix+2:], stdin, stderr, terminalFile(out), timeout)
	}
	if writeBlock {
		return nativeBlock(config, strings.TrimPrefix(plan.Operation, "block-"), args[plan.Prefix+2], stderr)
	}
	log := data + "/audit.log"
	var body string
	switch plan.Action {
	case "audit":
		if plan.Problem != "" {
			fmt.Fprintln(stderr, runError+plan.Problem)
			return 1
		}
		return nativeAudit(plan.Audit, log, out, stderr)
	case "status":
		probes, err := collectRunProbes(r)
		if err != nil {
			fmt.Fprintf(stderr, runError+"BLOCKED — cannot read runner configuration; check %s/config.json and rerun install.sh if safe-core is out of date; details: safe explain\n", config)
			return 100
		}
		if len(probes.Images) == 0 {
			fmt.Fprintln(stderr, "\033[33msafe run:\033[0m podman not available")
		}
		body = runhistory.Status(runprobe.Version, config, log, r.Config+"/audit/host-allow-digest.json", probes)
	case "one-shot-project":
		body, err = projectList(r)
		if err != nil {
			fmt.Fprintln(stderr, "safe-core: one-shot-store: the store cannot be trusted:", reportError(err))
			fmt.Fprintln(stderr, runError+untrustedProjects)
			return 3
		}
	default:
		path := config + "/" + file
		body, err = runhistory.List(plan.Action, path)
		if err != nil {
			fmt.Fprintf(stderr, runError+"cannot read %s list; check %s\n", plan.Action, path)
			if plan.Action == "block" && err == os.ErrNotExist {
				return 2
			}
			return 1
		}
	}
	if n, err := io.WriteString(out, body); err != nil || n != len(body) {
		return 1
	}
	return 0
}
