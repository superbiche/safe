package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runcli"
	"github.com/superbiche/safe/internal/runconfig"
	"github.com/superbiche/safe/internal/runhistory"
	"github.com/superbiche/safe/internal/runprobe"
)

// The runner is safe-run and the names it is linked under (npx, bunx, uvx,
// pipx, safe-npx, ...). The name selects the package runner; only safe-run
// itself has management commands.
func init() {
	ports["safe-run"] = port{start: runnerProgram, covers: func(string, []string) bool { return true }}
}

// runner is one invocation: the plan of its command line and the words after
// the leading options.
type runner struct {
	h     *host.Host
	r     roots.Roots
	plan  runcli.Plan
	words []string
}

func runnerProgram(h *host.Host, argv0 string, args []string) int {
	callerValue = h.Caller.Get
	plan := runcli.Dispatch(filepath.Base(argv0), args)
	r := &runner{h: h, r: h.Roots, plan: plan, words: args[plan.Prefix:]}
	// Every command but the ones with their own operator or read-only checks
	// starts from complete stores, even help and refusals: the stores are what
	// the next command reads.
	if plan.Startup == "init" {
		if err := runconfig.Init(r.config(), r.data()); err != nil {
			return r.fail("cannot initialize runner stores; check %s and %s", r.config(), r.data())
		}
	}
	switch plan.Action {
	case "help":
		return r.print(runcli.Help, 0)
	case "missing":
		return r.print(runcli.Help, 1)
	case "version":
		return r.print(runnerVersionLine, 0)
	case "unsupported":
		return r.refuse("unsupported", r.words[plan.Flags])
	case "unknown":
		return r.refuse("flag", r.words[plan.Flags])
	case "package":
		return r.packageRun()
	case "install":
		return nativeInstall(r.r, r.words[1:], h.Stdin, h.Stdout, h.Stderr)
	case "block", "audit", "status", "link", "unlink":
		return r.management()
	}
	return r.trust()
}

func (r *runner) config() string { return r.r.Config + "/run" }
func (r *runner) data() string   { return r.r.Data + "/run" }

// interactive is the audit log's context: both stdin and stdout are terminals.
func (r *runner) interactive() bool {
	return host.IsTerminal(r.h.Stdin) && host.IsTerminal(r.h.Stdout)
}

func (r *runner) context() string {
	if r.interactive() {
		return "interactive"
	}
	return "non-tty"
}

func (r *runner) print(body string, code int) int {
	if n, err := io.WriteString(r.h.Stdout, body); err != nil || n != len(body) {
		return 1
	}
	return code
}

func (r *runner) fail(format string, args ...any) int {
	fmt.Fprintf(r.h.Stderr, runError+format+"\n", args...)
	return 1
}

// refuse reports a refused invocation, logs it and returns its status.
func (r *runner) refuse(reason string, fields ...string) int {
	if code := reportRefusal(r.r, r.plan.Kind, reason, r.context(), fields, r.h.Stderr); code != 0 {
		return code
	}
	return host.Policy
}

func (r *runner) management() int {
	p := r.plan
	if p.Operation == "invalid" {
		return r.fail("%s", p.Problem)
	}
	h := r.h
	switch p.Operation {
	case "block-add", "block-remove", "block-import":
		return nativeBlock(r.config(), strings.TrimPrefix(p.Operation, "block-"), r.words[2], h.Stderr)
	case "block-list":
		return r.list("block", "blocked.json")
	case "status":
		return r.status()
	case "link", "link-force", "unlink":
		return r.links(p.Operation)
	}
	// The plan's operation for audit carries the filter: audit:<filter>:<position>.
	return nativeAudit(p.Audit, r.data()+"/audit.log", h.Stdout, h.Stderr)
}

// list prints a store as a table. A missing blocklist is its own status.
func (r *runner) list(kind, file string) int {
	path := r.config() + "/" + file
	body, err := runhistory.List(kind, path)
	if err != nil {
		fmt.Fprintf(r.h.Stderr, runError+"cannot read %s list; check %s\n", kind, path)
		if kind == "block" && err == os.ErrNotExist {
			return 2
		}
		return 1
	}
	return r.print(body, 0)
}

func (r *runner) status() int {
	probes, err := collectRunProbes(r.r)
	if err != nil {
		fmt.Fprintf(r.h.Stderr, runError+"BLOCKED — cannot read runner configuration; check %s/config.json; details: safe explain\n", r.config())
		return host.Policy
	}
	body := runhistory.Status(runprobe.Version, r.config(), r.data()+"/audit.log", r.r.Config+"/audit/host-allow-digest.json", probes)
	code := r.print(body, 0)
	if len(probes.Images) == 0 {
		fmt.Fprintln(r.h.Stderr, runWarning+"podman not available")
	}
	return code
}

// operator checks the operator's terminal before a trust escalation. An agent
// is told the exact command to hand to the operator.
func (r *runner) operator(key, operand string) bool {
	if r.h.OperatorTerminal() {
		return true
	}
	if !reportOperatorRefusal(r.h.Stderr, "npm", key, []string{operand}) {
		family, action, _ := strings.Cut(key, ":")
		writeOperatorRefusal(r.h.Stderr, family+" "+action, operand)
	}
	return false
}

// trustOptions are the values of a trust command's options.
type trustOptions struct {
	dir, file            string
	sign, dryRun, dirSet bool
}

// options parses the options of a trust command. A syntax error is printed
// and ok is false.
func (r *runner) options(key string, words []string) (o trustOptions, ok bool) {
	roles, problem := runcli.ParseTrustOptions(key, words)
	if problem != "" {
		fmt.Fprintln(r.h.Stderr, runError+problem)
		return o, false
	}
	for _, role := range roles {
		word := words[0]
		words = words[1:]
		switch role {
		case "--sign":
			o.sign = true
		case "--dry-run":
			o.dryRun = true
		case "--out", "--from":
			o.dir, o.dirSet = words[0], true
			words = words[1:]
		case "file":
			o.file = word
		}
	}
	return o, true
}

// syncDir is where signed statements are published and followed from.
func (r *runner) syncDir() string { return r.r.Home + "/Sync/state/safe" }

func (r *runner) timeout(name string) time.Duration {
	return time.Duration(r.h.Deadline(name)) * time.Second
}

// native runs a command of the shared runner implementation with the caller's
// streams.
func (r *runner) native(words ...string) int {
	if r.plan.Startup == "skip" {
		words = append([]string{"--no-init"}, words...)
	}
	return nativeRunWithTimeout(words, r.h.Stdin, r.h.Stdout, r.h.Stderr, 90*time.Second)
}

func (r *runner) trust() int {
	p, h := r.plan, r.h
	if p.Operation == "usage" || p.Operation == "unknown" {
		return r.fail("%s", p.Problem)
	}
	family := p.Action
	var rest []string // the words after the subcommand
	if len(r.words) > 2 {
		rest = r.words[2:]
	}
	first := ""
	if len(rest) > 0 {
		first = rest[0]
	}
	interactive := r.interactive()
	preflight := r.timeout("SAFE_RUN_PREFLIGHT_TIMEOUT")
	refresh := func(rc int) int {
		if rc == 0 {
			refreshAfterEdit(r.r, family, h.Stdin, h.Stderr)
		}
		return rc
	}
	switch family + ":" + p.Operation {
	case "host-allow:add":
		if !r.operator("host-allow:add", first) {
			return host.Operator
		}
		if _, ok := r.options("host-allow:add", rest[1:]); !ok {
			return 1
		}
		return refresh(changeHost(r.r, "add", rest, h.Stdin, h.Stderr, interactive, preflight))
	case "host-allow:update":
		if !r.operator("host-allow:update", first) {
			return host.Operator
		}
		if _, ok := r.options("host-allow:update", rest[1:]); !ok {
			return 1
		}
		return refresh(changeHost(r.r, "update", rest[:1], h.Stdin, h.Stderr, interactive, preflight))
	case "host-allow:remove":
		committed, rc := revokeHost(r.r, first, interactive, h.Stderr)
		if committed {
			refreshAfterEdit(r.r, family, h.Stdin, h.Stderr)
		}
		return rc
	case "host-allow:list", "scripts-allow:list":
		return r.list(family, family+".json")
	case "one-shot-project:list":
		body, err := projectList(r.r)
		if err != nil {
			fmt.Fprintln(h.Stderr, "safe-core: one-shot-store: the store cannot be trusted:", reportError(err))
			fmt.Fprintln(h.Stderr, runError+untrustedProjects)
			return 3
		}
		return r.print(body, 0)
	case "host-allow:review":
		if _, ok := r.options("host-allow:review", rest); !ok {
			return 1
		}
		return nativeReview(r.r, rest, h.Stdout, h.Stderr, r.timeout("SAFE_HOST_ALLOW_REVIEW_TIMEOUT"))
	case "host-allow:export", "private-registry:export":
		o, ok := r.options(family+":export", rest)
		if !ok {
			return 1
		}
		if !o.sign {
			if family == "private-registry" {
				return r.native("private-registry", "export")
			}
			return r.native("host-allow", "export")
		}
		if !r.operator(family+":export --sign", "") {
			return host.Operator
		}
		if !o.dirSet {
			o.dir = r.syncDir()
		}
		return r.native(family, "export", "--sign", "--out", o.dir)
	case "host-allow:import":
		if _, ok := r.options("host-allow:import", rest); !ok {
			return 1
		}
		return r.native(append([]string{"host-allow", "import"}, rest...)...)
	case "host-allow:follow", "private-registry:follow":
		o, ok := r.options(family+":follow", rest)
		if !ok {
			return 1
		}
		if !o.dirSet {
			o.dir = r.syncDir()
		}
		words := []string{family, "follow", "--from", o.dir}
		if o.dryRun {
			words = append(words, "--dry-run")
		}
		return r.native(words...)
	case "host-allow:follow-signer":
		return nativeSigner(r.r, rest[0], rest[1], h.Stdin, h.Stderr)
	case "private-registry:add", "private-registry:remove", "private-registry:forget-origin":
		verb := p.Operation
		if !r.operator("private-registry:"+verb, first) {
			return host.Operator
		}
		args := rest[:1]
		if verb == "add" {
			if _, ok := r.options("private-registry:add", rest[1:]); !ok {
				return 1
			}
			args = rest
		}
		rc := changePrivate(r.r, verb, args, p.Startup != "skip", h.Stdin, h.Stderr)
		if verb == "forget-origin" {
			return rc
		}
		return refresh(rc)
	case "private-registry:list":
		return listPrivate(r.r, false, h.Stdout, h.Stderr)
	case "private-registry:list-json":
		return listPrivate(r.r, true, h.Stdout, h.Stderr)
	case "scripts-allow:add":
		if !r.operator("scripts-allow:add", first) {
			return host.Operator
		}
		return changeGrant(r.r, family, "add", rest, h.Stdin, h.Stderr, interactive, preflight)
	case "scripts-allow:remove":
		return changeGrant(r.r, family, "remove", rest[:1], h.Stdin, h.Stderr, interactive, preflight)
	case "one-shot-project:add", "one-shot-project:remove":
		return changeGrant(r.r, family, p.Operation, rest, h.Stdin, h.Stderr, interactive, preflight)
	}
	return r.fail("unknown %s subcommand", family)
}

// callerInfo names the process that started the runner for the audit log:
// its pid and command line on one bounded line.
func callerInfo() string {
	ppid := os.Getppid()
	raw, _ := os.ReadFile("/proc/" + strconv.Itoa(ppid) + "/cmdline")
	line := strings.Map(func(c rune) rune {
		switch c {
		case 0, '\n', '\r', '\t':
			return ' '
		}
		return c
	}, string(raw))
	for strings.Contains(line, "  ") {
		line = strings.ReplaceAll(line, "  ", " ")
	}
	if len(line) > 160 {
		line = line[:160]
	}
	if line == "" {
		line = "unknown"
	}
	return fmt.Sprintf("caller=pid:%d:%s", ppid, line)
}
