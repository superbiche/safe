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
	programs["safe-run"] = runnerProgram
}

// runner is one invocation: the plan of its command line and the words after
// the leading options.
type runner struct {
	h              *host.Host
	r              roots.Roots
	plan           runcli.Plan
	words          []string
	stdin          io.Reader
	stdout, stderr io.Writer
}

func runnerProgram(h *host.Host, argv0 string, args []string) int {
	return newRunner(h, argv0, args).run()
}

func newRunner(h *host.Host, argv0 string, args []string) *runner {
	callerValue = h.Caller.Get
	plan := runcli.Dispatch(filepath.Base(argv0), args)
	return &runner{h: h, r: h.Roots, plan: plan, words: args[plan.Prefix:], stdin: h.Stdin, stdout: h.Stdout, stderr: h.Stderr}
}

func (r *runner) run() int {
	plan := r.plan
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
		return nativeInstall(r.r, r.words[1:], r.stdin, r.stdout, r.stderr)
	case "manager-checks":
		return r.managerChecks()
	case "block", "audit", "status", "link", "unlink":
		return r.management()
	}
	return r.trust()
}

func (r *runner) config() string { return r.r.Config + "/run" }
func (r *runner) data() string   { return r.r.Data + "/run" }

// interactive is the audit log's context: both stdin and stdout are terminals.
func (r *runner) interactive() bool {
	return terminalFile(r.stdin) && terminalFile(r.stdout)
}

func (r *runner) context() string {
	if r.interactive() {
		return "interactive"
	}
	return "non-tty"
}

func (r *runner) print(body string, code int) int {
	if n, err := io.WriteString(r.stdout, body); err != nil || n != len(body) {
		return 1
	}
	return code
}

func (r *runner) fail(format string, args ...any) int {
	fmt.Fprintf(r.stderr, runError+format+"\n", args...)
	return 1
}

// refuse reports a refused invocation, logs it and returns its status.
func (r *runner) refuse(reason string, fields ...string) int {
	if code := reportRefusal(r.r, r.plan.Kind, reason, r.context(), fields, r.stderr); code != 0 {
		return code
	}
	return host.Policy
}

func (r *runner) management() int {
	p := r.plan
	if p.Operation == "invalid" {
		return r.fail("%s", p.Problem)
	}
	switch p.Operation {
	case "block-add", "block-remove", "block-import":
		return nativeBlock(r.config(), strings.TrimPrefix(p.Operation, "block-"), r.words[2], r.stderr)
	case "block-list":
		return r.list("block", "blocked.json")
	case "status":
		return r.status()
	case "link", "link-force", "unlink":
		return r.links(p.Operation)
	}
	return nativeAudit(p.Audit, r.data()+"/audit.log", r.stdout, r.stderr)
}

// list prints a store as a table. A missing blocklist is its own status.
func (r *runner) list(kind, file string) int {
	path := r.config() + "/" + file
	body, err := runhistory.List(kind, path)
	if err != nil {
		fmt.Fprintf(r.stderr, runError+"cannot read %s list; check %s\n", kind, path)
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
		fmt.Fprintf(r.stderr, runError+"BLOCKED — cannot read runner configuration; check %s/config.json; details: safe explain\n", r.config())
		return host.Policy
	}
	body := runhistory.Status(runprobe.Version, r.config(), r.data()+"/audit.log", r.r.Config+"/audit/host-allow-digest.json", probes)
	code := r.print(body, 0)
	if len(probes.Images) == 0 {
		fmt.Fprintln(r.stderr, runWarning+"podman not available")
	}
	return code
}

// operator checks the operator's terminal before a trust escalation. An agent
// is told the exact command to hand to the operator.
func (r *runner) operator(key, operand string) bool {
	if r.h.OperatorTerminal() {
		return true
	}
	family, action, _ := strings.Cut(key, ":")
	if family == "private-registry" && operand != "" {
		writeOperatorRefusal(r.stderr, privateCommand(action, operand), "")
	} else {
		writeOperatorRefusal(r.stderr, family+" "+action, operand)
	}
	return false
}

// trustOptions are the values of a trust command's options.
type trustOptions struct {
	dir, file    string
	sign, dryRun bool
}

// options parses the options of a trust command. A syntax error is printed
// and ok is false.
func (r *runner) options(key string, words []string) (o trustOptions, ok bool) {
	roles, problem := runcli.ParseTrustOptions(key, words)
	if problem != "" {
		fmt.Fprintln(r.stderr, runError+problem)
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
			o.dir = words[0]
			words = words[1:]
		case "file":
			o.file = word
		}
	}
	return o, true
}

func (r *runner) timeout(name string) time.Duration {
	return time.Duration(r.h.Deadline(name)) * time.Second
}

func (r *runner) trust() int {
	p := r.plan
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
			refreshAfterEdit(r.r, family, r.stdin, r.stderr)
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
		return refresh(changeHost(r.r, "add", rest, r.stdin, r.stderr, interactive, preflight))
	case "host-allow:update":
		if !r.operator("host-allow:update", first) {
			return host.Operator
		}
		if _, ok := r.options("host-allow:update", rest[1:]); !ok {
			return 1
		}
		return refresh(changeHost(r.r, "update", rest[:1], r.stdin, r.stderr, interactive, preflight))
	case "host-allow:remove":
		committed, rc := revokeHost(r.r, first, interactive, r.stderr)
		if committed {
			refreshAfterEdit(r.r, family, r.stdin, r.stderr)
		}
		return rc
	case "host-allow:list", "scripts-allow:list":
		return r.list(family, family+".json")
	case "one-shot-project:list":
		body, err := projectList(r.r)
		if err != nil {
			fmt.Fprintln(r.stderr, "safe-core: one-shot-store: the store cannot be trusted:", reportError(err))
			fmt.Fprintln(r.stderr, runError+untrustedProjects)
			return 3
		}
		return r.print(body, 0)
	case "host-allow:review":
		if _, ok := r.options("host-allow:review", rest); !ok {
			return 1
		}
		return nativeReview(r.r, rest, r.stdout, r.stderr, r.timeout("SAFE_HOST_ALLOW_REVIEW_TIMEOUT"))
	case "host-allow:export", "private-registry:export":
		o, ok := r.options(family+":export", rest)
		if !ok {
			return 1
		}
		private := family == "private-registry"
		if o.sign && !r.operator(family+":export --sign", "") {
			return host.Operator
		}
		switch {
		case private:
			return nativePrivateExport(r.r, o.dir, o.sign, r.stdin, r.stdout, r.stderr)
		case o.sign:
			return nativeHostSign(r.r, o.dir, r.stdin, r.stderr)
		}
		return nativeHostExport(r.config(), r.stdout, r.stderr)
	case "host-allow:import":
		o, ok := r.options("host-allow:import", rest)
		if !ok {
			return 1
		}
		return nativeHostImport(r.r, o.file, o.dryRun, p.Startup == "skip", r.stdin, r.stdout, r.stderr)
	case "host-allow:follow", "private-registry:follow":
		o, ok := r.options(family+":follow", rest)
		if !ok {
			return 1
		}
		return nativeFollow(r.r, o.dir, family == "private-registry", o.dryRun, interactive, r.stderr)
	case "host-allow:follow-signer":
		return nativeSigner(r.r, rest[0], rest[1], r.stdin, r.stderr)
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
		rc := changePrivate(r.r, verb, args, p.Startup != "skip", r.stdin, r.stderr)
		if verb == "forget-origin" {
			return rc
		}
		return refresh(rc)
	case "private-registry:list":
		return listPrivate(r.r, false, r.stdout, r.stderr)
	case "private-registry:list-json":
		return listPrivate(r.r, true, r.stdout, r.stderr)
	case "scripts-allow:add":
		if !r.operator("scripts-allow:add", first) {
			return host.Operator
		}
		return changeGrant(r.r, family, "add", rest, r.stdin, r.stderr, interactive, preflight)
	case "scripts-allow:remove":
		return changeGrant(r.r, family, "remove", rest[:1], r.stdin, r.stderr, interactive, preflight)
	case "one-shot-project:add", "one-shot-project:remove":
		return changeGrant(r.r, family, p.Operation, rest, r.stdin, r.stderr, interactive, preflight)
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
