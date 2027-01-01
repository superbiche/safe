// Package gate decides whether a package manager command may run, and runs it.
//
// "safe gate npm -- install x" makes one Gate and dispatches the command to
// the function of its tool. That function reads the command line, asks the
// auditor about what the command would install, and ends with Exec, which
// replaces the process with the real tool. Any other end is a refusal: one
// last line on stderr and its status. A function that returns 0 means "go on".
//
// The parts, for the packages that build a tool's gate on this one:
//
//   - Gate, New, In, Dispatch, Exec: one command, from its words to its
//     delegate. Tools holds the function of each tool; internal/gate/npmgate,
//     internal/gate/misegate and internal/lane add theirs from the program
//     that wires them (cmd/safe-core/program_gate.go).
//   - Delegate, FindDelegate, FindManager, DelegateCommand: the real program
//     behind a gated name, and how to ask it something in the environment the
//     command will have.
//   - Selectors, Audit, Auditor, Bounded, Leash, Budgets: one bounded call of
//     the auditor and its parsed result.
//   - ScanProject, NoVerdict: the scan of the project around the command.
//   - Check, CheckMany: the verdict on named packages, down to the question
//     and the refusal of each audit outcome.
//   - Confirm..., BlockTerminus, PrivateTerminus, AcceptRateLimit,
//     MarkInstalled, GrantHost, GrantBlock: the questions to the operator, the
//     places a command ends at, and what an answer records.
//   - PrivateProject, PrivateNpm: the origins of private packages of a project.
//   - HostPinned, ScriptGrant, StaleGO, Config: the operator's stores.
//   - Log: the audit log.
//   - Locate, Flags, ExecGate and the spec functions: reading command lines.
//
// Everything runs in this process. mise installs elsewhere and under another
// environment: In makes the Gate that audits for that, and AuditOnly keeps it
// from starting a tool.
package gate

import (
	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/host"
)

// A Tool gates the commands of one package manager. args are the words after
// the tool's name. It returns the exit status, and does not return when it
// started the real tool.
type Tool func(g *Gate, args []string) int

// Gate is one gated command.
type Gate struct {
	Host *host.Host
	// Tools are the gates by tool name.
	Tools map[string]Tool
	// typed is the name the command was typed with, when the tool has several.
	typed string
	// Tool and Subcommand are the command as it was read, for messages, for
	// the scope of the project scan and for the kind of resolution audited.
	Tool, Subcommand string
	// Update says that the command resolves inside the ranges of the project
	// rather than to a tag.
	Update bool
	// Selectors are the sources the command line names.
	Selectors Selectors
	// Dir is the directory the command runs in, empty for this process's own.
	Dir string
	// AuditOnly stops before the delegate: Exec returns 0.
	AuditOnly bool
	// Wait makes Exec run the real tool as a child and return its status, for
	// a caller that has something to do after it.
	Wait bool
	// Sandbox is the command that installs in the sandbox instead, as the
	// operator reads it. It is proposed when a service of the audit did not
	// answer. Empty: the sandbox cannot do what this command does.
	Sandbox string
	// Via names the program that installs on behalf of the tool (mise,
	// corepack), in questions and refusals.
	Via string
	// Session is shared by every Gate of one command.
	Session *Session
	// Lane judges an npm project command. nil: there is no lane.
	Lane func(g *Gate, args []string) LaneResult
	// Closure judges what packages of npm bring with them when they are
	// installed outside a project, after the packages themselves. name is the
	// command with its packages, for messages, and args the words of an npm
	// command after the one that names it. nil: nothing looks at them.
	Closure func(g *Gate, name string, args, specs []string) int

	// latestSkip and latestBase are package-internal test hooks for hermetic
	// unit tests inside package gate.
	latestSkip bool
	latestBase string
}

// Session is what one command remembers from one package to the next. It ends
// with the command and nothing of it reaches a child.
type Session struct {
	// RateLimitAccepted: the operator goes on without Socket scores.
	RateLimitAccepted bool
	// Confirmed: the operator answered yes to a question about a package.
	Confirmed bool
	// PrivatePython: a private Python name was allowed by its registry, so
	// the installer must run without its configuration.
	PrivatePython bool
	// Passed are the packages the command let through. The same question about
	// the same package is put once, whoever asks it again.
	Passed []Passed
	// Contained: the operator sent the command to the sandbox.
	Contained bool

	outsideSandbox bool // they were asked, and said no
	outcome        int
	missingSaid    bool
	// managed are the programs the version manager said that it starts, by
	// directory and name.
	managed map[string]string
}

// Passed is a package the gate let through.
type Passed struct {
	Spec, Ecosystem string
	// Outcome is the auditor's status, NotAudited when nobody asked it.
	Outcome int
	key     string
}

// LaneResult is how the project lane left a command.
type LaneResult struct {
	// Code is the exit status, when the lane kept the command.
	Code int
	// HandOver: the ordinary gate takes the command; the lane said why.
	HandOver bool
	// Args are the words the ordinary gate gets then, nil for the command's own.
	Args []string
	// Unresolved: npm knows no such command, so it will run nothing.
	Unresolved bool
}

// New starts a gate with the tools of this package.
func New(h *host.Host) *Gate {
	g := &Gate{Host: h, Session: &Session{}, Tools: map[string]Tool{
		"pnpx": pnpx, "pip": pip, "pip3": pip, "uv": uv, "cargo": cargo, "go": golang, "composer": composer,
		"corepack": corepack, "vpx": vpx,
	}}
	for name, tool := range jsTools {
		g.Tools[name] = tool.gate
	}
	return g
}

// aliases are second names that the package of a manager installs for the same
// program.
var aliases = map[string]string{"pn": "pnpm", "pnx": "pnpx", "yarnpkg": "yarn"}

// Names are the names a command can be typed with.
func (g *Gate) Names() []string {
	var names []string
	for name := range g.Tools {
		names = append(names, name)
	}
	for name := range aliases {
		names = append(names, name)
	}
	return names
}

// asTyped is the name to look for on PATH in place of the tool's.
func (g *Gate) asTyped(tool string) string {
	if aliases[g.typed] == tool {
		return g.typed
	}
	return tool
}

// In is a gate for a command that something else starts in dir (empty: here)
// under env (nil: the same one). It shares the session and asks at the same
// terminal, and it never starts the tool.
func (g *Gate) In(dir string, env *callerenv.Env) *Gate {
	h := *g.Host
	if env != nil {
		h.Caller = env
	} else {
		h.Caller = h.Caller.Clone()
	}
	inner := *g
	inner.Host, inner.Selectors, inner.AuditOnly = &h, Selectors{}, true
	if dir != "" {
		inner.Dir = g.Path(dir)
	}
	return &inner
}

// Path is a file as the command names it. The name is not cleaned: the system
// reads "link/.." through the link, as the tool will.
func (g *Gate) Path(name string) string {
	if g.Dir == "" || len(name) > 0 && name[0] == '/' {
		return name
	}
	return g.Dir + "/" + name
}

// ProjectDir is the project the command works on.
func (g *Gate) ProjectDir() string {
	if g.Selectors.ProjectDir != "" {
		return g.Path(g.Selectors.ProjectDir)
	}
	return g.Path(".")
}

// Dispatch gates one command. name is the tool as it was typed.
func (g *Gate) Dispatch(name string, args []string) int {
	tool := or(aliases[name], name)
	run := g.Tools[tool]
	if run == nil {
		// Nothing can vouch for a tool without a gate.
		return g.Host.Refuse(host.Policy, "safe: BLOCKED %s — safe gate has no routing table for '%s'; to allow: ask the operator to remove the stale wrapper or update safe; details: safe explain", tool, tool)
	}
	g.Tool, g.typed = tool, name
	if code := g.behindCorepack(tool, args); code != 0 {
		return code
	}
	return run(g, args)
}

func (g *Gate) errorf(format string, args ...any) { g.Host.Errorf(format, args...) }

func (g *Gate) refuse(code int, format string, args ...any) int {
	return g.Host.Refuse(code, format, args...)
}
