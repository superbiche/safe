package misegate

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/gate/npmgate"
	"github.com/superbiche/safe/internal/host"
)

// Tool is the gate of mise for gate.Gate's Tools.
func Tool(g *gate.Gate, args []string) int {
	c := &command{gate: g}
	out := Run(c, args)
	if out.Code != 0 {
		return out.Code
	}
	if out.Gated {
		// What mise installs, and the command it starts, must not get a
		// script policy the caller widened.
		npmgate.DropWidening(g.Host.Caller)
	}
	if out.Providers != nil {
		if code := c.guard(out.Providers); code != 0 {
			return code
		}
	}
	if out.Args != nil {
		args = out.Args
	}
	if c.toolsFirst {
		g.Host.Caller.Set(toolsFirst, "1")
	}
	return g.Exec("mise", args...)
}

// command is Gate over the shared gate.
type command struct {
	gate *gate.Gate
	// toolsFirst: mise must put its tools before every other program.
	toolsFirst bool
}

func (c *command) Caller() *callerenv.Env { return c.gate.Host.Caller }

// Say prints a line. It can hold a name from a project's configuration, so
// nothing in it may act on the terminal, and no credential is shown.
func (c *command) Say(line string) { c.gate.Host.Errorf("%s", npmgate.Clean(line)) }

// Mise asks the mise the command will run. Its standard error is dropped,
// because a refusal is one line, and it gets no standard input: a question
// it asked would not be seen.
func (c *command) Mise(args ...string) ([]byte, error) {
	d, refusal := c.gate.FindDelegate("mise")
	if refusal != nil {
		return nil, errors.New(refusal.Line("mise"))
	}
	cmd, finish := c.gate.DelegateCommand(context.Background(), d, args...)
	defer finish()
	return cmd.Output()
}

func (c *command) Check(check Check) int {
	g := c.gate.In(check.Dir, check.Env)
	g.Via = "mise"
	g.Selectors.Installer = check.Installer
	g.Selectors.AddRegistry(check.Registry)
	return g.Check(check.Package, check.Ecosystem)
}

func (c *command) TranslateLatest(check Check, origSpec, verb, pinPrefix string) (string, int) {
	g := c.gate.In(check.Dir, check.Env)
	g.Via = "mise"
	g.Selectors.Installer = check.Installer
	g.Selectors.AddRegistry(check.Registry)
	cmd := "mise"
	if verb != "" {
		cmd = "mise " + verb
	}
	out := g.TranslateLatest(gate.LatestRequest{
		Ecosystem: check.Ecosystem,
		Name:      check.Package,
		OrigSpec:  origSpec,
		Command:   cmd,
		PinSep:    "@",
		PinPrefix: pinPrefix,
	})
	if out.Code != 0 {
		return "", out.Code
	}
	if out.Translated {
		return out.Version, 0
	}
	return "", 0
}

func (c *command) Brings(packages []Check) int {
	g := c.gate.In(packages[0].Dir, packages[0].Env)
	if g.Closure == nil || !npmgate.LaneOn(g) {
		return 0
	}
	name, specs := "mise", []string(nil)
	for _, p := range packages {
		name += " npm:" + p.Package
		specs = append(specs, p.Package)
	}
	return g.Closure(g, name, nil, specs)
}

// toolsFirst is mise's setting activate_aggressive.
const toolsFirst = "MISE_ACTIVATE_AGGRESSIVE"

// Gated starts what a wrapper starts. mise can take the marks of an agent
// session out of the environment (exec --deny-env, a variable set to false in
// [env]): they are given again, or the gate would take the agent for the
// operator.
//
// mise looks up the command among its own tools first. The gate looks on PATH,
// where mise leaves what the caller has before its shims in front of its tools.
// When such a program would be found, mise is told to put its tools first, for
// itself alone, and safe's wrappers go back to the front: a script of the
// package manager still meets them.
func (c *command) Gated(command []string) []string {
	var line, start []string
	if path, managed, err := c.gate.Lookup(command[0]); err == nil && !managed && c.gate.Host.Caller.Get(toolsFirst) == "" {
		c.toolsFirst = true
		start = []string{"/bin/sh", "-c", "unset " + toolsFirst + `; exec "$@"`, "safe"}
		bin := c.gate.Host.Roots.Bin
		dirs := strings.Split(c.gate.Host.Caller.Get("PATH"), ":")
		if at := slices.Index(dirs, bin); at >= 0 && at < slices.Index(dirs, strings.TrimSuffix(path, "/"+command[0])) {
			start = []string{"/bin/sh", "-c", "unset " + toolsFirst + `; PATH=$1:$PATH; shift; exec "$@"`, "safe", bin}
		}
	}
	for _, name := range callerenv.AgentMarkers {
		if value := c.gate.Host.Caller.Get(name); value != "" {
			line = append(line, name+"="+value)
		}
	}
	if line != nil {
		line = append([]string{"/usr/bin/env"}, line...)
	}
	line = append(line, c.gate.Host.Dir+"/safe", "gate", command[0], "--")
	return slices.Concat(start, line, command[1:])
}

func (c *command) Approve(a Approval) int {
	g, subject := c.gate, npmgate.Clean(a.Subject)
	if !g.Host.OperatorTerminal() {
		g.Log("mise", subject, "REFUSED_"+a.Event+"_NONTTY", "")
		return g.Host.Refuse(host.Operator, "safe: BLOCKED %s; details: safe explain", npmgate.Clean(a.Refusal))
	}
	switch g.Ask("%s\n%s [y/N] ", npmgate.Clean(a.Says), a.Question) {
	case gate.Yes:
		g.Log("mise", subject, a.Event+"_TTY_OVERRIDE", "")
		return 0
	case gate.Unanswered:
		return g.Unanswered(subject, "mise", "mise")
	}
	g.Log("mise", subject, "REFUSED_"+a.Event+"_DECLINED", "")
	return g.Host.Refuse(host.Policy, "safe: BLOCKED %s — you declined; details: safe explain", subject)
}
