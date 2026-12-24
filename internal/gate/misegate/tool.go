package misegate

import (
	"context"
	"errors"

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
	// These are for the command, not for the package managers before it.
	for name, value := range c.carried {
		g.Host.Caller.Set(name, value)
	}
	return g.Exec("mise", args...)
}

// command is Gate over the shared gate.
type command struct {
	gate    *gate.Gate
	carried map[string]string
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

// carry are the variables a gate sets for a tool it lets through. mise
// starts that tool, so mise must hand them over.
var carry = []string{
	"npm_config_ignore_scripts",
	"pnpm_config_verify_deps_before_run", "PNPM_CONFIG_VERIFY_DEPS_BEFORE_RUN",
	"pnpm_config_save_types", "PNPM_CONFIG_SAVE_TYPES",
}

func (c *command) Inner(inner Inner) int {
	before := inner.Env.Clone()
	g := c.gate.In(inner.Dir, inner.Env)
	if code := g.Dispatch(inner.Args[0], inner.Args[1:]); code != 0 {
		return code
	}
	for _, name := range carry {
		value, set := g.Host.Caller.Lookup(name)
		if was, had := before.Lookup(name); set && (!had || was != value) {
			if c.carried == nil {
				c.carried = map[string]string{}
			}
			c.carried[name] = value
		}
	}
	return 0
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
