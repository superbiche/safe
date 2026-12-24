// Package misegate is the gate of mise. mise installs runtimes, which are not
// registry packages, and backend packages (npm:, pipx:, cargo:, go:), which
// are and run their own install scripts. The gate reads the command line and
// what mise answers about its configuration, decides which packages the
// command will fetch, and has each of them audited before mise runs.
//
// mise is asked, never guessed: the configuration it loads (files, trust,
// -C, -E, --no-config), its registry and its computed environment come from
// mise itself, as JSON where it offers it. An answer that cannot be read is
// infrastructure breakage: the command is refused, never audited against a
// default the delegate would not use.
package misegate

import (
	"github.com/superbiche/safe/internal/callerenv"
)

// Gate is what the mise gate needs from the gate around it.
type Gate interface {
	// Mise runs the real mise with args in the caller's environment, as the
	// delegate will run, and returns its standard output. An error is a
	// failure to start or a non-zero status.
	Mise(args ...string) ([]byte, error)
	// Caller is the caller's environment.
	Caller() *callerenv.Env
	// Say prints one line on standard error.
	Say(line string)
	// Check audits one package and puts any terminus to the operator, as
	// every gated install does. 0 lets the command go on; anything else is
	// the status the command ends with, its line already printed.
	Check(Check) int
	// Brings judges what audited packages of npm bring with them. They are
	// installed from the same place, by npm. 0 lets the command go on.
	Brings(packages []Check) int
	// Inner gates the command behind mise exec -- without running it: mise
	// runs it afterwards. What that gate sets for the command it did not
	// start (a script hold, pnpm's dependency check) must reach mise.
	Inner(Inner) int
	// Approve puts something no audit covers to the operator. 0 lets the
	// command go on; anything else is the status it ends with, its line
	// already printed. Only an operator at a terminal can approve.
	Approve(Approval) int
}

// Approval is one question to the operator.
type Approval struct {
	Subject string // what it is about, for the audit log
	Event   string // its name there
	// Says and Question are for the operator. Refusal is for a session that
	// has none: what is refused, why, and the way out.
	Says, Question, Refusal string
}

// Check is one package audit.
type Check struct {
	Package   string // name, or name@version
	Ecosystem string // npm, python, rust or go
	// Installer is the program that will install it when its sources are
	// not npm's own (bun, pipx, cargo), for the audit's --installer.
	Installer string
	// Registry is a source mise selects by its own settings, which the
	// audit would not see in the environment, for the audit's --registry.
	Registry string
	// Env is the caller's environment with mise's computed variables over
	// it: the sources the install will read.
	Env *callerenv.Env
	// Dir is where mise installs from (its -C), "" for the current one.
	Dir string
}

// Inner is the command behind mise exec --.
type Inner struct {
	Args []string
	Env  *callerenv.Env
	Dir  string
}

// Outcome says what happens after the gate.
type Outcome struct {
	// Code ends the command when it is not 0. Its line is printed.
	Code int
	// Gated is true when the command went through the gate, not when it
	// only prints: the npm script policy of the caller is then scrubbed from
	// what mise gets.
	Gated bool
	// Args start mise in place of those of the command, when they are set.
	Args []string
	// Providers are the package managers mise starts on its own, nil when it
	// starts none.
	Providers *Providers
}

// Run gates one mise command line. When Code is 0 the caller runs the real
// mise, with Args when they are set.
func Run(g Gate, args []string) Outcome {
	r := &run{g: g}
	return r.top(args)
}

// run is the state of one command. The configured rows are read once: every
// reader decides on the same snapshot.
type run struct {
	g        Gate
	ctx      []string // the flags every query to mise carries: -C, -E, --no-config...
	dir      string   // the last -C value
	rows     []row
	rowsRead bool
	overlay  *overlay
	npm      []Check  // the audited packages npm installs
	released []string // release binaries passed without an audit, for one notice
	cmd      subcommand
	verb     string   // the subcommand, for messages
	flags    []string // the leading switches that are not in ctx: -q, --locked...

	configPaths []string
	configsRead bool
	files       map[string]string // the configuration files as mise prints them
	plugins     map[string]bool   // the installed plugins
	approved    map[string]bool   // those the operator let this command fetch
	bare        map[string]string // the backends of bare names

	tasks     []task
	tasksRead bool
	taskNames []string // the tasks the command names
	tools     []string // the tools exec and run --tool name
	noDeps    bool     // no provider of [deps] runs by itself
	runAt     int      // the index after "run", behind "tasks"
}
