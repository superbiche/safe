package npmgate

import (
	"os"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/projectlane"
)

// command is one npm command line as the gate read it.
type command struct {
	*gate.Gate
	args []string
	// word is the command as it was written, at its 1-based position.
	word string
	at   int
	Reading
}

// Run gates one npm command: the gate.Tool of npm.
func Run(g *gate.Gate, args []string) int {
	if refusal := FrontDoor(args); refusal != nil {
		return g.Host.Refuse(host.Policy, "%s", refusal.Line)
	}
	word, at, refusal := Locate(args)
	if refusal != nil {
		return g.Host.Refuse(host.Policy, "%s", refusal.Line)
	}
	g.Subcommand = word
	g.Selectors = gate.ReadSelectors("npm", args)
	c := &command{Gate: g, args: args, word: word, at: at, Reading: Parse(args)}
	// npm has more spellings of --prefix than the other managers (-C=dir,
	// --prefi dir, -EC dir), and none of their --dir and --cwd.
	g.Selectors.ProjectDir = c.Prefix

	class := SubcommandClass(word)
	switch class {
	case ClassNone:
		return c.start()
	case ClassConfig:
		return c.config()
	case ClassInstall, ClassCI, ClassUpdate, ClassDedupe:
		return c.project(class)
	}
	if code := c.hygiene(class); code != 0 {
		return code
	}
	switch class {
	case ClassInstallTest, ClassInstallCITest:
		if LaneOn(g) && !g.AuditOnly {
			OneShotLine(g, Canonical(word), "its test phase runs project code")
		}
		if class == ClassInstallTest {
			return c.ordinary(ClassInstall)
		}
		return c.ordinary(ClassCI)
	case ClassExec:
		return c.exec()
	case ClassInit:
		return c.init()
	case ClassScriptsPolicy:
		return c.approvals()
	}
	return c.held()
}

func (c *command) start() int { return c.Exec("npm", c.args...) }

func (c *command) hygiene(class Class) int {
	if refusal := Hygiene(c.args, class, c.at); refusal != nil {
		return c.Host.Refuse(host.Policy, "%s", refusal.Line)
	}
	return 0
}

// blocked refuses the command by policy.
func (c *command) blocked(format string, args ...any) int {
	return c.Host.Refuse(host.Policy, "safe: BLOCKED npm "+c.word+" — "+format+"; details: safe explain", args...)
}

// needsOperator refuses the command until the operator runs it.
func (c *command) needsOperator(format string, args ...any) int {
	return c.Host.Refuse(host.Operator, "safe: BLOCKED npm "+c.word+" — "+format+"; details: safe explain", args...)
}

// operands are the words after the command, as npm reads them.
func (r Reading) operands() []string {
	if len(r.Remain) == 0 {
		return nil
	}
	return r.Remain[1:]
}

// LaneOn reports whether the project lane judges npm project commands. Only
// the operator's explicit false turns it off.
func LaneOn(g *gate.Gate) bool { return g.Config("install", "project_lane") != false }

// OneShotLine says once that a command takes the ordinary gate, where the
// closure is not judged. reason is cleaned here.
func OneShotLine(g *gate.Gate, command, reason string) {
	g.Host.Errorf("safe: project lane: npm %s [lane: one-shot, %s] — the closure is not judged on this route", command, Clean(reason))
}

// project gates a command that changes the project's dependencies: the
// project lane judges it, and the ordinary gate takes what the lane hands
// over, or everything when the operator turned the lane off.
func (c *command) project(class Class) int {
	on := LaneOn(c.Gate)
	if on {
		if c.Lane == nil {
			return c.blocked("the project lane is not part of this program (a broken installation, not a package finding); to allow: rerun install.sh, then retry")
		}
		result := c.Lane(c.Gate, c.args)
		switch {
		case result.Unresolved && class == ClassDedupe:
			// npm knows no such command and runs nothing.
			c.dropWideningEnv()
			return c.start()
		case !result.Unresolved && !result.HandOver:
			return result.Code
		}
	}
	if code := c.hygiene(class); code != 0 {
		return code
	}
	if !on && !c.Global {
		OneShotLine(c.Gate, Canonical(c.word), "the operator turned the project lane off in the configuration (install.project_lane is false)")
	}
	return c.ordinary(class)
}

// ordinary is the gate of a command the lane does not judge: a scan of the
// project as it is, then an audit of each package the command names.
func (c *command) ordinary(class Class) int {
	// npm reads the command line above the environment, so nothing the gate
	// sets there would hold.
	if len(c.ScriptWiden) > 0 {
		return c.blocked("%s overrides the operator's script policy; install scripts run only via an operator grant (safe run scripts-allow add <pkg>@<x.y.z>)", c.ScriptWiden[0])
	}
	if c.Global && class == ClassDedupe {
		return c.Host.Refuse(host.Policy, "safe: BLOCKED npm %s --global — global dependency mutations have no project lockfile to audit; retry without --global; details: safe explain", c.word)
	}
	c.dropWideningEnv()
	c.Update = class == ClassUpdate || class == ClassDedupe

	var specs []string
	// ci takes no package, dedupe and prune resolve inside the project.
	if class == ClassInstall || class == ClassUpdate {
		cmdLabel := "npm " + Canonical(c.word)
		if c.Global {
			cmdLabel += " -g"
		}
		clonedArgs := false
		for i := 1; i < len(c.Remain); i++ {
			word := c.Remain[i]
			if name, ok := projectlane.LatestArg(word); ok {
				out := c.TranslateLatest(gate.LatestRequest{
					Ecosystem: "npm", Name: name, OrigSpec: word, Command: cmdLabel, PinSep: "@",
				})
				if out.Code != 0 {
					return out.Code
				}
				if out.Translated {
					pinned := name + "@" + out.Version
					if !clonedArgs {
						c.args = slices.Clone(c.args)
						c.Remain = slices.Clone(c.Remain)
						clonedArgs = true
					}
					c.Remain[i] = pinned
					if i < len(c.RemainAt) && c.RemainAt[i] > 0 && c.RemainAt[i]-1 < len(c.args) {
						c.args[c.RemainAt[i]-1] = pinned
					}
					word = pinned
				}
			}
			specs = append(specs, gate.NpmSpec(word))
		}
	}
	if c.Global {
		if code := c.CheckMany("npm", specs...); code != 0 {
			return code
		}
		if class == ClassInstall || class == ClassUpdate {
			if code := c.brings(); code != 0 {
				return code
			}
		}
		c.allowGrantedScripts(specs)
		return c.start()
	}
	if code := c.scan(string(class)); code != 0 {
		return code
	}
	if code := c.CheckMany("npm", specs...); code != 0 {
		return code
	}
	if c.policyCanChange() {
		c.holdScripts()
	}
	return c.start()
}

// brings judges what the packages of a global command bring with them. Nobody
// else reads those: npm resolves them when it installs.
func (c *command) brings() int {
	if !LaneOn(c.Gate) || c.Closure == nil || c.Usage {
		return 0
	}
	specs := c.operands()
	name := strings.Join(append([]string{"npm", Canonical(c.word), "-g"}, specs...), " ")
	return c.Closure(c.Gate, name, slices.Concat(c.args[:c.at-1], c.args[c.at:]), specs)
}

// scan judges the project as it is: its known findings and the origins of its
// private packages.
func (c *command) scan(class string) int {
	if c.Exists("package-lock.json", "npm-shrinkwrap.json", "package.json") {
		if code := c.ScanProject(); code != 0 {
			return code
		}
	}
	return c.PrivateNpm("npm", class, c.args)
}

var execValue = []string{"-c", "--call", "-w", "--workspace", "--cache", "--prefix", "--registry", "--userconfig", "--globalconfig",
	"--loglevel", "--script-shell", "--node-options", "--omit", "--include"}

var execSwitch = []string{"-y", "--yes", "--no", "-p", "--offline", "--prefer-offline", "--prefer-online", "--ignore-existing",
	"--foreground-scripts", "--silent", "--quiet", "--workspaces", "--include-workspace-root"}

// exec audits what npm exec would fetch.
func (c *command) exec() int {
	// npm takes the package from the whole vector, the audit from what follows
	// the command.
	if before := Parse(c.args[:c.at-1]); before.Seen["package"] || before.Seen["call"] {
		return c.blocked("a package selector (--package) or a call string (-c, --call) is written before the verb, where the gate's audit does not read it, so it cannot see the package npm would fetch; to allow: write it after the verb (npm %s --package=<spec> …), then retry", c.word)
	}
	rewritten, code := c.ExecGateRewrite(gate.ExecGate{
		Label: "npm " + c.word, Ecosystem: "npm", LocalBin: true, AfterCommand: true,
		From: []string{"--package"}, Value: execValue, Switch: execSwitch,
		Unknown: func(option string) string {
			if strings.HasPrefix(option, "-c=") {
				return "write the call as '-c <call>' or '--call=<call>'"
			}
			return ""
		},
	}, c.args[c.at:])
	if code != 0 {
		return code
	}
	c.args = append(slices.Clone(c.args[:c.at]), rewritten...)
	return c.start()
}

// init audits the initializer that npm init fetches and runs. Without one npm
// writes a package.json, and for a workspace also updates the project's tree.
func (c *command) init() int {
	operands := c.operands()
	switch {
	case c.Usage:
	case len(operands) > 0:
		if code := c.CheckMany("npm", gate.NpmSpec(gate.Initializer(operands[0]))); code != 0 {
			return code
		}
	case c.Seen["workspace"] || c.Seen["workspaces"]:
		return c.ordinary(ClassInit)
	}
	return c.start()
}

// isDirectory reports whether npm reads an operand as a directory on disk.
func (c *command) isDirectory(word string) bool {
	path, file := strings.CutPrefix(word, "file:")
	if rest, home := strings.CutPrefix(path, "~/"); home {
		path = c.Host.Caller.Get("HOME") + "/" + rest
	} else if !file && path != "." && path != ".." &&
		!slices.ContainsFunc([]string{"/", "./", "../"}, func(p string) bool { return strings.HasPrefix(path, p) }) {
		return false
	}
	info, err := os.Stat(c.Path(path))
	return err == nil && info.IsDir()
}
