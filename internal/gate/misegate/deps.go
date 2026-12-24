package misegate

import (
	"regexp"
	"slices"
	"strings"
)

// The [deps] of a configuration start package managers in the project: npm
// install, uv sync, a command of the project's own. mise deps runs them, and
// mise runs those marked auto before exec, run and the like. It looks each
// program up in its own tools first, so the npm of a node that mise manages
// runs, and safe's wrapper beside it does not.
//
// mise can be told to look in safe's wrappers before its tools (see front.go).
// Each program then goes through its own gate, which reads the project where
// the program runs. So the gate of mise does not read the providers itself.

// Providers says how the package managers of [deps] start for a command.
type Providers struct {
	// First is a mise command that runs the automatic ones and nothing else.
	// It runs before the command, with the wrappers first. The command itself
	// is told not to run them, so that its own programs start as before.
	// Without First the whole command runs with the wrappers first.
	First []string
	// Named is the text that names what they start: the [deps] tables and
	// the words of the command.
	Named string
	// Context are the flags that select the configuration.
	Context []string
	// Verb is the subcommand, for messages.
	Verb string
}

var autoProvider = regexp.MustCompile(`\bauto["']?\s*=\s*true\b`)

// providers says what [deps] means for a command that was let through, and
// the arguments mise must start with. sub is the index of the subcommand.
func (r *run) providers(args []string, sub int) (*Providers, []string, int) {
	name, rest := args[sub], args[sub+1:]
	p := &Providers{Context: r.ctx, Verb: r.verb}
	// Where --no-deps goes. The commands that keep -1 have no such flag.
	at, flag := -1, []string{"--no-deps"}
	task := false
	switch name {
	case "deps", "dep", "prepare":
		tables, _, err := r.deps()
		if err != nil {
			return nil, nil, r.unreadDeps()
		}
		p.Named = tables + " " + strings.Join(rest, " ")
		return p, args, 0
	case "exec", "x":
		at = sub + 1
		r.noDeps = has(rest, "--no-deps")
	case "run", "r":
		at, task = sub+1, true
	case "tasks", "t":
		// Only its run subcommand starts a task.
		if r.runAt == 0 {
			return nil, args, 0
		}
		at, task = sub+1+r.runAt, true
	case "watch", "w":
		task = true
	case "en", "bootstrap", "bs":
	default:
		if !taskLike(name) || name == "tool-stub" {
			return nil, args, 0
		}
		at, flag, task = sub, []string{"run", "--no-deps"}, true
	}
	if r.noDeps {
		return nil, args, 0
	}
	tables, auto, err := r.deps()
	if err != nil {
		return nil, nil, r.unreadDeps()
	}
	p.Named = tables
	if task {
		others, code := r.projectDeps()
		if code != 0 {
			return nil, nil, code
		}
		if others != "" {
			// A task of another project of the monorepo runs the providers
			// of that project too, and no command runs them alone.
			p.Named += others
			return p, args, 0
		}
	}
	if !auto {
		return nil, args, 0
	}
	if at < 0 {
		return p, args, 0
	}
	p.First = append(slices.Clone(r.ctx), r.flags...)
	p.First = append(append(p.First, "exec"), r.tools...)
	p.First = append(p.First, "--", "/usr/bin/true")
	return p, slices.Insert(slices.Clone(args), at, flag...), 0
}

func (r *run) unreadDeps() int {
	return r.infra("cannot read the [deps] of the configuration (mise config failed or returned malformed output) — the package managers they start would run unaudited")
}

// deps are the [deps] tables mise loads, and whether one runs by itself.
func (r *run) deps() (tables string, auto bool, err error) {
	paths, err := r.configs()
	if err != nil {
		return "", false, err
	}
	for _, path := range paths {
		table, err := r.table(path, "deps")
		if err != nil {
			return "", false, err
		}
		tables += table
	}
	return tables, autoProvider.MatchString(tables), nil
}

// projectDeps are the [deps] with an automatic provider in the other projects
// of a monorepo whose tasks the command reaches.
func (r *run) projectDeps() (string, int) {
	tasks, err := r.loadTasks()
	if err != nil {
		return "", r.unreadTasks()
	}
	tables := ""
	asked := slices.Clone(r.configPaths)
	for _, i := range reached(tasks, r.taskNames) {
		if !strings.HasPrefix(tasks[i].names[0], "//") {
			continue
		}
		for _, source := range tasks[i].sources {
			if slices.Contains(asked, source) {
				continue
			}
			asked = append(asked, source)
			table, err := r.table(source, "deps")
			if err != nil {
				return "", r.unreadDeps()
			}
			if autoProvider.MatchString(table) {
				tables += table
			}
		}
	}
	return tables, 0
}
