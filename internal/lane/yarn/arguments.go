package yarn

import (
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/projectlane"
)

// line is a command of Yarn as the lane reads it.
type line struct {
	// dir is the directory the command names in front of its verb, and member
	// the workspace of `yarn workspace <name> …`.
	dir, member string
	// verb is install, add, up, remove, dedupe or focus. It is empty for a
	// command that installs nothing, or that the lane leaves to the gate.
	verb string
	// options are the caller's, for the run that writes the plan. Those the
	// lane acts on itself are not among them.
	options  []string
	operands []string

	// immutable is what --immutable says; mutable is its explicit false, which
	// also overrides the default that Yarn takes from CI.
	immutable, mutable    bool
	lockOnly, skipBuild   bool
	json, production, all bool
	// beyond is the first word that keeps the command out of the lane.
	beyond string
}

// option is what the lane does with an option of a command.
type option int

const (
	// passed goes to the run that writes the plan.
	passed option = iota
	// passedValue as well, with the word after it.
	passedValue
	// taken is acted on here, or has nothing to say in the lane.
	taken
	takenValue
)

// forms are the options of each command the lane covers, those of Yarn 3 and 4
// together: the Yarn that runs refuses the ones it does not know. The options
// of Yarn Classic it still names go to Yarn as well, which says what it has to
// say about them.
var forms = map[string]map[string]option{
	"install": {"--json": taken, "--immutable": taken, "--frozen-lockfile": taken, "--immutable-cache": taken, "--check-cache": taken, "--inline-builds": taken,
		"--mode": takenValue, "--refresh-lockfile": passed, "--check-resolutions": passed, "--cache-folder": passedValue, "--network-timeout": passedValue,
		"--registry": passedValue, "--ignore-engines": passed, "--non-interactive": passed, "--prefer-offline": passed, "--production": passed},
	"add": {"--json": taken, "--mode": takenValue, "-F": passed, "--fixed": passed, "-E": passed, "--exact": passed, "-T": passed, "--tilde": passed, "-C": passed, "--caret": passed,
		"-D": passed, "--dev": passed, "-P": passed, "--peer": passed, "-O": passed, "--optional": passed, "--prefer-dev": passed, "--cached": passed},
	"up": {"--json": taken, "--mode": takenValue, "-F": passed, "--fixed": passed, "-E": passed, "--exact": passed, "-T": passed, "--tilde": passed, "-C": passed, "--caret": passed,
		"-R": passed, "--recursive": passed},
	"remove": {"--mode": takenValue, "-A": passed, "--all": passed},
	"dedupe": {"--json": taken, "--mode": takenValue, "-s": passedValue, "--strategy": passedValue},
	"focus":  {"--json": taken, "--production": taken, "-A": taken, "--all": taken},
}

// readLine reads the words after `yarn`.
func readLine(args []string) line {
	var l line
	args = l.directory(args)
	for len(args) > 1 && args[0] == "workspace" {
		if l.member != "" {
			return line{}
		}
		l.member, args = args[1], args[2:]
	}
	switch {
	case slices.ContainsFunc(args, func(word string) bool { return word == "-h" || word == "--help" }):
		return line{}
	case len(args) == 0 && l.member != "":
		return line{}
	case len(args) == 0:
		l.verb = "install"
	case strings.HasPrefix(args[0], "-"):
		// Yarn takes the options of install without its name, and prints its
		// version.
		if l.member != "" || slices.Contains(words("-v --version --clipanion=definitions"), args[0]) {
			return line{}
		}
		l.verb = "install"
	case len(args) > 1 && args[0] == "workspaces" && args[1] == "focus":
		l.verb, args = "focus", args[2:]
	case forms[args[0]] != nil && args[0] != "focus":
		l.verb, args = args[0], args[1:]
	default:
		return line{}
	}
	if l.verb == "dedupe" && slices.ContainsFunc(separate(args), func(word string) bool { return word == "-c" || word == "--check" }) {
		// It compares, and writes nothing.
		return line{}
	}
	l.read(separate(args))
	return l
}

// directory takes the words in front of the command that name its directory.
func (l *line) directory(args []string) []string {
	switch {
	case len(args) > 1 && args[0] == "--cwd":
		l.dir, args = args[1], args[2:]
	case len(args) > 0 && strings.HasPrefix(args[0], "--cwd="):
		l.dir, args = args[0][len("--cwd="):], args[1:]
	case len(args) > 0 && strings.Contains(args[0], "/") && args[0][0] != '@' && args[0][0] != '-':
		l.dir, args = args[0], args[1:]
	case len(args) > 2 && args[0] == "add" && args[len(args)-2] == "--cwd":
		l.dir, args = args[len(args)-1], args[:len(args)-2]
	}
	return args
}

// separate takes apart short options written as one word, up to "--".
func separate(args []string) (out []string) {
	for i, word := range args {
		if word == "--" {
			return append(out, args[i:]...)
		}
		if len(word) > 2 && word[0] == '-' && word[1] != '-' && strings.Trim(word[1:], "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") == "" {
			for _, letter := range word[1:] {
				out = append(out, "-"+string(letter))
			}
			continue
		}
		out = append(out, word)
	}
	return out
}

func (l *line) read(args []string) {
	for i := 0; i < len(args); i++ {
		word := args[i]
		if !strings.HasPrefix(word, "-") {
			l.operands = append(l.operands, word)
			continue
		}
		name, value, attached := strings.Cut(word, "=")
		what, known := forms[l.verb][name]
		if !known {
			l.beyond = word
			return
		}
		if (what == passedValue || what == takenValue) && !attached {
			if i++; i == len(args) {
				l.beyond = word
				return
			}
			value = args[i]
		} else if attached && what != passedValue && what != takenValue {
			// --immutable=false turns the option off, for the few that are
			// written so.
			if value != "true" && value != "false" {
				l.beyond = word
				return
			}
		}
		on := !attached || value != "false"
		switch {
		case what == passed && on:
			l.options = append(l.options, name)
		case what == passed:
			l.options = append(l.options, name+"=false")
		case what == passedValue && !strings.HasPrefix(name, "--"):
			l.options = append(l.options, name, value)
		case what == passedValue:
			l.options = append(l.options, name+"="+value)
		case name == "--mode" && value == "update-lockfile":
			l.lockOnly = true
		case name == "--mode" && value == "skip-build":
			l.skipBuild = true
		case name == "--mode":
			l.beyond = "--mode=" + value
			return
		case name == "--immutable", name == "--frozen-lockfile":
			l.immutable, l.mutable = on, !on
		case name == "--json":
			l.json = on
		case name == "--production":
			l.production = on
		case name == "--all", name == "-A":
			l.all = on
		}
	}
}

// arguments is the command that writes the plan: what the caller asked, with no
// link step, so that nothing is installed and nothing of a package runs.
func (l line) arguments() []string {
	verb := l.verb
	if verb == "focus" {
		verb = "install"
	}
	args := append([]string{verb}, l.options...)
	args = append(args, "--mode=update-lockfile")
	if verb == "install" {
		return args
	}
	return append(args, l.operands...)
}

// package names. ----------------------------------------------------------------

// asked is a package the command names.
type asked struct {
	// name is the name it is installed under, and pattern says that it stands
	// for several.
	name, spec string
	pattern    bool
}

// packages reads what add and up name. why is the first word that is no package
// of a registry, a workspace or a catalog.
func (l line) packages() (named []asked, why string) {
	if l.verb != "add" && l.verb != "up" {
		return nil, ""
	}
	for _, word := range l.operands {
		if l.verb == "up" && strings.ContainsAny(word, "*?{}[]()!") {
			// Yarn fits the pattern to names the project already has.
			pattern, spec, _ := strings.Cut(word[1:], "@")
			if spec != "" && !registryRange(spec) {
				return nil, word
			}
			named = append(named, asked{name: word[:1] + pattern, spec: spec, pattern: true})
			continue
		}
		d, ok := splitIdent(word)
		switch {
		case strings.ContainsAny(word, "*?{}[]()!") && !ok:
			return nil, word
		case ok && registryRange(d.rng):
			named = append(named, asked{name: d.name, spec: d.rng})
		case !ok && projectlane.ValidPackageName(word) && !strings.Contains(word, "@") || strings.LastIndexByte(word, '@') == 0 && projectlane.ValidPackageName(word):
			named = append(named, asked{name: word})
		default:
			return nil, word
		}
	}
	return named, ""
}

// registryRange reports whether Yarn takes a range to a registry, to a
// workspace of the project or to its catalog, and nowhere else.
func registryRange(rng string) bool {
	if below, ok := strings.CutPrefix(rng, "npm:"); ok {
		if d, alias := splitIdent(below); alias {
			below = d.rng
		}
		return projectlane.IsRegistry(projectlane.ClassifySpec(below))
	}
	if strings.HasPrefix(rng, "workspace:") || strings.HasPrefix(rng, "catalog:") {
		return true
	}
	return projectlane.IsRegistry(projectlane.ClassifySpec(rng))
}
