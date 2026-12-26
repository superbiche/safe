package misegate

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// The tables below are mise's own (`mise --help`, `mise <sub> --help`). A
// value flag consumes the next word; a switch steps over; any other flag is
// refused: what safe cannot parse could hide a target or a scope.
var (
	topValue = words("-C --cd -E --env -j --jobs --output --log-level")
	topBool  = words("-q --quiet -v --verbose -vv -y --yes --no-config --no-env --no-hooks --raw --locked --silent --debug --trace -V --version -h --help")
)

// subTable is the flag grammar of one gated subcommand.
type subTable struct {
	value, boolean map[string]bool
	// refuse lists flags that change which configuration is enumerated.
	refuse map[string]bool
	// interactive lists flags that open a picker safe never sees.
	interactive map[string]bool
	mode        int // the rows a bare form can fetch, see selectRows
}

var subTables = map[string]subTable{
	"install": {
		value:   words("-j --jobs --minimum-release-age --shared -C --cd -E --env"),
		boolean: words("-f --force -n --dry-run -v --verbose -vv --dry-run-code --raw --system -q --quiet -y --yes --locked --silent -h --help"),
		refuse:  words("--monorepo"),
	},
	"upgrade": {
		value:       words("-j --jobs -x --exclude --minimum-release-age -C --cd -E --env"),
		boolean:     words("-n --dry-run --dry-run-code --raw -q --quiet -v --verbose -vv -y --yes --locked --silent -h --help"),
		interactive: words("-i --interactive"),
		refuse:      words("--monorepo --inactive --local"),
		mode:        1,
	},
	"use": {
		value:   words("-e --env -j --jobs -p --path --remove --minimum-release-age --tool-option --postinstall -C --cd"),
		boolean: words("-f --force -g --global -n --dry-run --dry-run-code --fuzzy --pin --raw -q --quiet -v --verbose -vv -y --yes --locked --silent -h --help"),
	},
	"exec": {
		value:   words("-j --jobs --allow-env --allow-net --allow-read --allow-write -C --cd -E --env"),
		boolean: words("--deny-all --deny-env --deny-net --deny-read --deny-write --fresh-env --no-deps --raw -q --quiet -v --verbose -vv -y --yes --locked --silent -h --help"),
	},
}

func words(list string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.Fields(list) {
		out[w] = true
	}
	return out
}

// clap counts verbosity: -v, -vv, -vvv...
var verbosity = regexp.MustCompile(`\A-v+\z`)

// subcommand is a parsed gated subcommand.
type subcommand struct {
	name     string
	specs    []string
	specOpts []string // the --tool-option keys bound to each spec, comma-joined
	pending  []string // keys waiting for the tool that follows them
	inner    []string // the command behind exec --
	exclude  []string
	mode     int
	remove   bool // use --remove: removal installs nothing
	minAge   bool // --minimum-release-age: mise picks an older release
	bump     bool // upgrade --bump: every target moves to its latest release
}

func (r *run) say(format string, args ...any) {
	r.g.Say(fmt.Sprintf(format, args...))
}

func (r *run) refuse(format string, args ...any) int {
	r.say(format, args...)
	return 100
}

// infra refuses for breakage of safe or mise, which is never a verdict on
// a package.
func (r *run) infra(format string, args ...any) int {
	return r.refuse("safe: BLOCKED mise — %s; this is safe/mise infrastructure breakage, not a package verdict — run safe doctor; details: safe explain", fmt.Sprintf(format, args...))
}

// top reads the flags before the subcommand. -C, -E and the switches that
// disable configuration go into every query, or safe would enumerate a
// configuration the delegate never loads.
func (r *run) top(args []string) Outcome {
	sub := -1
	for i := 0; i < len(args); {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") {
			sub = i
			break
		}
		if verbosity.MatchString(arg) {
			r.flags = append(r.flags, arg)
			i++
			continue
		}
		if base, value, eq := strings.Cut(arg, "="); eq {
			if !topValue[base] {
				return Outcome{Code: r.refuse("safe: BLOCKED mise — unrecognized leading flag '%s' hides the subcommand; details: safe explain", base)}
			}
			r.record("", base, value)
			i++
			continue
		}
		if topValue[arg] {
			if i+1 >= len(args) {
				return Outcome{Code: r.refuse("safe: BLOCKED mise — flag '%s' is missing its value; details: safe explain", arg)}
			}
			r.record("", arg, args[i+1])
			i += 2
			continue
		}
		if !topBool[arg] {
			return Outcome{Code: r.refuse("safe: BLOCKED mise — unrecognized leading flag '%s' hides the subcommand (rewrite as --flag=value); details: safe explain", arg)}
		}
		switch arg {
		case "--no-config", "--no-env", "--no-hooks":
			r.ctx = append(r.ctx, arg)
		default:
			r.flags = append(r.flags, arg)
		case "-h", "--help":
			// A leading help prints and installs nothing, whatever follows.
			// --version does not: `mise --version install x` installs.
			return Outcome{}
		}
		i++
	}
	if sub < 0 {
		return Outcome{}
	}
	name, rest := args[sub], args[sub+1:]
	// The words after a task name are the task's: a --help there does not
	// keep mise from installing the task's tools.
	if !taskLike(name) && noop(name, rest) {
		return Outcome{}
	}
	r.verb = name
	if code := r.dispatch(name, rest); code != 0 {
		return Outcome{Code: code}
	}
	providers, changed, code := r.providers(args, sub)
	if len(r.rewrites) > 0 && code == 0 {
		if changed == nil {
			changed = slices.Clone(args)
		} else {
			changed = slices.Clone(changed)
		}
		r.applyRewrites(name, changed, sub)
	}
	if r.gated && code == 0 {
		if changed == nil {
			changed = args
		}
		// The command is the end of the line in both.
		before := changed[:len(changed)-len(r.cmd.inner)]
		changed = append(slices.Clone(before), r.g.Gated(r.cmd.inner)...)
	}
	return Outcome{Code: code, Gated: code == 0, Args: changed, Providers: providers}
}

// applyRewrites replaces translated CLI `@latest` tool specs in args[sub+1:],
// skipping flags and their values and stopping before `exec --`.
func (r *run) applyRewrites(verb string, args []string, sub int) {
	canonical := verb
	switch verb {
	case "i":
		canonical = "install"
	case "up":
		canonical = "upgrade"
	case "u":
		canonical = "use"
	case "x":
		canonical = "exec"
	}
	table, ok := subTables[canonical]
	if !ok {
		return
	}
	for i := sub + 1; i < len(args); {
		arg := args[i]
		if canonical == "exec" && arg == "--" {
			return
		}
		if !strings.HasPrefix(arg, "-") {
			if pinned, ok := r.rewrites[arg]; ok {
				args[i] = pinned
			}
			i++
			continue
		}
		base, _, eq := strings.Cut(arg, "=")
		if !eq && table.value[base] {
			i += 2
			continue
		}
		i++
	}
}

func (r *run) dispatch(name string, rest []string) int {
	switch name {
	case "install", "i":
		return r.gateInstall("install", rest)
	case "upgrade", "up":
		return r.gateInstall("upgrade", rest)
	case "use", "u":
		return r.gateUse(rest)
	case "exec", "x":
		return r.gateExec(rest)
	}
	if installs, ok := installers[name]; ok {
		return installs(r, rest)
	}
	if quiet[name] {
		return 0
	}
	// Any other word is a task: `mise <task>` is `mise run <task>`.
	return r.gateTask(append([]string{name}, rest...), nil)
}

// noop is true for help, version and dry runs: mise prints or plans and
// installs nothing. Flags after -- belong to the inner command.
func noop(sub string, args []string) bool {
	for _, arg := range args {
		if arg == "--" {
			return false
		}
		switch arg {
		case "-h", "--help", "-V", "--version":
			return true
		}
		if dryRun(arg) && dryRunSubs[sub] {
			return true
		}
		// These say what mise deps would run.
		if (arg == "--list" || arg == "--explain") && (sub == "deps" || sub == "dep" || sub == "prepare") {
			return true
		}
	}
	return false
}

var dryRunSubs = words("install i upgrade up use u bootstrap bs deps dep prepare lock")

// taskLike is true for run, watch, a tool stub and a task named alone: the
// words after the name of the task or the file are not mise's.
func taskLike(sub string) bool {
	switch sub {
	case "run", "r", "watch", "w", "tasks", "t", "tool-stub":
		return true
	case "install", "i", "upgrade", "up", "use", "u", "exec", "x":
		return false
	}
	_, installs := installers[sub]
	return !installs && !quiet[sub]
}

func dryRun(arg string) bool {
	base, _, _ := strings.Cut(arg, "=")
	return base == "-n" || base == "--dry-run" || base == "--dry-run-code"
}

// record notes what a recognized value flag means for the audit. Being in
// a table only means safe can parse a flag: one that changes the targets or
// the version must change what safe audits.
func (r *run) record(sub, flag, value string) int {
	switch flag {
	case "-C", "--cd":
		r.ctx = append(r.ctx, "-C", value)
		r.dir = value
	case "-E", "--env":
		r.ctx = append(r.ctx, "-E", value)
	case "-e":
		// use -e selects the configuration environment, as -E does.
		if sub == "use" {
			r.ctx = append(r.ctx, "-E", value)
		}
	case "-x", "--exclude":
		// mise will not touch these: auditing them would block an install
		// that is not happening.
		r.cmd.exclude = append(r.cmd.exclude, value)
	case "--minimum-release-age":
		r.cmd.minAge = true
	case "--tool-option":
		// The option binds to the tool that follows; its key is classified
		// like a bracket option, its value reaches mise untouched.
		key, _, eq := strings.Cut(value, "=")
		if !eq || !optionKey.MatchString(key) {
			return r.refuse("safe: BLOCKED mise %s — malformed --tool-option '%s' (expected KEY=VALUE); details: safe explain", sub, value)
		}
		r.cmd.pending = append(r.cmd.pending, key)
	case "--postinstall":
		// A command run after the install: an installer argument safe
		// cannot model, classified as an option of its own.
		r.cmd.pending = append(r.cmd.pending, "postinstall")
	}
	return 0
}

var optionKey = regexp.MustCompile(`\A[A-Za-z0-9_-]+\z`)

// parseSub reads the words after install, upgrade, use or exec.
func (r *run) parseSub(sub string, args []string) int {
	table := subTables[sub]
	r.cmd = subcommand{name: sub, mode: table.mode}
	for i := 0; i < len(args); {
		arg := args[i]
		if sub == "exec" && arg == "--" {
			r.cmd.inner = slices.Clone(args[i+1:])
			break
		}
		if !strings.HasPrefix(arg, "-") {
			r.cmd.specs = append(r.cmd.specs, arg)
			r.cmd.specOpts = append(r.cmd.specOpts, strings.Join(r.cmd.pending, ","))
			r.cmd.pending = nil
			i++
			continue
		}
		base, value, eq := strings.Cut(arg, "=")
		switch {
		case base == "-c" || base == "--command":
			if sub == "exec" {
				return r.refuse("safe: BLOCKED mise exec — '-c' hides the command in a shell string that cannot be audited; rerun as: mise exec -- <command> [args...]; details: safe explain")
			}
			return r.refuse("safe: BLOCKED mise %s — unrecognized flag '%s'; details: safe explain", sub, arg)
		case table.interactive[base]:
			return r.refuse("safe: BLOCKED mise %s — interactive selection cannot be audited; rerun naming each tool with an exact version, e.g. mise %s <tool>@<version>; details: safe explain", sub, sub)
		case table.refuse[base]:
			return r.refuse("safe: BLOCKED mise %s — '%s' changes which configuration is enumerated and cannot be audited faithfully; rerun without it (per-directory -C/--cd is supported); details: safe explain", sub, base)
		case sub == "upgrade" && (arg == "-l" || arg == "--bump"):
			// --bump moves even an exact pin, to the latest release.
			r.cmd.mode, r.cmd.bump = 2, true
			i++
			continue
		case sub == "install" && (arg == "-f" || arg == "--force"):
			// --force refetches what mise reports as installed.
			r.cmd.mode = 2
			i++
			continue
		}
		if base == "--remove" {
			r.cmd.remove = true
		}
		if verbosity.MatchString(arg) {
			i++
			continue
		}
		if eq {
			if !table.value[base] {
				return r.refuse("safe: BLOCKED mise %s — unrecognized flag '%s'; details: safe explain", sub, base)
			}
			if code := r.record(sub, base, value); code != 0 {
				return code
			}
			i++
			continue
		}
		if table.value[arg] {
			if i+1 >= len(args) {
				return r.refuse("safe: BLOCKED mise %s — flag '%s' is missing its value; details: safe explain", sub, arg)
			}
			if code := r.record(sub, arg, args[i+1]); code != 0 {
				return code
			}
			i += 2
			continue
		}
		if table.boolean[arg] {
			i++
			continue
		}
		return r.refuse("safe: BLOCKED mise %s — unrecognized flag '%s' (rewrite a value flag as --flag=value if safe lags mise); details: safe explain", sub, arg)
	}
	if len(r.cmd.pending) > 0 {
		return r.refuse("safe: BLOCKED mise %s — --tool-option/--postinstall with no following tool cannot be attributed; put each option before the tool it applies to; details: safe explain", sub)
	}
	return 0
}
