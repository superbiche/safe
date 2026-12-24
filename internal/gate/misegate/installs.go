package misegate

import (
	"strings"
)

// The subcommands below install tools too: their own targets, or the
// configured tools that are missing. They went to mise unaudited (ticket
// 875): a command that installs without the gate leaves no trace, and looks
// like the gate let it through.
var installers = map[string]func(*run, []string) int{
	"run": (*run).gateRun, "r": (*run).gateRun,
	"watch": (*run).gateRun, "w": (*run).gateRun,
	"bootstrap": (*run).gateBootstrap, "bs": (*run).gateBootstrap,
	"shell": (*run).gateShell, "sh": (*run).gateShell,
	"env": (*run).gateEnv, "e": (*run).gateEnv,
	"en":             (*run).gateEn,
	"install-into":   (*run).gateInstallInto,
	"test-tool":      (*run).gateTestTool,
	"hook-not-found": (*run).gateNotFound,
}

// quiet are the subcommands that install nothing (mise 2026.12), with their
// aliases. Any other word is a task, which mise runs with its tools.
var quiet = words(`activate audit backends b backend backend-list bin-paths cache completion complete completions
	config cfg toml current daemons daemon deactivate deps dep prepare direnv doctor dr dotfiles dot edit fmt
	generate gen g global help hook-env implode installs latest link ln local lock ls list ls-remote list-all
	list-remote lsp mcp nix oci outdated packages pkg packslip patrons plugins p plugin plugin-list prune
	registry render-help reshim sbom search secrets self-update set ev env-vars settings shell-alias skills
	skill sponsors ssh status sync tasks t task token tool tool-alias alias aliases tool-stub trust uninstall
	unset untrust unuse rm remove usage vars version v where which asdf`)

func init() {
	subTables["shell"] = subTable{
		value:   words("-j --jobs -C --cd -E --env"),
		boolean: words("-u --unset --all --raw -h --help -q --quiet -v --verbose -vv -y --yes --locked --silent"),
	}
	subTables["env"] = subTable{
		value:   words("-s --shell --flake -C --cd -E --env -j --jobs"),
		boolean: words("-D --dotenv -J --json --json-extended --redacted --values --paths --flake --no-flake --hook -h --help -q --quiet -v --verbose -vv -y --yes --raw --locked --silent"),
	}
	subTables["en"] = subTable{
		value:   words("-s --shell -C --cd -E --env -j --jobs"),
		boolean: words("-h --help -q --quiet -v --verbose -vv -y --yes --raw --locked --silent"),
	}
	subTables["install-into"] = subTable{
		value:   words("-C --cd -E --env -j --jobs"),
		boolean: words("-h --help -q --quiet -v --verbose -vv -y --yes --raw --locked --silent"),
	}
	subTables["test-tool"] = subTable{
		value:   words("-j --jobs -C --cd -E --env"),
		boolean: words("-a --all --all-config --include-non-defined --raw -h --help -q --quiet -v --verbose -vv -y --yes --locked --silent"),
	}
}

// gateShell gates `mise shell <tool>@<version>`, which installs the version
// if it is missing.
func (r *run) gateShell(args []string) int {
	if code := r.parseSub("shell", args); code != 0 {
		return code
	}
	if has(args, "-u", "--unset") || len(r.cmd.specs) == 0 {
		return 0
	}
	return r.checkAll(r.cmd.specs, nil, false)
}

// gateEnv gates `mise env <tool>@<version>`: the tools named are installed
// first; missing configured tools are only reported.
func (r *run) gateEnv(args []string) int {
	if code := r.parseSub("env", args); code != 0 {
		return code
	}
	if len(r.cmd.specs) == 0 {
		return 0
	}
	return r.checkAll(r.cmd.specs, nil, false)
}

// gateInstallInto gates `mise install-into <tool>@<version> <path>`.
func (r *run) gateInstallInto(args []string) int {
	if code := r.parseSub("install-into", args); code != 0 {
		return code
	}
	if len(r.cmd.specs) == 0 {
		return 0
	}
	return r.checkAll(r.cmd.specs[:1], nil, false)
}

// gateEn gates `mise en [DIR]`, a subshell with the tools of DIR's
// configuration, installed when they are missing.
func (r *run) gateEn(args []string) int {
	if code := r.parseSub("en", args); code != 0 {
		return code
	}
	if len(r.cmd.specs) > 0 {
		r.record("en", "-C", r.cmd.specs[0])
	}
	return r.preflight(0, "mise en", nil)
}

// gateTestTool gates `mise test-tool`, which deletes each tool it tests and
// installs it again: every configured tool with --all-config.
func (r *run) gateTestTool(args []string) int {
	if code := r.parseSub("test-tool", args); code != 0 {
		return code
	}
	if has(args, "-a", "--all") {
		return r.refuse("safe: BLOCKED mise test-tool — --all installs every tool of the registry, which cannot be audited one by one; name the tools to test, or use --all-config; details: safe explain")
	}
	if has(args, "--all-config") {
		return r.preflight(2, "mise test-tool --all-config", r.cmd.specs)
	}
	if len(r.cmd.specs) == 0 {
		return 0
	}
	return r.checkAll(r.cmd.specs, nil, false)
}

// gateNotFound gates the shell's command-not-found hook, which installs a
// missing configured tool unless not_found_auto_install is false.
func (r *run) gateNotFound([]string) int {
	if !r.autoInstall("not_found_auto_install") {
		return 0
	}
	return r.preflight(0, "the command-not-found hook", nil)
}

// gateTask gates a task run by its name alone: mise installs the missing
// configured tools first unless task.run_auto_install is false.
func (r *run) gateTask(tools []string) int {
	if !r.autoInstall("task.run_auto_install") {
		return r.checkTargets(tools)
	}
	return r.preflight(0, "a task run", tools)
}

// runValue are the value flags of run and watch. Their grammar is large and
// grows with each release, so a flag safe does not know is stepped over: it
// cannot add a target, which comes from the configuration or -t. The flags
// before the task name are read; the words after it are the task's.
var runValue = words(`--affected-base --affected-head --at --at-setup -C --cd -j --jobs --on -o --output --report-file
	--secrets -s --shell -t --tool --matrix --allow-env --allow-net --allow-read --allow-write --allow-unix
	--task-cache --tag --timeout --shard --retry --lock-timeout -E --env
	-g --glob --on-busy-update --signal --stop-signal --stop-timeout --map-signal -d --debounce --delay-run
	--project-origin -w --watch -W --watch-non-recursive -F --watch-file -e --exts -f --filter --filter-file
	-J --filter-prog -i --ignore --ignore-file --fs-events --color --emit-events-to --watchexec-env --wrap-process`)

// gateRun gates run and watch.
func (r *run) gateRun(args []string) int {
	var tools []string
	skip := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" || !strings.HasPrefix(arg, "-") {
			break
		}
		flag, value, eq := strings.Cut(arg, "=")
		if !eq && runValue[flag] {
			if i+1 >= len(args) {
				return r.refuse("safe: BLOCKED mise run — flag '%s' is missing its value; details: safe explain", flag)
			}
			i++
			value = args[i]
		}
		switch flag {
		case "-C", "--cd", "-E", "--env":
			r.record("run", flag, value)
		case "-t", "--tool":
			tools = append(tools, value)
		case "--skip-tools":
			skip = true
		case "--at":
			return r.refuse("safe: BLOCKED mise run — '--at' runs the tasks with the configuration of another revision, which cannot be enumerated before it runs; check out that revision and run there; details: safe explain")
		case "-n", "--dry-run", "-h", "--help":
			return 0
		}
	}
	if skip {
		return r.checkTargets(tools)
	}
	return r.gateTask(tools)
}

// bootstrapValue are the value flags of bootstrap.
var bootstrapValue = words("--from --adopt --keep-local --from-dir --config-dir --only --skip -C --cd -E --env -j --jobs")

// gateBootstrap gates bootstrap, whose tools part is `mise install` (and
// `mise upgrade` with --upgrade) of the configured tools.
func (r *run) gateBootstrap(args []string) int {
	mode := 0
	var only, skip []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") {
			// A subcommand manages one other part; pull converges this host
			// with a configuration repository safe cannot read first.
			if arg == "pull" {
				return r.refuse("safe: BLOCKED mise bootstrap pull — it applies a configuration repository that safe cannot enumerate before it runs; clone it, then run mise bootstrap in it; details: safe explain")
			}
			return 0
		}
		flag, value, eq := strings.Cut(arg, "=")
		if !eq && bootstrapValue[flag] {
			if i+1 >= len(args) {
				return r.refuse("safe: BLOCKED mise bootstrap — flag '%s' is missing its value; details: safe explain", flag)
			}
			i++
			value = args[i]
		}
		switch flag {
		case "-C", "--cd", "-E", "--env":
			r.record("bootstrap", flag, value)
		case "--from", "--adopt", "--config-dir":
			return r.refuse("safe: BLOCKED mise bootstrap — '%s' installs the tools of a configuration safe cannot enumerate before it runs; clone it, then run mise bootstrap in it; details: safe explain", flag)
		case "--upgrade":
			mode = 1
		case "--only":
			only = append(only, strings.Split(value, ",")...)
		case "--skip":
			skip = append(skip, strings.Split(value, ",")...)
		}
	}
	if len(only) > 0 && !contains(only, "tools") || contains(skip, "tools") {
		return 0
	}
	return r.preflight(mode, "mise bootstrap", nil)
}

// preflight audits the configured tools an operation fetches, and the
// targets named beside them.
func (r *run) preflight(mode int, what string, targets []string) int {
	configured, code := r.collect(mode, what)
	if code != 0 {
		return code
	}
	if len(targets) == 0 {
		if len(configured) == 0 {
			return 0
		}
		return r.checkAll(configured, nil, true)
	}
	if code := r.loadOverlay(); code != 0 {
		return code
	}
	r.released = nil
	for i, spec := range append(append([]string(nil), targets...), configured...) {
		if code := r.checkSpec(spec, i >= len(targets), ""); code != 0 {
			return code
		}
	}
	r.flushReleased()
	return 0
}

func (r *run) checkTargets(targets []string) int {
	if len(targets) == 0 {
		return 0
	}
	return r.checkAll(targets, nil, false)
}

func has(args []string, flags ...string) bool {
	for _, arg := range args {
		if arg == "--" {
			return false
		}
		if contains(flags, arg) {
			return true
		}
	}
	return false
}

func contains(list []string, word string) bool {
	for _, w := range list {
		if w == word {
			return true
		}
	}
	return false
}
