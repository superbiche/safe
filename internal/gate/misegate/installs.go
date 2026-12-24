package misegate

import (
	"slices"
	"strings"
)

// The subcommands below install tools too: their own targets, the configured
// tools that are missing, or the plugins behind them. Each was seen to start an install with
// mise 2026.12.15. A command that installs without the gate leaves no trace,
// and looks like the gate let it through.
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
	"tool-stub":      (*run).gateToolStub,
	"asdf":           (*run).gateAsdf,
	"tasks":          (*run).gateTasks, "t": (*run).gateTasks,
	"deps": (*run).gateProject, "dep": (*run).gateProject, "prepare": (*run).gateProject,
	"plugins": (*run).gatePluginCommand, "plugin": (*run).gatePluginCommand, "p": (*run).gatePluginCommand,
	"latest": (*run).gateVersions, "ls-remote": (*run).gateVersions, "list-remote": (*run).gateVersions, "list-all": (*run).gateVersions,
	"lock":    (*run).gateLock,
	"daemons": (*run).gateDaemons, "daemon": (*run).gateDaemons,
}

// quiet are the subcommands that install nothing (mise 2026.12), with their
// aliases. Any other word is a task, which mise runs with its tools.
var quiet = words(`activate audit backends b backend backend-list bin-paths cache completion complete completions
	config cfg toml current deactivate direnv doctor dr dotfiles dot edit fmt
	generate gen g global help hook-env implode installs link ln local ls list
	lsp mcp nix oci outdated packages pkg packslip patrons plugin-list prune
	registry render-help reshim sbom search secrets self-update set ev env-vars settings shell-alias skills
	skill sponsors ssh status sync task token tool tool-alias alias aliases trust uninstall
	unset untrust unuse rm remove usage vars version v where which`)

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
	if has(args, "-u", "--unset") {
		return 0
	}
	return r.audit(targetsOf(r.cmd.specs, nil, false))
}

// gateEnv gates `mise env <tool>@<version>`: the tools named are installed
// first; missing configured tools are only reported.
func (r *run) gateEnv(args []string) int {
	if code := r.parseSub("env", args); code != 0 {
		return code
	}
	return r.audit(targetsOf(r.cmd.specs, nil, false))
}

// gateInstallInto gates `mise install-into <tool>@<version> <path>`.
func (r *run) gateInstallInto(args []string) int {
	if code := r.parseSub("install-into", args); code != 0 {
		return code
	}
	if len(r.cmd.specs) == 0 {
		return 0
	}
	return r.audit(targetsOf(r.cmd.specs[:1], nil, false))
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
	if !r.autoInstall("auto_install") {
		return r.audit(nil)
	}
	return r.preflight(0, "mise en")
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
		return r.preflight(2, "mise test-tool --all-config", targetsOf(r.cmd.specs, nil, false)...)
	}
	return r.audit(targetsOf(r.cmd.specs, nil, false))
}

// gateTasks gates `mise tasks run`, which is `mise run`. The other
// subcommands of tasks only read or write definitions.
func (r *run) gateTasks(args []string) int {
	for i, arg := range args {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if arg == "run" || arg == "r" {
			r.runAt = i + 1
			return r.gateRun(args[i+1:])
		}
		return 0
	}
	return 0
}

// gateAsdf gates the asdf names plugins call: `asdf install NAME VERSION`
// installs one tool, any other install is mise's.
func (r *run) gateAsdf(args []string) int {
	if len(args) == 0 || args[0] != "install" {
		return 0
	}
	if len(args) == 3 && !strings.HasPrefix(args[1], "-") && !strings.HasPrefix(args[2], "-") {
		return r.audit([]target{{spec: args[1] + "@" + args[2]}})
	}
	return r.gateInstall("install", args[1:])
}

// gateProject gates `mise deps`, which installs the missing configured tools
// before it runs the package managers of the project.
func (r *run) gateProject(args []string) int {
	r.context(args)
	return r.preflight(0, "mise deps")
}

// gateDaemons gates the daemons commands that start a program with the tools
// of the project.
func (r *run) gateDaemons(args []string) int {
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if arg == "start" || arg == "restart" {
			r.context(args)
			return r.preflight(0, "mise daemons "+arg)
		}
		return 0
	}
	return 0
}

// context records the flags that select a configuration, wherever they are
// among the words of a subcommand.
func (r *run) context(args []string) {
	for i := 0; i < len(args) && args[i] != "--"; i++ {
		flag, value, eq := strings.Cut(args[i], "=")
		switch flag {
		case "-C", "--cd", "-E", "--env":
			if !eq {
				if i++; i >= len(args) {
					return
				}
				value = args[i]
			}
			r.record("", flag, value)
		}
	}
}

// gateNotFound gates the shell's command-not-found hook, which installs a
// missing configured tool unless not_found_auto_install is false.
func (r *run) gateNotFound([]string) int {
	if !r.autoInstall("not_found_auto_install") {
		return 0
	}
	// Its other setting, off by default and absent from older releases, lets
	// it install any tool of the registry that has a program of that name.
	// Which tool that is, only mise knows.
	if value, err := r.setting("not_found_auto_install_registry"); err == nil && value == "true" {
		return r.refuse("safe: BLOCKED mise hook-not-found — not_found_auto_install_registry lets mise install a registry tool for any missing command, and safe cannot tell which one; to allow: set it to false, then name the tool (mise use <tool>@<version>); details: safe explain")
	}
	return r.preflight(0, "the command-not-found hook")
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
	var tools, words []string
	skip := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			words = args[i+1:]
			break
		}
		if !strings.HasPrefix(arg, "-") {
			words = args[i:]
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
		case "--no-deps":
			r.noDeps = true
		case "-n", "--dry-run", "-h", "--help":
			r.noDeps = true
			return 0
		}
	}
	r.tools, r.taskNames = tools, taskNames(words)
	if skip {
		return r.audit(targetsOf(tools, nil, false))
	}
	return r.gateTask(words, tools)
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
			r.noDeps = true
			if arg == "plugins" && slices.Contains(args[i+1:], "apply") {
				r.context(args)
				return r.gatePlugins(nil, "bootstrap.plugins")
			}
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
	runs := func(part string) bool {
		return (len(only) == 0 || slices.Contains(only, part)) && !slices.Contains(skip, part)
	}
	r.noDeps = !runs("task")
	if runs("plugins") {
		if code := r.gatePlugins(nil, "bootstrap.plugins"); code != 0 {
			return code
		}
	}
	if !runs("tools") {
		if runs("task") {
			return r.audit(nil)
		}
		return 0
	}
	return r.preflight(mode, "mise bootstrap")
}

// preflight audits the targets given and the configured tools an operation
// fetches.
func (r *run) preflight(mode int, what string, targets ...target) int {
	configured, code := r.collect(mode, what)
	if code != 0 {
		return code
	}
	return r.audit(append(targets, targetsOf(configured, nil, true)...))
}

func has(args []string, flags ...string) bool {
	for _, arg := range args {
		if arg == "--" {
			return false
		}
		if slices.Contains(flags, arg) {
			return true
		}
	}
	return false
}
