package setup

import (
	"errors"
	"slices"
	"strings"

	"github.com/superbiche/safe/share"
)

const rootUsage = `[--home-dir D] [--bin-dir D] [--config-dir D] [--data-dir D] [--completions-dir D] [--zshrc F] [--cache-dir D] [--agent-skill-dir D]...`

const installUsage = `usage: ./install.sh [--all] [--run] [--audit] [--wrappers] [--no-wrappers] [--review-timer] [--tools-scan-timer] [--agent-skills] [--uninstall]
                    ` + rootUsage + `
                    [--checkout D] [--go-cache-dir D] [--print-record]

Default is --all. --review-timer also installs and enables the weekly review of
stale host-allow grants as a systemd user timer. --tools-scan-timer does so for
the daily scan of the tools mise installed, which publishes its advisories to
~/Sync/state/tool-vulns. The agent skill is installed to
~/.local/share/safe/skills/safe on every run. --agent-skills also links it into
~/.claude/skills and ~/.codex/skills, for each harness that is there, and never
over an entry safe did not make.

The roots (home, bin, config, data, completions, cache, zshrc) are the defaults
of the passwd home: ~/.local/bin, ~/.config/safe, ~/.local/share/safe, ...
Another layout is given as arguments, never by a variable or by HOME. The
installer writes the roots to safe-roots beside the programs, where every
program of safe reads them. --print-record prints that record and writes
nothing. Changing the roots of an installation needs a typed confirmation at an
operator terminal (exit 102 anywhere else).

--checkout names the checkout that later releases are followed from: the one
install.sh is in, when it is not given.
`

const uninstallUsage = `usage: ./uninstall.sh [--all|--purge]
                      ` + rootUsage + `

Removes the programs of safe, its wrappers and links, its skills and its timers,
and gives every tool that was moved aside its place back. --all and --purge also
remove the configuration, data and cache roots with everything in them; roots
that are not the defaults are listed first and need a typed confirmation at an
operator terminal. The roots are those of the record safe-roots beside the
programs, unless an argument names another.
`

var errUsage = errors.New("usage")

type options struct {
	given     map[string]string // the roots given as arguments, by their key in the record
	skillDirs []string
	checkout  string

	run, audit, wrappers    bool
	reviewTimer, scanTimer  bool
	completions, skills     bool
	help, printRecord, wipe bool
}

var rootOptions = map[string]string{
	"--home-dir": "home", "--bin-dir": "bin", "--config-dir": "config", "--data-dir": "data",
	"--completions-dir": "completions", "--cache-dir": "cache", "--zshrc": "zshrc",
}

func readOptions(args []string, installing bool) (options, error) {
	opt := options{given: map[string]string{}}
	chosen := false
	for i := 0; i < len(args); i++ {
		name := args[i]
		key := rootOptions[name]
		if key != "" || slices.Contains([]string{"--agent-skill-dir", "--checkout", "--go-cache-dir"}, name) {
			if i++; i >= len(args) {
				return opt, errUsage
			}
			path, err := absolute(name, args[i])
			if err != nil {
				return opt, err
			}
			switch {
			case key != "":
				opt.given[key] = path
			case name == "--agent-skill-dir":
				opt.skillDirs = append(opt.skillDirs, path)
			case name == "--checkout":
				opt.checkout = path
			}
			// --go-cache-dir was for the build.
			continue
		}
		switch {
		case name == "-h" || name == "--help":
			opt.help = true
			return opt, nil
		case name == "--uninstall" && !installing:
			// install.sh passes its own option on.
		case (name == "--all" || name == "--purge") && !installing:
			opt.wipe = true
		case !installing:
			return opt, errUsage
		case name == "--print-record":
			opt.printRecord = true
		default:
			if !opt.component(name) {
				return opt, errUsage
			}
			chosen = true
		}
	}
	if !chosen {
		opt.component("--all")
	}
	return opt, nil
}

// component reads an option that selects what is installed.
func (o *options) component(name string) bool {
	switch name {
	case "--all":
		o.run, o.audit, o.wrappers = true, true, true
	case "--no-wrappers":
		o.run, o.audit, o.wrappers = true, true, false
	case "--run":
		o.run = true
	case "--audit":
		o.audit = true
	case "--wrappers":
		o.wrappers = true
	case "--review-timer":
		o.reviewTimer = true
	case "--tools-scan-timer":
		o.scanTimer = true
	case "--with-completions":
		o.completions = true
	case "--agent-skills":
		o.skills = true
	default:
		return false
	}
	return true
}

// components are the options that select the same again.
func (o options) components() []string {
	var list []string
	for _, c := range []struct {
		name string
		on   bool
	}{
		{"--run", o.run}, {"--audit", o.audit}, {"--wrappers", o.wrappers}, {"--review-timer", o.reviewTimer},
		{"--tools-scan-timer", o.scanTimer}, {"--with-completions", o.completions}, {"--agent-skills", o.skills},
	} {
		if c.on {
			list = append(list, c.name)
		}
	}
	return list
}

// absolute refuses a path that the record, a wrapper or a unit could not hold
// as one line, and drops the slashes at its end: with one, a recursive removal
// would follow a link.
func absolute(name, path string) (string, error) {
	if !strings.HasPrefix(path, "/") || strings.ContainsFunc(path, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return "", refuse("%s needs an absolute path without control characters, got '%s'", name, path)
	}
	if trimmed := strings.TrimRight(path, "/"); trimmed != "" {
		return trimmed, nil
	}
	return "/", nil
}

// systemTool is a row of share/tools.list that is looked up in the system
// directories. start is a tool no program of safe starts without.
type systemTool struct {
	name, feature string
	start         bool
}

func systemTools() []systemTool {
	var list []systemTool
	for line := range strings.Lines(share.Tools()) {
		field := strings.Split(strings.TrimSuffix(line, "\n"), "\t")
		if len(field) >= 7 && field[1] == "plain" {
			list = append(list, systemTool{field[0], field[5], field[4] == "start"})
		}
	}
	return list
}
