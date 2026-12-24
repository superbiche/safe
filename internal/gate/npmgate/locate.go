package npmgate

import (
	"regexp"
	"strings"
)

// The gate's own short list of the options npm takes before the command:
// those that take a value, and the switches. npm's own reading wins when every
// option before the command is one the snapshot knows exactly.
var (
	leadingValue = set("--loglevel", "--prefix", "--cache", "--registry", "--userconfig", "--globalconfig", "--workspace", "-w",
		"--script-shell", "--node-options", "--omit", "--include", "--tag")
	leadingSwitch = set("--version", "-v", "--help", "-h", "-q", "--quiet", "--silent", "-d", "-dd", "-ddd", "--verbose", "--global",
		"-g", "--foreground-scripts", "--no-fund", "--no-audit", "--offline", "--prefer-offline", "--prefer-online", "--ignore-scripts",
		"--workspaces", "--include-workspace-root", "--no-workspaces", "--no-color", "--json")
)

func set(words ...string) map[string]bool {
	m := make(map[string]bool, len(words))
	for _, w := range words {
		m[w] = true
	}
	return m
}

// locateListed finds the command with the short lists. bad is the first
// option it cannot classify.
func locateListed(args []string) (word string, at int, bad string) {
	skip, switchValue := false, false
	for i, arg := range args {
		if skip {
			skip = false
			continue
		}
		if switchValue {
			switchValue = false
			// a bare true or false after a switch is its value (`npm --global
			// false install`); no gated command has that name
			if l := strings.ToLower(arg); l == "true" || l == "false" {
				continue
			}
		}
		switch {
		case arg == "--":
			if i+1 < len(args) {
				return args[i+1], i + 2, ""
			}
			return "", 0, ""
		case strings.HasPrefix(arg, "-") && strings.Contains(arg[1:], "="):
		case strings.HasPrefix(arg, "-") && len(arg) > 1:
			switch {
			case leadingValue[arg]:
				skip = true
			case leadingSwitch[arg]:
				switchValue = true
			default:
				return "", 0, arg
			}
		default:
			return arg, i + 1, ""
		}
	}
	return "", 0, ""
}

// locateByReading is the command word as npm reads the whole vector, when
// every option before it is one the snapshot knows exactly, so that the
// reading does not depend on an abbreviation or on a name the gate has no
// type for. Otherwise bad names the first option that is not known exactly.
func (t *Table) locateByReading(args []string) (word string, at int, bad string, abbrev bool) {
	r := t.Parse(args, false)
	if len(r.Remain) == 0 || r.RemainAt[0] == 0 {
		return "", 0, "", false
	}
	at = r.RemainAt[0]
	for i := 0; i < at-1; i++ {
		arg := args[i]
		if IsTerminator(arg) {
			return "", 0, "", false
		}
		if !strings.HasPrefix(arg, "-") || len(arg) < 2 {
			continue
		}
		name, _, _ := strings.Cut(arg, "=")
		// (a scoped or nerf-darted key, `--@scope:registry`, is one no npm
		// types: nopt reads it as an unknown name, as the reading did)
		if strings.ContainsAny(name, ":/@") {
			continue
		}
		if known, ab := t.KnownExactly(arg); !known {
			return "", 0, name, ab
		}
	}
	return r.Remain[0], at, "", false
}

var envChars = regexp.MustCompile(`^[A-Za-z0-9_.]+$`)

// Locate finds the command word of an npm command line and its 1-based
// position (0 when there is none). It refuses when an option before the
// command is one it cannot read: the command could be any word after it.
func Locate(args []string) (word string, at int, refusal *Refusal) {
	word, at, bad := locateListed(args)
	abbrev := false
	// When an option written before the command is one npm defines, npm's own
	// reading of the vector says where the command is, and it wins (`--no-color
	// always install` is install: `always` is the option's).
	if bad == "" && len(args) > 0 && strings.HasPrefix(args[0], "-") {
		w, a, b, ab := shipped.locateByReading(args)
		if b == "" && a > 0 {
			return w, a, nil
		}
		bad, abbrev = b, ab
	}
	if bad == "" {
		return word, at, nil
	}
	w, a, b, ab := shipped.locateByReading(args)
	if a > 0 {
		return w, a, nil
	}
	if b != "" {
		bad, abbrev = b, ab
	}
	shown := Clean(bad)
	if abbrev {
		return "", 0, refuse("cannot find the subcommand past '%s', which npm reaches by abbreviation and versions of npm disagree about abbreviations; to allow: write the full option name npm defines, then retry", shown)
	}
	// a name npm's option table does not hold: the way out that works is the
	// environment (npm reads npm_config_* as the same setting)
	env := strings.ReplaceAll(strings.TrimLeft(shown, "-"), "-", "_")
	if envChars.MatchString(env) {
		return "", 0, refuse("cannot find the subcommand past unrecognized flag '%s', which is not an option npm defines as far as the gate knows; to allow: pass the setting in the environment (npm_config_%s=<value> npm …), or drop the flag, then retry", shown, env)
	}
	return "", 0, refuse("cannot find the subcommand past an unrecognized flag, which is not an option npm defines as far as the gate knows; to allow: pass the setting in the environment (npm_config_<name>=<value> npm …), or drop the flag, then retry")
}
