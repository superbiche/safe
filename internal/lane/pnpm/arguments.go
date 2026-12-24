package pnpm

import (
	"slices"
	"strings"
)

// verbs are the words pnpm 11 and 12 have for the commands of the lane.
var verbs = map[string]string{
	"install": "install", "i": "install",
	"add":    "add",
	"update": "update", "up": "update", "upgrade": "update",
	"remove": "remove", "rm": "remove", "uninstall": "remove", "un": "remove", "uni": "remove",
	"dedupe": "dedupe", "prune": "prune",
	"ci": "ci", "clean-install": "ci", "ic": "ci", "install-clean": "ci",
	"install-test": "install-test", "it": "install-test",
}

// commandLine is a pnpm command as the lane reads it. pnpm takes its options
// anywhere on the line.
type commandLine struct {
	// verb is the command by its full name, empty for one the lane does not
	// know.
	verb string
	// dir is the value of --dir.
	dir    string
	global bool
	// projected are the options of the resolution alone, both those that the
	// frozen install gets as well.
	projected, both []string
	specs           []string
	// prod, dev and noOptional select the groups a frozen install puts down.
	prod, dev, noOptional bool
	// frozen: the command asks for the lockfile as it is; resolve: for a new
	// resolution though the lockfile fits.
	frozen, notFrozen, resolve bool
	lockOnly, dryRun, alone    bool
	// widened are the selections of an install, which the lane does for the
	// whole workspace.
	widened []string
	// refused is the first word the lane cannot carry.
	refused string
}

// valued are the options whose value is the next word when there is no "=".
var valued = []string{"-C", "--dir", "-F", "--filter", "--filter-prod", "--reporter", "--loglevel", "--workspace-concurrency", "--network-concurrency",
	"--child-concurrency", "--depth", "--save-catalog-name", "--allow-build", "--registry", "--store-dir", "--state-dir", "--cache-dir", "--node-linker",
	"--lockfile-dir", "--virtual-store-dir", "--modules-dir", "--cpu", "--os", "--libc", "--npmrc-auth-file", "--userconfig", "--env-file", "--tag", "--package-import-method",
	"--hoist-pattern", "--public-hoist-pattern", "--test-pattern", "--changed-files-ignore-pattern", "--fetch-timeout", "--fetch-retries", "--pnpr-server", "--workspace-packages"}

// without are options that change what pnpm prints, or how fast or from where
// it fetches, and nothing in the result. The lane makes every tree anew in its
// own store, which is what --force and --prefer-offline are about.
var without = []string{"--reporter", "--loglevel", "--silent", "-s", "--color", "--no-color", "--stream", "--aggregate-output", "--use-stderr", "--yes", "-y",
	"--workspace-concurrency", "--network-concurrency", "--child-concurrency", "--fetch-timeout", "--fetch-retries", "--prefer-offline", "--no-prefer-offline", "--no-offline", "--force", "--ignore-scripts"}

var (
	selects = []string{"add", "update", "remove"}
	saves   = map[string][]string{
		"add": {"-P", "--save-prod", "-D", "--save-dev", "-O", "--save-optional", "--save-peer", "-E", "--save-exact", "--no-save-exact", "--save", "--save-catalog", "--save-catalog-name",
			"--workspace", "-W", "--ignore-workspace-root-check", "--save-workspace-protocol", "--no-save-workspace-protocol"},
		"update": {"-L", "--latest", "-P", "--prod", "-D", "--dev", "--no-optional", "-E", "--save-exact", "--no-save-exact", "--no-save", "--save", "--depth", "--workspace"},
		"remove": {"-P", "--save-prod", "-D", "--save-dev", "-O", "--save-optional"},
	}
	settingFlags = []string{"--strict-peer-dependencies", "--no-strict-peer-dependencies", "--auto-install-peers", "--no-auto-install-peers", "--shamefully-hoist", "--no-shamefully-hoist"}
)

// Covers names the pnpm command the lane judges, or nothing. pnpm import writes
// a lockfile and installs nothing: the next install judges it. A global command
// has no project.
func Covers(args []string) string {
	if line := parse(args); !line.global {
		return line.verb
	}
	return ""
}

func parse(args []string) (c commandLine) {
	refuse := func(what string) {
		if c.refused == "" {
			c.refused = what
		}
	}
	type option struct{ name, value, written string }
	var options []option
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			c.specs = append(c.specs, args[i+1:]...)
			if slices.ContainsFunc(args[i+1:], func(arg string) bool { return strings.HasPrefix(arg, "-") }) {
				refuse("a package whose name starts with a dash")
			}
			break
		}
		if len(arg) < 2 || arg[0] != '-' {
			if c.verb == "" && len(c.specs) == 0 {
				if c.verb = verbs[arg]; c.verb == "" {
					return c
				}
			} else {
				c.specs = append(c.specs, arg)
			}
			continue
		}
		name, value, has := strings.Cut(arg, "=")
		if !has && slices.Contains(valued, name) {
			if i++; i == len(args) {
				refuse("the option " + name + " without its value")
				break
			}
			value, arg = args[i], name+"="+args[i]
		}
		options = append(options, option{name, value, arg})
	}
	if c.verb == "install" && len(c.specs) > 0 {
		c.verb = "add"
	}
	for _, o := range options {
		on := o.value == "" || o.value == "true"
		boolean := on || o.value == "false"
		switch name := o.name; {
		case name == "-g" || name == "--global":
			c.global = c.global || on
		case name == "-C" || name == "--dir":
			c.dir = o.value
		case name == "--ignore-scripts" && !on:
			refuse("the option --ignore-scripts=" + o.value + " (the lane installs with scripts off)")
		case slices.Contains(without, name):
		case name == "-r" || name == "--recursive":
			// Alone, pnpm changes the one project the command is in.
			if slices.Contains(selects, c.verb) {
				c.projected = append(c.projected, "--recursive")
			}
		case name == "-w" || name == "--workspace-root":
			c.projected = append(c.projected, "--workspace-root")
		case name == "--filter" || name == "-F" || name == "--filter-prod" || name == "--fail-if-no-match":
			switch {
			case strings.ContainsAny(o.value, "[]"):
				refuse("a --filter by what changed in git")
			case slices.Contains(selects, c.verb):
				c.projected = append(c.projected, strings.Replace(o.written, "-F=", "--filter=", 1))
			default:
				c.widened = append(c.widened, o.written)
			}
		case name == "--ignore-workspace" && boolean:
			c.alone = on
		case name == "--lockfile-only" && boolean && c.verb != "ci" && c.verb != "prune":
			c.lockOnly = on
		case name == "--dry-run" && boolean && c.verb == "install":
			c.dryRun = on
		case name == "--frozen-lockfile" && boolean && (c.verb == "install" || c.verb == "ci"):
			c.frozen, c.notFrozen = on, !on
		case name == "--no-frozen-lockfile" && c.verb == "install":
			c.frozen, c.notFrozen = false, true
		case name == "--prefer-frozen-lockfile" && boolean && c.verb == "install":
			c.resolve = !on
		case name == "--no-prefer-frozen-lockfile" && c.verb == "install":
			c.resolve = true
		case name == "--fix-lockfile" && on && c.verb == "install":
			c.resolve = true
			c.projected = append(c.projected, o.written)
		case slices.Contains([]string{"install", "ci", "prune"}, c.verb) && slices.Contains([]string{"-P", "--prod", "--production"}, name) && boolean:
			c.prod = on
		case slices.Contains([]string{"install", "ci", "prune"}, c.verb) && slices.Contains([]string{"-D", "--dev"}, name) && boolean:
			c.dev = on
		case slices.Contains([]string{"install", "ci", "prune"}, c.verb) && (name == "--no-optional" || name == "--optional") && boolean:
			c.noOptional = (name == "--no-optional") == on
		case slices.Contains(saves[c.verb], name):
			c.projected = append(c.projected, o.written)
		case slices.Contains(settingFlags, name) && boolean:
			c.both = append(c.both, o.written)
		default:
			refuse("the option " + name + ", which cannot be carried faithfully to the resolution and to the frozen installation")
		}
	}
	if len(c.specs) > 0 && (c.verb == "ci" || c.verb == "prune" || c.verb == "dedupe") {
		refuse("naming packages to pnpm " + c.verb)
	}
	return c
}

// groups are the dependencies the frozen install puts down.
func (c commandLine) groups() groups {
	return groups{prod: !c.dev || c.prod, dev: !c.prod || c.dev, optional: !c.noOptional && (!c.dev || c.prod)}
}

// groupFlags are the options that say so to pnpm.
func (c commandLine) groupFlags() (flags []string) {
	if c.prod && !c.dev {
		flags = append(flags, "--prod")
	}
	if c.dev && !c.prod {
		flags = append(flags, "--dev")
	}
	if c.noOptional {
		flags = append(flags, "--no-optional")
	}
	return flags
}
