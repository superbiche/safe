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
//
// An option goes one of these ways:
//
//   - it changes what is resolved, or from where: the runs of the lane get it,
//     and what comes out is judged (projected, filters, settings);
//   - it changes only how or where the packages are put down: the lane judges
//     the lockfile and publishes it, and pnpm itself installs that lockfile
//     with the option (placed);
//   - it changes neither: the lane does without (quiet);
//   - it is refused, when the lane can tell neither what it brings nor that it
//     brings nothing. An option never turns the lane off.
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
	// filters select the workspaces that add, update and remove change, and
	// inGit says that one of them selects by what changed in git.
	filters []string
	inGit   bool
	// settings are the settings the line gives, as --config.<name>=<value>.
	// Every run gets them, and they are judged with the others in effect.
	settings []string
	// placed and quiet are for the pnpm that installs after the lane.
	placed, quiet []string
	// scripts: the command asks for the install scripts.
	scripts bool
	// builds are the packages whose scripts the command allows.
	builds []string
	// auth is a file of credentials the command names.
	auth  string
	specs []string
	// prod, dev and noOptional select the groups a frozen install puts down.
	prod, dev, noOptional bool
	// frozen: the command asks for the lockfile as it is; resolve: for a new
	// resolution though the lockfile fits.
	frozen, notFrozen, resolve bool
	lockOnly, dryRun, alone    bool
	offline, interactive       bool
	// fruitless says why the command installs nothing.
	fruitless string
	// refused is the first word the lane cannot carry. startup marks one that
	// names a program to start before judgement.
	refused string
	startup bool
}

// valued are the options whose value is the next word when there is no "=".
var valued = []string{"-C", "--dir", "--prefix", "-F", "--filter", "--filter-prod", "--reporter", "--loglevel", "--workspace-concurrency", "--network-concurrency",
	"--child-concurrency", "--depth", "--save-catalog-name", "--save-prefix", "--allow-build", "--registry", "--store-dir", "--state-dir", "--cache-dir", "--node-linker",
	"--lockfile-dir", "--virtual-store-dir", "--modules-dir", "--cpu", "--os", "--libc", "--npmrc-auth-file", "--userconfig", "--env-file", "--tag", "--package-import-method",
	"--hoist-pattern", "--public-hoist-pattern", "--test-pattern", "--changed-files-ignore-pattern", "--fetch-timeout", "--fetch-retries", "--pnpr-server", "--workspace-packages",
	"--https-proxy", "--http-proxy", "--proxy", "--no-proxy", "--user-agent", "--trust-policy", "--trust-policy-exclude", "--trust-policy-ignore-after", "--resolution-mode",
	"--fetch-warn-timeout-ms", "--fetch-min-speed-ki-bps", "--global-dir", "--global-bin-dir", "--merge-git-branch-lockfiles-branch-pattern"}

// quiet are options that change what pnpm prints, or how fast or from where
// it fetches, and nothing in the result. The lane makes every tree anew in its
// own store, which is what --force and --prefer-offline are about.
var quiet = []string{"--reporter", "--loglevel", "--silent", "-s", "--color", "--no-color", "--stream", "--aggregate-output", "--use-stderr", "--yes", "-y", "--no-progress", "--progress",
	"--workspace-concurrency", "--network-concurrency", "--child-concurrency", "--fetch-timeout", "--fetch-retries", "--fetch-warn-timeout-ms", "--fetch-min-speed-ki-bps",
	"--prefer-offline", "--no-prefer-offline", "--no-offline", "--force", "--ignore-scripts", "--ignore-pnpmfile", "--parallel", "--sort", "--no-sort", "--reverse",
	"--optimistic-repeat-install", "--no-optimistic-repeat-install", "--side-effects-cache", "--no-side-effects-cache", "--side-effects-cache-readonly",
	"--verify-store-integrity", "--no-verify-store-integrity", "--package-import-method", "--state-dir", "--cache-dir", "--global-dir", "--global-bin-dir"}

// placed are the options that say where and how packages are put down, or
// which part of the lockfile. No version and no source changes with them.
var placed = []string{"--store-dir", "--virtual-store-dir", "--modules-dir", "--cpu", "--os", "--libc", "--frozen-store", "--no-frozen-store"}

// carried are the options that are settings under their own name.
var carried = []string{"strict-peer-dependencies", "auto-install-peers", "shamefully-hoist", "hoist", "hoist-pattern", "public-hoist-pattern", "node-linker", "registry",
	"https-proxy", "http-proxy", "proxy", "user-agent", "trust-policy", "trust-policy-exclude", "trust-policy-ignore-after", "trust-lockfile", "save-prefix", "auto-dedupe", "resolution-mode"}

// withheld are the options the lane refuses, with the reason.
var withheld = map[string]string{
	"--lockfile-dir":               "the lockfile of another directory; run the command in that directory",
	"--no-lockfile":                "an installation that keeps no lockfile, so nothing would say what was judged",
	"--env-file":                   "a file of variables, which can hold any setting; export the variables instead",
	"--pnpr-server":                "a server that resolves in pnpm's place",
	"--workspace-packages":         "other workspaces than the project's; write them in pnpm-workspace.yaml",
	"--merge-git-branch-lockfiles": "the lockfiles of other branches",
	"--config":                     "a configuration dependency, code that pnpm loads to resolve",
	"--changeset":                  "a file beside the manifests and the lockfile, which the lane does not publish",
	"--include-github-actions":     "workflow files beside the manifests and the lockfile, which the lane does not publish",
}

var (
	selects = []string{"add", "update", "remove"}
	lists   = []string{"install", "ci", "prune"}
	saves   = map[string][]string{
		"add": {"-P", "-p", "--save-prod", "--prod", "-D", "-d", "--save-dev", "--dev", "-O", "-o", "--save-optional", "--optional", "--no-optional", "--save-peer", "--no-save-peer", "-E", "-e", "--save-exact",
			"--no-save-exact", "--save", "--save-catalog", "--save-catalog-name", "--workspace", "-W", "--ignore-workspace-root-check", "--save-workspace-protocol", "--no-save-workspace-protocol",
			"--save-types", "--no-save-types", "--tilde"},
		"update": {"-L", "--latest", "-P", "--prod", "-D", "--dev", "--optional", "--no-optional", "--peer", "-E", "--save-exact", "--no-save-exact", "--no-save", "--save", "--depth", "--workspace", "--tag"},
		"remove": {"-P", "--save-prod", "-D", "--save-dev", "-O", "--save-optional"},
	}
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
	type option struct {
		name, value, written string
		setting              bool // written as --config.<name>
	}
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
			switch {
			case c.verb != "" || len(c.specs) > 0:
				c.specs = append(c.specs, arg)
			case slices.Contains([]string{"recursive", "multi", "m"}, arg):
				// pnpm's word for --recursive before the command.
				options = append(options, option{name: "--recursive", written: "--recursive"})
			default:
				if c.verb = verbs[arg]; c.verb == "" {
					return c
				}
			}
			continue
		}
		name, value, has := strings.Cut(arg, "=")
		scoped := strings.HasPrefix(name, "--@") && strings.HasSuffix(name, ":registry")
		if !has && (scoped || slices.Contains(valued, name)) {
			if i++; i == len(args) {
				refuse("the option " + name + " without its value")
				break
			}
			value, arg = args[i], name+"="+args[i]
		}
		o := option{name: name, value: value, written: arg}
		if key, ok := strings.CutPrefix(name, "--config."); ok {
			// pnpm 12 reads one without a value as unset.
			if o.setting = true; !has {
				o.value = "true"
			}
			o.name, o.written = "--"+kebab(key), "--config."+key+"="+o.value
		} else if scoped {
			o.setting, o.written = true, "--config."+arg[2:]
		}
		options = append(options, o)
	}
	if c.verb == "install" && len(c.specs) > 0 {
		c.verb = "add"
	}
	shows := false
	for _, o := range options {
		on := o.value == "" || o.value == "true"
		boolean := on || o.value == "false"
		selecting := selecting(c.verb)
		switch name := o.name; {
		case o.written == "-h" || o.written == "--help" || o.written == "-v" || o.written == "--version":
			shows = true
		case name == "-g" || name == "--global":
			c.global = c.global || on
		case name == "-C" || name == "--dir" || name == "--prefix":
			c.dir = o.value
		case name == "--ignore-scripts" && !on, name == "--no-ignore-scripts" && on:
			c.scripts, c.placed = true, append(c.placed, o.written)
		case name == "--no-ignore-scripts":
		case slices.Contains(quiet, name):
			c.quiet = append(c.quiet, o.written)
		case name == "-r" || name == "--recursive":
			// Alone, pnpm changes the one project the command is in.
			if selecting {
				c.projected = append(c.projected, "--recursive")
			}
		case name == "-w" || name == "--workspace-root":
			c.projected = append(c.projected, "--workspace-root")
		case slices.Contains([]string{"--filter", "-F", "--filter-prod", "--fail-if-no-match", "--no-fail-if-no-match", "--test-pattern", "--changed-files-ignore-pattern",
			"--include-workspace-root", "--no-include-workspace-root"}, name):
			written := strings.Replace(o.written, "-F=", "--filter=", 1)
			if selecting {
				c.filters = append(c.filters, written)
				c.inGit = c.inGit || strings.HasPrefix(written, "--filter") && strings.ContainsAny(o.value, "[]")
			} else {
				c.placed = append(c.placed, written)
			}
		case name == "--offline" && boolean:
			c.offline = on
		case name == "--allow-build" && o.value != "":
			c.builds = append(c.builds, o.value)
			if c.verb == "add" {
				c.projected = append(c.projected, o.written)
			} else {
				c.placed = append(c.placed, o.written)
			}
		case (name == "--userconfig" || name == "--npmrc-auth-file") && o.value != "":
			c.auth, c.quiet = o.value, append(c.quiet, o.written)
		case (name == "-i" || name == "--interactive") && c.verb == "update" && boolean:
			c.interactive = on
		case name == "--long" && c.verb == "update":
		case name == "--ignore-workspace" && boolean:
			c.alone = on
		case name == "--lockfile-only" && boolean && c.verb != "ci" && c.verb != "prune":
			c.lockOnly = on
		case name == "--dry-run" && boolean && c.verb == "install":
			c.dryRun = on
		case name == "--resolution-only" && on && c.verb == "install", name == "--check" && on && c.verb == "dedupe":
			c.fruitless = "with " + name + " it installs nothing"
		case name == "--frozen-lockfile" && boolean && (c.verb == "install" || c.verb == "ci"):
			c.frozen, c.notFrozen = on, !on
		case name == "--no-frozen-lockfile" && c.verb == "install":
			c.frozen, c.notFrozen = false, true
		case name == "--prefer-frozen-lockfile" && boolean && c.verb == "install":
			c.resolve = !on
		case name == "--no-prefer-frozen-lockfile" && c.verb == "install":
			c.resolve = true
		case (name == "--fix-lockfile" || name == "--update-checksums") && on && c.verb == "install":
			c.resolve = true
			c.projected = append(c.projected, o.written)
		case (name == "--no-runtime" || name == "--ignore-manifest-check") && slices.Contains([]string{"install", "ci", "dedupe"}, c.verb):
			c.both = append(c.both, o.written)
		case slices.Contains(lists, c.verb) && slices.Contains([]string{"-P", "--prod", "--production"}, name) && boolean:
			c.prod = on
		case slices.Contains(lists, c.verb) && slices.Contains([]string{"-D", "--dev"}, name) && boolean:
			c.dev = on
		case slices.Contains(lists, c.verb) && (name == "--no-optional" || name == "--optional") && boolean:
			c.noOptional = (name == "--no-optional") == on
		case slices.Contains(saves[c.verb], name):
			c.projected = append(c.projected, o.written)
		case slices.Contains(placed, name), o.setting && placing(camel(strings.ReplaceAll(name[2:], "-", "_"))):
			c.placed = append(c.placed, o.written)
		case withheld[name] != "" && (on || !boolean), name == "--lockfile" && !on:
			if name == "--lockfile" {
				name = "--no-lockfile"
			}
			refuse("the option " + name + ": " + withheld[name])
		case withheld[name] != "", name == "--no-changeset", name == "--lockfile":
		case isTokenHelper(name):
			c.startup = true
			refuse("the option " + name + ", a credential helper program, which is taken from the user's own configuration only")
		case o.setting && strings.Contains(name, ":"):
			// A scoped registry, or a non-executing setting for one.
			key := name[2:]
			if !registrySetting(key) && !(strings.HasPrefix(key, "@") && strings.HasSuffix(key, ":registry")) {
				refuse("the option " + name + ", which the lane does not know and which can change what is installed,")
				continue
			}
			c.settings = append(c.settings, o.written)
		case o.setting && laneDecides(camel(strings.ReplaceAll(name[2:], "-", "_"))):
			c.quiet = append(c.quiet, o.written)
		case name == "--no-proxy", slices.Contains(carried, name[2:]), o.setting && follows(camel(strings.ReplaceAll(name[2:], "-", "_"))):
			if o.value == "" {
				o.value = "true"
			}
			c.settings = append(c.settings, "--config."+name[2:]+"="+o.value)
		case strings.HasPrefix(name, "--no-") && slices.Contains(carried, name[5:]) && on:
			c.settings = append(c.settings, "--config."+name[5:]+"=false")
		default:
			refuse("the option " + name + ", which the lane does not know and which can change what is installed,")
		}
	}
	if len(c.specs) > 0 && (c.verb == "ci" || c.verb == "prune" || c.verb == "dedupe") {
		refuse("naming packages to pnpm " + c.verb)
	}
	if c.offline && !selecting(c.verb) {
		c.placed = append(c.placed, "--offline")
	}
	if c.inGit && c.interactive {
		refuse("choosing among the updates of what changed in git")
	}
	if shows && c.refused == "" {
		// pnpm shows its help or its version and installs nothing. After an
		// option the lane does not know, the word could be its value.
		return commandLine{}
	}
	return c
}

func selecting(verb string) bool { return slices.Contains(selects, verb) }

// kebab is the name of a setting as an option writes it.
func kebab(key string) string {
	if strings.ContainsAny(key, ":/@") {
		return key
	}
	var out strings.Builder
	for _, r := range key {
		if r >= 'A' && r <= 'Z' {
			out.WriteByte('-')
			r += 'a' - 'A'
		}
		out.WriteRune(r)
	}
	return out.String()
}

// install is the command of the pnpm that puts the judged lockfile down after
// the lane. Scripts stay off, as in the lane, unless the caller asks for them:
// pnpm then runs those the project allows.
func (c commandLine) install() []string {
	args := []string{"install"}
	if c.verb == "ci" {
		args[0] = "ci"
	}
	if c.alone && c.verb != "ci" && !c.frozen {
		// The lockfile keeps the catalogs of the workspace, and a frozen
		// install that ignores the workspace refuses them. The lockfile was
		// just resolved from the same manifests: it pins every version.
		args = append(args, "--no-frozen-lockfile")
	} else {
		args = append(args, "--frozen-lockfile")
	}
	if !c.scripts {
		args = append(args, "--ignore-scripts")
	}
	if c.dir != "" {
		args = append(args, "--dir="+c.dir)
	}
	if c.alone {
		args = append(args, "--ignore-workspace")
	}
	return slices.Concat(args, c.groupFlags(), c.settings, c.both, c.placed, c.quiet)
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
