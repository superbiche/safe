//go:build linux

package composer

import (
	"regexp"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/projectlane"
)

// line is a command line, separated into what the resolution gets and what the
// frozen install gets.
type line struct {
	verb string
	// dir is --working-dir: the first one counts, wherever it is.
	dir string

	resolution, installation []string
	// autoloader are the options that shape the autoloader, for a later dump.
	autoloader []string
	operands   []string

	noDev, noInstall, dryRun, noCache, noScripts, noPlugins, optimize, noAutoloader bool

	// inert: the command installs nothing and resolves nothing, whatever else
	// it says. It is not the lane's.
	inert bool
	// refused is what of the line the lane cannot carry.
	refused string
}

type place int

const (
	nowhere place = iota // the lane decides it, or it only changes what Composer prints
	resolving
	installing
	both
)

type option struct {
	// verbs are the commands that have it: i(nstall), u(pdate), r(equire),
	// d(elete, Composer's remove) and a(gain, reinstall). Empty: all of them.
	verbs string
	value bool
	to    place
}

// options are Composer's, as 2.11 has them. One that is not here stops the
// command: it would act on one of the two runs only, or on neither.
var options = map[string]option{
	"--ansi": {}, "--no-ansi": {}, "--quiet": {}, "--verbose": {}, "--no-interaction": {}, "--profile": {}, "--no-progress": {}, "--no-suggest": {},
	"--no-scripts": {}, "--no-plugins": {}, "--no-cache": {}, "--working-dir": {value: true}, "--dry-run": {verbs: "iurd"},
	// The lane audits the plan itself, and its own cooldown decides.
	"--no-audit": {verbs: "urd"}, "--audit": {verbs: "i"}, "--audit-format": {verbs: "iurd", value: true},
	"--no-blocking": {verbs: "iurd"}, "--no-security-blocking": {verbs: "iurd"}, "--no-cooldown": {verbs: "urd"},

	"--no-install": {verbs: "urd"}, "--prefer-dist": {verbs: "iura"},
	"--no-dev": {verbs: "iu"}, "--update-no-dev": {verbs: "rd"}, "--dev": {verbs: "iurd", to: resolving},

	"--with": {verbs: "u", value: true, to: resolving}, "--lock": {verbs: "u", to: resolving}, "--root-reqs": {verbs: "u", to: resolving},
	"--patch-only": {verbs: "u", to: resolving}, "--bump-after-update": {verbs: "u", to: resolving},
	"--with-dependencies": {verbs: "ur", to: resolving}, "--with-all-dependencies": {verbs: "urd", to: resolving},
	"--update-with-dependencies": {verbs: "rd", to: resolving}, "--update-with-all-dependencies": {verbs: "rd", to: resolving},
	"--no-update-with-dependencies": {verbs: "d", to: resolving}, "--minimal-changes": {verbs: "urd", to: resolving},
	"--prefer-stable": {verbs: "ur", to: resolving}, "--prefer-lowest": {verbs: "ur", to: resolving},
	"--fixed": {verbs: "r", to: resolving}, "--sort-packages": {verbs: "r", to: resolving}, "--unused": {verbs: "d", to: resolving},

	"--ignore-platform-req": {value: true, to: both}, "--ignore-platform-reqs": {to: both},

	"--optimize-autoloader": {to: installing}, "--classmap-authoritative": {to: installing}, "--apcu-autoloader": {to: installing},
	"--apcu-autoloader-prefix": {value: true, to: installing},
	"--strict-psr-autoloader":  {verbs: "iu", to: installing}, "--no-autoloader": {verbs: "iua", to: installing},
}

// letters are the one-letter names. Composer 2.11 has -m from 2.8 on.
var letters = map[string]string{"-n": "--no-interaction", "-q": "--quiet", "-v": "--verbose", "-vv": "--verbose", "-vvv": "--verbose", "-d": "--working-dir",
	"-w": "--with-dependencies", "-W": "--with-all-dependencies", "-m": "--minimal-changes", "-o": "--optimize-autoloader", "-a": "--classmap-authoritative"}

var verbLetter = map[string]string{"install": "i", "update": "u", "require": "r", "remove": "d", "reinstall": "a"}

// inert are the words with which Composer prints something, or edits
// composer.json alone.
var inert = []string{"--help", "-h", "--version", "-V", "--no-update"}

// readLine reads the words after "composer". The gate found the command
// already: a line that comes here has one of the covered names in it.
func readLine(args []string) (l line) {
	refuse := func(what string) {
		if l.refused == "" {
			l.refused = what
		}
	}
	type given struct{ name, value string }
	var read []given
	hasDir, ended := false, false
	for i := 0; i < len(args); i++ {
		word := args[i]
		if ended || len(word) < 2 || word[0] != '-' {
			if l.verb == "" {
				l.verb = strings.ToLower(word)
			} else {
				l.operands = append(l.operands, word)
			}
			continue
		}
		if word == "--" {
			ended = true
			continue
		}
		name, value, attached := strings.Cut(word, "=")
		if !strings.HasPrefix(word, "--") {
			name, value, attached = word, "", false
			if strings.HasPrefix(word, "-d") && len(word) > 2 {
				name, value, attached = "-d", word[2:], true
			}
			if full, ok := letters[name]; ok {
				name = full
			}
		}
		if slices.Contains(inert, word) {
			l.inert = true
			continue
		}
		known, ok := options[name]
		switch {
		case !ok, attached && !known.value && name != "--bump-after-update":
			refuse("the option " + name + ", which cannot be carried to the frozen installation")
			continue
		case known.value && !attached:
			if i+1 == len(args) {
				refuse("the option " + name + " without its value")
				continue
			}
			i++
			value = args[i]
		}
		if name == "--working-dir" {
			if !hasDir {
				l.dir, hasDir = value, true
			}
			continue
		}
		read = append(read, given{name, value})
	}
	for _, o := range read {
		known := options[o.name]
		if known.verbs != "" && !strings.Contains(known.verbs, verbLetter[l.verb]) {
			refuse("the option " + o.name + ", which composer " + l.verb + " does not have")
			continue
		}
		word := o.name
		if o.value != "" {
			word += "=" + o.value
		}
		if known.to == resolving || known.to == both {
			l.resolution = append(l.resolution, word)
		}
		if known.to == installing || known.to == both {
			l.installation = append(l.installation, word)
		}
		switch o.name {
		case "--optimize-autoloader", "--classmap-authoritative":
			l.optimize = true
			l.autoloader = append(l.autoloader, word)
		case "--apcu-autoloader", "--apcu-autoloader-prefix":
			l.autoloader = append(l.autoloader, word)
		case "--no-autoloader":
			l.noAutoloader = true
		case "--no-dev", "--update-no-dev":
			l.noDev = true
		case "--no-install":
			l.noInstall = true
		case "--dry-run":
			l.dryRun = true
		case "--no-cache":
			l.noCache = true
		case "--no-scripts":
			l.noScripts = true
		case "--no-plugins":
			l.noPlugins = true
		}
	}
	if l.verb != "require" && l.verb != "remove" && slices.Contains(args, "--no-update") {
		l.inert = false
		refuse("the option --no-update, which composer " + l.verb + " does not have")
	}
	return l
}

// stop refuses a line the lane cannot judge. A name that starts with a dash
// would be an option for one Composer and a package for another.
func (l line) stop(r *lane.Run) *lane.Stop {
	what := l.refused
	switch dash := slices.ContainsFunc(l.operands, func(word string) bool { return strings.HasPrefix(word, "-") || word == "" }); {
	case what != "":
	case dash:
		what = "a package name that is empty or starts with a dash"
	case l.verb == "install" && len(l.operands) > 0:
		what = "naming packages to composer install, which takes none (composer require adds one)"
	case l.verb == "require" && len(l.operands) == 0:
		what = "composer require without a package"
	}
	if what == "" {
		return nil
	}
	return r.Unsupported(what).As(lane.CommandForm)
}

// frozen reports whether the command installs the composer.lock there is.
func (l line) frozen(hasLock bool) bool {
	return l.verb == "reinstall" || l.verb == "install" && hasLock
}

// always holds for every Composer of the lane.
var always = []string{"--no-interaction", "--no-ansi", "--no-progress", "--no-plugins", "--no-scripts"}

// resolve is the command that writes the plan: an install without a
// composer.lock is an update.
func (l line) resolve() []string {
	verb := l.verb
	if verb == "install" {
		verb = "update"
	}
	words := slices.Concat([]string{verb}, always, []string{"--no-install"}, l.resolution)
	if len(l.operands) > 0 {
		words = append(append(words, "--"), l.operands...)
	}
	return words
}

// install is the frozen install. It only reads composer.lock.
func (l line) install(more ...string) []string {
	words := slices.Concat([]string{"install"}, always, []string{"--prefer-dist"}, l.installation, more)
	if l.noDev {
		words = append(words, "--no-dev")
	}
	return words
}

var pair = regexp.MustCompile(`^([^=: ]+)[=: ](.*)$`)

// named are the packages the command names, with the constraint each was given
// (empty: none). Composer reads "a/b 1.0" and "a/b" "1.0" alike.
func (l line) named() (names []projectlane.NamedRoot) {
	for i := 0; i < len(l.operands); i++ {
		word := l.operands[i]
		if m := pair.FindStringSubmatch(word); m != nil {
			names = append(names, projectlane.NamedRoot{Name: strings.ToLower(m[1]), Version: strings.TrimSpace(m[2])})
			continue
		}
		root := projectlane.NamedRoot{Name: strings.ToLower(word)}
		if i+1 < len(l.operands) && !strings.Contains(l.operands[i+1], "/") && l.verb == "require" {
			i++
			root.Version = l.operands[i]
		}
		names = append(names, root)
	}
	return names
}
