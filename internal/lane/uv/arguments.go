//go:build linux

package uv

import (
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/projectlane"
)

// line is a command line, separated into what each uv of the lane gets.
type line struct {
	verb string
	// directory is --directory, where uv goes first; project is --project,
	// where it looks for the project.
	directory, project string
	// python is --python; pythonOptions limit which interpreters are looked at.
	python        string
	pythonOptions []string

	// resolution is what the plan is made with, and upgrades the part of it
	// that asks for newer versions. selection says which packages of the plan
	// are installed.
	// adding is what belongs to the edit of pyproject.toml.
	resolution, upgrades, adding, selection []string
	upgradeAll                              bool
	upgraded                                []string // by name
	// build shapes the build of the project's own packages.
	build    []string
	operands []string
	// requirements are the files of uv add -r.
	requirements []string
	pkg          string // --package of add and remove

	frozen, locked, noSync, dryRun, noCache, ownAge bool
	inexact, exact, offline                         bool

	// with: uv run fetches packages of its own beside the project's.
	with bool
	// after is where the words behind the command's name start in the line, and
	// rest where those of the program that uv run starts do.
	after, rest int
	module      bool

	// inert: the command changes and installs nothing of a project.
	inert bool
	// refused is what of the line the lane cannot carry.
	refused string
}

type place int

const (
	nowhere place = iota // the lane decides it, or it only changes what uv prints
	resolving
	adding
	upgrading
	selecting
	building
	interpreter
	never // no form the lane can judge
)

type option struct {
	// verbs are the commands that have it: s(ync), a(dd), d(elete, uv's
	// remove), l(ock) and r(un). Empty: all of them.
	verbs string
	value bool
	to    place
}

// options are uv's, as 0.11 has them, in the order of its help. One that is not
// here stops the command.
var options = map[string][]option{
	"--extra":              {{verbs: "sr", value: true, to: selecting}, {verbs: "a", value: true, to: adding}},
	"--all-extras":         {{verbs: "sr", to: selecting}},
	"--no-extra":           {{verbs: "sr", value: true, to: selecting}},
	"--no-dev":             {{verbs: "sr", to: selecting}},
	"--only-dev":           {{verbs: "sr", to: selecting}},
	"--group":              {{verbs: "sr", value: true, to: selecting}, {verbs: "ad", value: true, to: adding}},
	"--no-group":           {{verbs: "sr", value: true, to: selecting}},
	"--no-default-groups":  {{verbs: "sr", to: selecting}},
	"--only-group":         {{verbs: "sr", value: true, to: selecting}},
	"--all-groups":         {{verbs: "sr", to: selecting}},
	"--no-editable":        {{verbs: "sr", to: selecting}, {verbs: "a", to: never}},
	"--no-install-project": {{verbs: "sa", to: selecting}}, "--no-install-workspace": {{verbs: "sa", to: selecting}},
	"--no-install-local":   {{verbs: "sa", to: selecting}},
	"--no-install-package": {{verbs: "sa", value: true, to: selecting}},
	"--all-packages":       {{verbs: "sr", to: selecting}},
	"--package":            {{verbs: "sr", value: true, to: selecting}, {verbs: "ad", value: true, to: adding}},
	"--python-platform":    {{verbs: "sr", value: true, to: selecting}},
	"--compile-bytecode":   {{verbs: "sadr", to: selecting}},
	"--inexact":            {{verbs: "s"}},
	"--exact":              {{verbs: "r"}},
	"--output-format":      {{verbs: "s", value: true, to: never}},
	"--active":             {{to: never}},

	"--dev": {{verbs: "ad", to: adding}}, "--optional": {{verbs: "ad", value: true, to: adding}},
	"--marker": {{verbs: "a", value: true, to: adding}}, "--bounds": {{verbs: "a", value: true, to: adding}},
	"--raw": {{verbs: "a", to: adding}}, "--workspace": {{verbs: "a", to: adding}}, "--no-workspace": {{verbs: "a", to: adding}},
	"--requirements": {{verbs: "a", value: true}}, "--constraints": {{verbs: "a", value: true, to: never}},
	"--editable": {{verbs: "a", to: never}}, "--rev": {{verbs: "a", value: true, to: never}}, "--tag": {{verbs: "a", value: true, to: never}},
	"--branch": {{verbs: "a", value: true, to: never}}, "--lfs": {{verbs: "a", to: never}},

	"--frozen": {{verbs: "sadr"}}, "--locked": {{}}, "--no-sync": {{verbs: "adr"}}, "--dry-run": {{verbs: "sl"}},
	"--check": {{verbs: "sl"}}, "--check-exists": {{verbs: "l"}}, "--script": {{verbs: "sadl", value: true}, {verbs: "r"}},

	"--upgrade": {{to: upgrading}}, "--upgrade-package": {{value: true, to: upgrading}}, "--upgrade-group": {{value: true, to: upgrading}},
	"--resolution": {{value: true, to: resolving}}, "--prerelease": {{value: true, to: resolving}}, "--fork-strategy": {{value: true, to: resolving}},
	"--index-strategy": {{value: true, to: resolving}}, "--exclude-newer": {{value: true, to: resolving}}, "--exclude-newer-package": {{value: true, to: resolving}},
	"--no-sources": {{to: resolving}}, "--no-sources-package": {{value: true, to: resolving}},
	"--index": {{value: true, to: resolving}}, "--default-index": {{value: true, to: resolving}},
	"--index-url": {{value: true, to: resolving}}, "--extra-index-url": {{value: true, to: resolving}},
	"--refresh": {{to: resolving}}, "--refresh-package": {{value: true, to: resolving}},
	// The installation starts from an empty environment, with safe's own link
	// mode. Only the project's own packages are ever built.
	"--reinstall": {{verbs: "sadr"}}, "--reinstall-package": {{verbs: "sadr", value: true}}, "--link-mode": {{value: true}},
	"--no-build": {{to: building}}, "--no-build-package": {{value: true, to: building}},
	"--config-setting": {{value: true, to: building}}, "--config-settings-package": {{value: true, to: building}},

	"--find-links": {{value: true, to: never}}, "--no-index": {{to: never}}, "--no-binary": {{to: never}}, "--no-binary-package": {{value: true, to: never}},
	"--no-build-isolation": {{to: never}}, "--no-build-isolation-package": {{value: true, to: never}},
	"--allow-insecure-host": {{value: true, to: never}}, "--config-file": {{value: true, to: never}},

	"--directory": {{value: true}}, "--project": {{value: true}}, "--cache-dir": {{value: true}}, "--no-cache": {{}},
	"--python": {{value: true}}, "--managed-python": {{to: interpreter}}, "--no-managed-python": {{to: interpreter}}, "--no-python-downloads": {{}},
	"--quiet": {{}}, "--verbose": {{}}, "--color": {{value: true}}, "--no-progress": {{}}, "--help": {{}}, "--version": {{}},
	"--keyring-provider": {{value: true}}, "--no-config": {{}}, "--offline": {{}}, "--system-certs": {{}}, "--native-tls": {{}},

	"--pre": {{to: resolving}}, "--preview": {{}}, "--preview-features": {{value: true}}, "--python-preference": {{value: true, to: interpreter}},
	"--allow-python-downloads": {{}},

	"--with": {{verbs: "r", value: true}}, "--with-editable": {{verbs: "r", value: true}}, "--with-requirements": {{verbs: "r", value: true}},
	"--isolated": {{verbs: "r", to: never}}, "--no-project": {{verbs: "r"}}, "--module": {{verbs: "r"}}, "--gui-script": {{verbs: "r"}},
	"--env-file": {{verbs: "r", value: true}}, "--no-env-file": {{verbs: "r"}},
}

var aliases = map[string]string{"--all": "--all-packages", "--requirement": "--requirements", "--constraint": "--constraints", "--no-cache-dir": "--no-cache",
	"--config-settings": "--config-setting", "--compile": "--compile-bytecode", "--raw-sources": "--raw", "--trusted-host": "--allow-insecure-host"}

// letters are the one-letter names, with the command they belong to when it is
// not every one.
var letters = map[byte]string{'q': "--quiet", 'v': "--verbose", 'h': "--help", 'V': "--version", 'n': "--no-cache", 'p': "--python", 'U': "--upgrade", 'P': "--upgrade-package",
	'i': "--index-url", 'f': "--find-links", 'C': "--config-setting", 'r': "--requirements", 'c': "--constraints", 'm': "--marker", 'w': "--with", 's': "--script"}

var verbLetter = map[string]string{"sync": "s", "add": "a", "remove": "d", "lock": "l", "run": "r"}

// readLine reads the words after "uv".
func readLine(args []string) (l line) {
	refuse := func(what string) {
		if l.refused == "" {
			l.refused = what
		}
	}
	type given struct{ name, value string }
	var read []given
	l.rest = len(args)
	ended := false
	for i := 0; i < len(args); i++ {
		word := args[i]
		if ended || len(word) < 2 || word[0] != '-' {
			if l.verb == "" {
				l.verb, l.after = word, i+1
				if verbLetter[word] == "" {
					return l
				}
				continue
			}
			if l.verb == "run" {
				l.rest = i
				break
			}
			l.operands = append(l.operands, word)
			continue
		}
		if word == "--" {
			ended = true
			continue
		}
		if !strings.HasPrefix(word, "--") {
			// Switches can stand together, and a value can follow at once.
			for at := 1; at < len(word); at++ {
				name, ok := letters[word[at]]
				if word[at] == 'm' && l.verb == "run" {
					name = "--module"
				}
				if !ok {
					refuse("the option -" + word[at:at+1])
					break
				}
				value := ""
				if l.takes(name) {
					if value = strings.TrimPrefix(word[at+1:], "="); value == "" {
						if i+1 == len(args) {
							refuse("the option " + name + " without its value")
							break
						}
						i++
						value = args[i]
					}
					at = len(word)
				}
				read = append(read, given{name, value})
			}
			continue
		}
		name, value, attached := strings.Cut(word, "=")
		if full, ok := aliases[name]; ok {
			name = full
		}
		switch _, known := options[name]; {
		case !known:
			refuse("the option " + name + ", which safe does not know")
			continue
		case attached && !l.takes(name):
			refuse("a value for the option " + name)
			continue
		case l.takes(name) && !attached:
			if i+1 == len(args) {
				refuse("the option " + name + " without its value")
				continue
			}
			i++
			value = args[i]
		}
		read = append(read, given{name, value})
	}
	for _, o := range read {
		l.take(o.name, o.value, refuse)
	}
	return l
}

// takes reports whether an option has a value. --script has one everywhere but
// in uv run, where the script is the command.
func (l *line) takes(name string) bool {
	return options[name][0].value && (name != "--script" || l.verb != "run")
}

func (l *line) take(name, value string, refuse func(string)) {
	at := slices.IndexFunc(options[name], func(o option) bool { return o.verbs == "" || strings.Contains(o.verbs, verbLetter[l.verb]) })
	if at < 0 {
		refuse("the option " + name + ", which uv " + l.verb + " does not have")
		return
	}
	words := []string{name}
	if options[name][at].value {
		words = append(words, value)
	}
	switch options[name][at].to {
	case never:
		refuse("the option " + name)
	case resolving:
		l.resolution = append(l.resolution, words...)
	case adding:
		l.adding = append(l.adding, words...)
	case upgrading:
		l.upgrades = append(l.upgrades, words...)
	case selecting:
		l.selection = append(l.selection, words...)
	case building:
		l.build = append(l.build, words...)
	case interpreter:
		l.pythonOptions = append(l.pythonOptions, words...)
	}
	switch name {
	case "--help", "--version", "--no-project", "--check", "--check-exists", "--script":
		l.inert = true
	case "--directory":
		l.directory = value
	case "--project":
		l.project = value
	case "--python":
		l.python = value
	case "--frozen":
		l.frozen = true
	case "--locked":
		// uv lock has it as another name of --check.
		l.locked, l.inert = true, l.inert || l.verb == "lock"
	case "--no-sync":
		l.noSync = true
	case "--dry-run":
		l.dryRun = true
	case "--no-cache":
		l.noCache = true
	case "--inexact":
		l.inexact = true
	case "--exact":
		l.exact = true
	case "--with", "--with-editable", "--with-requirements":
		l.with = true
	case "--module":
		l.module = true
	case "--requirements":
		l.requirements = append(l.requirements, value)
	case "--exclude-newer", "--exclude-newer-package":
		l.ownAge = true
	case "--upgrade":
		l.upgradeAll = true
	case "--upgrade-group":
		l.upgradeAll = true // which names it covers is uv's to say
	case "--upgrade-package":
		l.upgraded = append(l.upgraded, requirementName(value))
	case "--package":
		if l.verb == "add" || l.verb == "remove" {
			l.pkg = value
		}
	case "--offline":
		l.offline = true
	case "--system-certs", "--native-tls", "--no-config", "--keyring-provider":
		// Every uv of the lane that reaches a registry gets these.
		l.resolution = append(l.resolution, words...)
		l.selection = append(l.selection, words...)
	case "--optional", "--group", "--dev":
		// uv installs what the command changed, with the group it is in.
		if l.verb == "add" {
			l.selection = append(l.selection, map[string][]string{
				"--optional": {"--extra", value}, "--group": {"--group", value}, "--dev": {"--group", "dev"}}[name]...)
		}
	}
}

// environment adds what the caller's variables say as an option would.
func (l *line) environment(get func(string) string) {
	on := func(name string) bool {
		switch strings.ToLower(get(name)) {
		case "", "0", "false", "f", "no", "n", "off":
			return false
		}
		return true
	}
	l.locked = l.locked || on("UV_LOCKED")
	l.frozen = l.frozen || on("UV_FROZEN") && !l.locked
	l.noSync = l.noSync || on("UV_NO_SYNC") && l.verb != "sync" && l.verb != "lock"
	l.noCache = l.noCache || on("UV_NO_CACHE")
	l.offline = l.offline || on("UV_OFFLINE")
	if l.verb == "run" && on("UV_NO_PROJECT") {
		l.inert = true
	}
	if l.verb == "run" && on("UV_ISOLATED") && l.refused == "" {
		l.refused = "the environment variable UV_ISOLATED"
	}
	if (l.verb == "add" || l.verb == "remove") && on("UV_DEV") && !slices.Contains(l.adding, "--dev") {
		l.take("--dev", "", func(string) {})
	}
	if l.verb == "add" && get("UV_CONSTRAINT") != "" && l.refused == "" {
		l.refused = "the environment variable UV_CONSTRAINT"
	}
	if on("UV_NO_BUILD") && !slices.Contains(l.build, "--no-build") {
		l.build = append(l.build, "--no-build")
	}
	for _, name := range strings.Fields(get("UV_NO_BUILD_PACKAGE")) {
		l.build = append(l.build, "--no-build-package", name)
	}
	if get("UV_EXCLUDE_NEWER") != "" {
		l.ownAge = true
	}
	if l.python == "" {
		l.python = get("UV_PYTHON")
	}
	if l.directory == "" {
		l.directory = get("UV_WORKING_DIR")
	}
	if l.project == "" {
		l.project = get("UV_PROJECT")
	}
}

// idle reports whether uv itself installs nothing here, so that there is
// nothing to judge: an edit of pyproject.toml alone, or a run as things are.
func (l line) idle() bool {
	return l.inert || (l.verb == "add" || l.verb == "remove") && l.frozen || l.verb == "run" && l.noSync
}

// foreign is what of a line the lane cannot judge, empty without anything.
func (l line) foreign() string {
	what := l.refused
	if what == "" {
		for _, word := range l.operands {
			switch {
			case word == "" || word[0] == '-':
				what = "a package name that is empty or starts with a dash"
			case l.verb == "sync" || l.verb == "lock":
				what = "naming packages to uv " + l.verb + ", which takes none (uv add adds one)"
			case l.verb == "add" && !plainRequirement(word):
				what = "adding a package by an address or a path (" + word + ")"
			}
		}
	}
	return what
}

// name [extras] specifiers ; marker
var requirement = regexp.MustCompile(`\A\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[A-Za-z0-9._,\s-]*\])?\s*(@[^/:]*|\(?[^@/;:]*\)?)\s*(;.*)?\z`)

func plainRequirement(word string) bool { return requirement.MatchString(word) }

// requirementName is the normalized name a requirement starts with.
func requirementName(word string) string {
	return normal(strings.TrimSpace(firstName.FindString(word)))
}

var firstName = regexp.MustCompile(`\A\s*[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?`)

var exact = regexp.MustCompile(`(?:===?|@)\s*([^,;\s*]+)\s*(?:;.*)?\z`)

// named are the packages the command names, with the exact version when it has
// one.
func (l line) named() (names []projectlane.NamedRoot) {
	if l.verb != "add" {
		return nil
	}
	for _, word := range l.operands {
		root := projectlane.NamedRoot{Name: requirementName(word)}
		if m := exact.FindStringSubmatch(word); m != nil && !strings.Contains(strings.SplitN(word, ";", 2)[0], ",") {
			root.Version = m[1]
		}
		names = append(names, root)
	}
	return names
}

// readRequirements takes the lines of the files of uv add -r as if they had
// been written on the command line. An option in such a file can name another
// file or another index.
func (c *command) readRequirements(r *lane.Run) *lane.Stop {
	l := &c.line
	for _, name := range l.requirements {
		raw, err := os.ReadFile(join(c.directory, name))
		if err != nil {
			return lane.Refuse(1, "the requirements file "+name+" cannot be read", "check the path and retry")
		}
		for text := range strings.Lines(string(raw)) {
			if i := strings.Index(" "+text, " #"); i >= 0 {
				text = text[:max(i-1, 0)]
			}
			text = strings.TrimSpace(text)
			switch {
			case text == "":
			case text[0] == '-' || strings.HasSuffix(text, `\`) || !plainRequirement(text):
				return c.beyond(r, "the line \""+text+"\" of "+name)
			default:
				l.operands = append(l.operands, text)
			}
		}
	}
	return nil
}
