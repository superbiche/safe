package gate

import (
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/host"
)

// Composer's commands, to tell one it knows from an abbreviation. The gate
// does not ask Composer: that would load the project's plugins before the
// audit. tests/live compares the list with the real one.
var composerCommands = words(`about archive audit browse bump check-platform-reqs clear-cache completion config create-project depends diagnose
	dump-autoload exec fund global help init install licenses list outdated policy prohibits reinstall remove repository require run-script
	search self-update show status suggests update validate`)

// The options that every command takes, without a value.
var composerSwitches = words(`-h --help -q --quiet -V --version --ansi --no-ansi -n --no-interaction --profile --no-plugins --no-scripts --no-cache
	-v -vv -vvv --verbose`)

// The options of "require" and "create-project" that take the next word.
var composerValue = words(`--working-dir -d --repository --repository-url --prefer-install --audit-format --ignore-platform-req
	--apcu-autoloader-prefix --require`)

// composerCommand is a command line as Composer reads it.
type composerCommand struct {
	// global: the command works on Composer's own project of the user.
	global bool
	// name is the command as written, and before and after the words around it.
	name          string
	before, after []string
	// dir is --working-dir. Composer uses the first one it finds anywhere.
	dir string
}

// readComposer finds the command. unknown is an option that made it impossible
// to tell.
func readComposer(args []string) (c composerCommand, unknown string) {
	at, hasDir := -1, false
	ended := false
	setDir := func(dir string) {
		if !hasDir {
			c.dir, hasDir = dir, true
		}
	}
	for i := 0; i < len(args); i++ {
		word := args[i]
		switch {
		case !ended && word == "--":
			ended = true
		case !ended && (word == "--working-dir" || word == "-d"):
			if i+1 < len(args) {
				i++
				setDir(args[i])
			} else if at < 0 {
				return c, word
			}
		case !ended && strings.HasPrefix(word, "--working-dir="):
			setDir(strings.TrimPrefix(word, "--working-dir="))
		case !ended && strings.HasPrefix(word, "-d"):
			if at < 0 && !c.global {
				return c, word
			}
			setDir(word[2:])
		case at >= 0:
		case ended || !strings.HasPrefix(word, "-"):
			if !c.global && strings.EqualFold(word, "global") {
				c.global = true
			} else {
				at = i
			}
		case slices.Contains(composerSwitches, word):
			if i+1 < len(args) && isBoolean(args[i+1]) {
				i++
			}
		case !strings.Contains(word, "="):
			return c, word
		}
	}
	if at < 0 {
		c.before = args
		return c, ""
	}
	c.name, c.before, c.after = args[at], args[:at], args[at+1:]
	return c, ""
}

// canonical is the full name of a gated command that an alias or an
// abbreviation stands for. Composer would expand it, and its table of names
// changes from one release to the next, so the gate asks for the full name.
func (c composerCommand) canonical() string {
	name := strings.ToLower(c.name)
	if name == "" || slices.Contains(composerCommands, name) {
		return ""
	}
	switch name {
	case "i":
		return "install"
	case "u", "upgrade":
		return "update"
	case "r":
		return "require"
	}
	for _, full := range words("install update require upgrade global reinstall create-project") {
		if strings.HasPrefix(full, name) {
			if full == "upgrade" {
				return "update"
			}
			return full
		}
	}
	return ""
}

func composer(g *Gate, args []string) int {
	rewritten, code := g.composerCheckRewrite(args)
	if code != 0 {
		return code
	}
	return g.Exec("composer", rewritten...)
}

func (g *Gate) composerCheck(args []string) int {
	_, code := g.composerCheckRewrite(args)
	return code
}

func (g *Gate) composerCheckRewrite(args []string) ([]string, int) {
	args = slices.Clone(args)
	c, unknown := readComposer(args)
	label := "composer"
	if c.global {
		label = "composer global"
	}
	refuse := func(format string, a ...any) int {
		return g.refuse(host.Policy, "safe: BLOCKED "+label+format+"; details: safe explain", a...)
	}
	if unknown != "" {
		what := "subcommand"
		if c.global {
			what = "nested command"
		}
		name := OptionName(unknown)
		return nil, refuse(" — cannot find the %s past unrecognized flag '%s'; to allow: rewrite it as '%s=<value>', then retry", what, name, name)
	}
	if full := c.canonical(); full != "" {
		way := label + " " + full
		if full == "global" {
			way = "composer global <command>"
		}
		name := OptionName(c.name)
		return nil, refuse(" %s — spell it canonically (%s) or, if '%s' is a project script, run it via %s run-script %s", name, way, name, label, name)
	}
	g.Subcommand = strings.ToLower(c.name)
	g.Update = g.Subcommand == "update"
	g.Selectors = ReadSelectors("composer", args)
	g.Selectors.ProjectDir = c.dir

	var packages []string
	scan := false
	switch g.Subcommand {
	case "install", "update", "reinstall":
		scan = true
	case "require":
		scan = true
		for _, pos := range operandIndices(c.after, composerValue) {
			word := c.after[pos]
			name, isLatest := composerLatestArg(word)
			if !isLatest {
				continue
			}
			out := g.TranslateLatest(LatestRequest{
				Ecosystem: "php", Name: name, OrigSpec: word, Command: label + " require", PinSep: ":",
			})
			if out.Code != 0 {
				return nil, out.Code
			}
			if out.Translated {
				c.after[pos] = name + ":" + out.Version
			}
		}
		for _, word := range operands(c.after, composerValue) {
			packages = append(packages, composerSpec(word, ""))
		}
		if len(packages) == 0 {
			return nil, refuse(" require — specify at least one package explicitly so safe can audit it before Composer's interactive selection; to allow: pass <vendor/package>:<version>")
		}
	case "create-project":
		var named bool
		var code int
		if packages, named, code = g.createProject(c, args, refuse); code != 0 {
			return nil, code
		}
		// Without a package it installs the project it is started in.
		scan = !named
		if scan && (c.global || !g.composerProject()) {
			if len(packages) > 0 {
				return nil, refuse(" create-project --require — no Composer project here to install into; to allow: run it inside a project, or name the <vendor/package> to create from")
			}
			return nil, refuse(" create-project — name the <vendor/package> to create from so safe can audit it before Composer fetches it; to allow: pass <vendor/package>[:<version>]")
		}
	default:
		g.sayComposerSelf(g.Subcommand, c.before, c.after)
		return args, 0
	}

	if c.global && scan {
		if code := g.composerGlobalScan(c, refuse); code != 0 {
			return nil, code
		}
	} else if scan && g.composerProject() {
		if !entered(g.ProjectDir()) {
			return nil, refuse(" — cannot enter the --working-dir project for audit; repair its directory permissions, then retry")
		}
		if code := g.composerScan(c.dir); code != 0 {
			return nil, code
		}
	}
	return args, g.CheckMany("composer", packages...)
}

func composerLatestArg(word string) (string, bool) {
	if m := composerPair.FindStringSubmatch(word); m != nil {
		name, constraint := strings.ToLower(m[1]), strings.TrimSpace(m[2])
		if strings.Contains(name, "/") && strings.EqualFold(constraint, "latest") {
			return name, true
		}
		return "", false
	}
	if base, ok := strings.CutSuffix(word, "@latest"); ok {
		name := strings.ToLower(base)
		if strings.Contains(name, "/") {
			return name, true
		}
	}
	return "", false
}

// createProject reads "create-project [<package> [<directory> [<version>]]]".
// named says that a package is given. The others are the ones of --require.
func (g *Gate) createProject(c composerCommand, args []string, refuse func(string, ...any) int) (packages []string, named bool, code int) {
	for i, word := range args {
		if word == "--" {
			break
		}
		if strings.HasPrefix(word, "-s") || word == "--stability" || strings.HasPrefix(word, "--stability=") {
			return nil, false, refuse(" create-project — --stability/-s makes Composer's fetched candidate unpredictable, so safe cannot audit the exact package; to allow: pin the version (composer create-project <vendor/package>:<version> …) and drop --stability")
		}
		if i < len(c.before) && (word == "--require" || strings.HasPrefix(word, "--require=")) {
			return nil, false, refuse(" create-project — a --require before the subcommand hides the added package from audit; to allow: put --require after create-project")
		}
	}
	for i, word := range c.after {
		if word == "--" {
			break
		}
		if value, ok := strings.CutPrefix(word, "--require="); ok {
			packages = append(packages, composerSpec(value, ""))
		} else if word == "--require" && i+1 < len(c.after) {
			packages = append(packages, composerSpec(c.after[i+1], ""))
		}
		if len(word) > 2 && word[0] == '-' && word[1] != '-' && word[:2] != "-d" && word != "-vv" && word != "-vvv" {
			return nil, false, refuse(" create-project — cannot separate the package from the bundled short option '%s'; to allow: unbundle it (e.g. -n -d <dir>) or use the =form", OptionName(word))
		}
	}
	if words := operands(c.after, composerValue); len(words) > 0 {
		version := ""
		if len(words) > 2 {
			version = words[2]
		}
		packages = append([]string{composerSpec(words[0], version)}, packages...)
		named = true
	}
	return packages, named, 0
}

var composerPair = regexp.MustCompile(`^([^=: ]+)[=: ](.*)$`)

// composerSpec reads "name:version", "name=version" or "name version". The
// version argument of create-project wins, except "0", which PHP takes for
// nothing.
func composerSpec(word, version string) string {
	name, attached := word, ""
	if pair := composerPair.FindStringSubmatch(word); pair != nil {
		name, attached = pair[1], pair[2]
	}
	if version == "" || version == "0" {
		version = attached
	}
	return joinSpec(name, version)
}

// composerProject reports whether there is a project to scan. One in a
// directory that cannot be entered counts: the scan then refuses.
func (g *Gate) composerProject() bool {
	return g.Exists("composer.lock", "composer.json") || isDir(g.ProjectDir()) && !entered(g.ProjectDir())
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// entered reports whether the directory can be a working directory.
func entered(dir string) bool {
	_, err := os.Stat(dir + "/.")
	return err == nil
}

// composerScan scans a project from its own directory, as Composer works.
func (g *Gate) composerScan(dir string) int {
	there := *g.at(dir)
	there.Selectors.ProjectDir = ""
	return there.ScanProject()
}

// composerGlobalScan scans what a global command changes: the project in
// Composer's home and, since plugins are loaded from there, --working-dir.
func (g *Gate) composerGlobalScan(c composerCommand, refuse func(string, ...any) int) int {
	if c.dir != "" && !strings.HasPrefix(c.dir, "/") {
		return refuse(" %s — --working-dir must be an absolute path for audit; to allow: pass an absolute path", g.Subcommand)
	}
	home := g.Host.Caller.Get("COMPOSER_HOME")
	if home == "" || home == "0" {
		home = strings.TrimRight(strings.ReplaceAll(g.Host.Caller.Get("HOME"), `\`, "/"), "/")
		if user := g.Host.Caller.Get("HOME"); user == "" || user == "0" {
			return refuse(" — cannot resolve the Composer global project for audit; set COMPOSER_HOME or repair the Composer environment")
		}
		home += "/.composer"
	}
	if !strings.HasPrefix(home, "/") && c.dir != "" {
		home = strings.TrimSuffix(c.dir, "/") + "/" + home
	}
	targets := []string{home}
	if c.dir != "" && c.dir != home {
		targets = append(targets, c.dir)
	}
	for _, target := range targets {
		if !isDir(g.Path(target)) {
			continue
		}
		if !entered(g.Path(target)) {
			return refuse(" — cannot enter the selected project for audit; repair its directory permissions, then retry")
		}
		if code := g.composerScan(target); code != 0 {
			return code
		}
	}
	return 0
}
