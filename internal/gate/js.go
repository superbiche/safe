package gate

import (
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/host"
)

// jsTool is how a package manager of the npm registry reads its words. npm has
// a gate of its own.
type jsTool struct {
	name string
	// installs are the commands that change what is installed. The words after
	// them are packages.
	installs []string
	// value are the options of those commands that take the next word. An
	// option missing here has its value audited as a package, which stops the
	// command; one listed by mistake would hide a package.
	value []string
	// valueAfter are those that take one after a single command.
	valueAfter map[string][]string
	// dir are the options that name the project.
	dir []string
	// runs are the commands that fetch a package and run it.
	runs map[string]ExecGate
	// creates is the package that "create <word>" runs.
	creates func(g *Gate, word string) string
	// project are the files that make a directory a project.
	project []string
}

var yarnRun = ExecGate{From: words("--package -p"), Switch: words("-q --quiet")}

var bunCreate = ExecGate{Switch: words("--force --no-install --no-git --verbose --no-package-json --open")}

var jsTools = map[string]*jsTool{
	"pnpm": {
		name:     "pnpm",
		installs: words("install i add update up upgrade ci clean-install ic install-clean install-test it dedupe ddp prune fetch deploy u udpate"),
		value:    pnpmValue,
		dir:      words("--dir -C --prefix"),
		runs:     map[string]ExecGate{"dlx": pnpmRun, "create": pnpmRun},
		creates: func(_ *Gate, word string) string {
			if name := word[strings.IndexByte(word, '/')+1:]; strings.HasPrefix(name, "create-") {
				return word
			}
			return Initializer(word)
		},
		project: words("pnpm-lock.yaml package.json"),
	},
	"yarn": {
		name:     "yarn",
		installs: words("install add up upgrade upgrade-interactive"),
		value: words(`--cwd --registry --modules-folder --cache-folder --preferred-cache-folder --global-folder --link-folder --mutex
			--proxy --https-proxy --network-concurrency --network-timeout --otp --use-yarnrc --mode --prefix`),
		// Yarn 1 has these letters as switches of its other commands.
		valueAfter: map[string][]string{"upgrade": words("--scope -S --pattern -P")},
		dir:        words("--cwd"),
		runs:       map[string]ExecGate{"dlx": yarnRun, "create": yarnRun},
		creates:    func(_ *Gate, word string) string { return Initializer(word) },
		project:    words("yarn.lock package.json"),
	},
	"bun": {
		name:     "bun",
		installs: words("install i add a ci update up u upgrade udpate it install-test"),
		value: words(`--registry --cwd --filter -F --omit --backend --linker --cache-dir --ca --cafile --cpu --os --concurrent-scripts
			--network-concurrency --minimum-release-age --minimum-release-age-excludes --env-file --libc`),
		dir: words("--cwd"),
		runs: map[string]ExecGate{
			"x": {LocalBin: true, From: words("--package -p"),
				Value:  words("--registry --cwd --env-file --minimum-release-age --ca --cafile"),
				Switch: words("--bun --silent --no-install --verbose --ignore-scripts --trust --use-bundled-ca --use-openssl-ca --use-system-ca")},
			"create": bunCreate, "c": bunCreate,
		},
		creates: bunTemplate,
		project: words("bun.lock bun.lockb package.json"),
	},
	"vp": {
		name:     "vp",
		installs: words("install i add update up dedupe migrate"),
		value:    words("--filter --node --concurrency -C"),
		dir:      words("-C"),
		runs:     map[string]ExecGate{"dlx": {From: words("--package -p"), Switch: words("-s --silent -c --shell-mode")}},
		project:  words("package.json pnpm-lock.yaml yarn.lock bun.lock bun.lockb package-lock.json npm-shrinkwrap.json"),
	},
}

// gate is the Tool of a manager.
func (t *jsTool) gate(g *Gate, args []string) int {
	if code := t.check(g, args); code != 0 {
		return code
	}
	return g.Exec(t.name, args...)
}

func (t *jsTool) check(g *Gate, args []string) int {
	before, after, code := g.Route(t.name, args)
	if code != 0 {
		return code
	}
	g.Selectors = t.selectors(args)
	asked := ""
	if t.name == "pnpm" {
		asked = g.holdPnpmChecks(args)
	}
	// Some commands hold another one, which can hold one too.
	for holds := true; holds; {
		holds = false
		switch t.name + " " + g.Subcommand {
		case "yarn ":
			// Without a command yarn installs, except to print something.
			if globalFlags["yarn"].has(before, "-v", "--version", "-h", "--help") {
				return 0
			}
			return t.install(g, "install", args, nil)
		case "yarn global":
			if _, after, code = g.Route("yarn", after); code != 0 {
				return code
			}
			if g.Subcommand == "add" || g.Subcommand == "upgrade" {
				return t.checkPackages(g, after, false)
			}
			return 0
		case "yarn workspaces":
			if len(after) > 0 && after[0] == "focus" {
				g.Subcommand = "workspaces focus"
				return t.projectGate(g, "install", args)
			}
			at := heldCommand(after)
			if at < 0 {
				return 0
			}
			g.Subcommand, after, holds = after[at], after[at+1:], true
		case "pnpm recursive", "pnpm multi", "pnpm m":
			before, after, code = g.Route(t.name, after)
			holds = true
		case "yarn workspace":
			if len(after) > 0 {
				before, after, code = g.Route(t.name, after[1:])
				holds = true
			}
		case "pnpm with":
			// It fetches that release of pnpm and gives it the command.
			if before, after, code = g.Route(t.name, after); code == 0 && g.Subcommand != "" {
				if version := g.Subcommand; version != "current" {
					code = g.CheckMany("npm", managerRelease("pnpm", version))
				}
				if code == 0 {
					before, after, code = g.Route(t.name, after)
					holds = true
				}
			}
		case "pnpm self-update":
			version := append(operands(after, t.value), "*")[0]
			return g.CheckMany("npm", managerRelease("pnpm", strings.TrimPrefix(version, "pnpm@")))
		case "yarn set", "yarn policies":
			return g.yarnRelease(after)
		case "vp pm":
			if len(after) == 0 || after[0] != "ci" {
				return 0
			}
			return t.projectGate(g, "ci", args)
		}
		if code != 0 {
			return code
		}
	}
	if t.name == "vp" {
		if code, own := g.vpOwn(after); own {
			return code
		}
	}
	run, runs := t.runs[g.Subcommand]
	installs := slices.Contains(t.installs, g.Subcommand)
	if t.name == "bun" && (runs || installs) {
		if code := g.bunSource(args); code != 0 {
			return code
		}
		if installs && (slices.Contains(after, "--analyze") || slices.Contains(after, "-a")) {
			return g.refuse(host.Policy, "safe: BLOCKED bun %s — --analyze installs the packages that a file imports, which safe cannot tell beforehand; to allow: name the packages (bun add <package>@<version>), then retry; details: safe explain", g.Subcommand)
		}
	}
	if runs {
		run.Label, run.Ecosystem = t.name+" "+g.Subcommand, "npm"
		if g.Subcommand[0] == 'c' {
			run.Package = func(word string) string { return t.creates(g, word) }
		}
		return g.ExecGate(run, after)
	}
	if installs {
		return t.install(g, g.Subcommand, args, after)
	}
	if asked == "install" {
		// The command has pnpm install first. Its own words are a script or a
		// program, never a package.
		g.errorf("safe: pnpm %s is set to install dependencies before it runs (verify-deps-before-run); gating it as a project install", or(g.Subcommand, "<script>"))
		return t.projectGate(g, g.Subcommand, args)
	}
	return 0
}

// yarnRelease audits the Yarn that "yarn set version" and "yarn policies
// set-version" download for the project.
func (g *Gate) yarnRelease(after []string) int {
	named := operands(after, nil)
	if len(named) == 0 || named[0] != "version" && named[0] != "set-version" {
		return 0
	}
	version := ""
	if len(named) > 1 {
		version = named[1]
	}
	switch {
	case version == "self", version != "" && strings.ContainsRune("./~", rune(version[0])):
		// The running one, or a file of this machine.
		return 0
	case version == "from", strings.Contains(version, "://"):
		return g.unnamedRelease("yarn " + g.Subcommand + " " + named[0])
	}
	if named[0] == "set-version" {
		// This one stays on Yarn 1.
		return g.CheckMany("npm", joinSpec("yarn", version))
	}
	return g.CheckMany("npm", managerRelease("yarn", or(version, "*")))
}

// bunSource tells the auditor that bun installs: it reads its registry from
// its own configuration. It must then read the one of the project.
func (g *Gate) bunSource(args []string) int {
	g.Selectors.Installer = "bun"
	for _, word := range args {
		if word == "--" {
			break
		}
		if strings.HasPrefix(word, "--config=") || strings.HasPrefix(word, "-c=") {
			return g.refuse(host.Policy, "safe: BLOCKED bun %s — --config swaps in a bunfig.toml whose install.registry can redirect the install source in ways safe cannot audit; use the project bunfig.toml or drop the flag, then retry; details: safe explain", g.Subcommand)
		}
	}
	return 0
}

// bunTemplate is the package of "bun create <word>". A component or a template
// of this machine is none.
func bunTemplate(g *Gate, word string) string {
	if strings.HasSuffix(word, ".jsx") || strings.HasSuffix(word, ".tsx") {
		return ""
	}
	env := g.Host.Caller
	for _, dir := range []string{env.Get("BUN_CREATE_DIR"), g.Path(".bun-create"), env.Get("HOME") + "/.bun-create"} {
		if dir != "" && word != "" && isDir(dir+"/"+word) {
			return ""
		}
	}
	return Initializer(word)
}

// heldCommand is where the command of "yarn workspaces foreach [options]
// <command>" stands among the words after "workspaces", -1 without one.
func heldCommand(after []string) int {
	if len(after) == 0 || after[0] != "foreach" {
		return -1
	}
	for i := 1; i < len(after); i++ {
		if !strings.HasPrefix(after[i], "-") {
			return i
		}
		if slices.Contains(words("--from --include --exclude -j --jobs"), after[i]) {
			i++
		}
	}
	return -1
}

// install gates a command that installs. args are the whole command and after
// the words that follow the command's name.
func (t *jsTool) install(g *Gate, command string, args, after []string) int {
	g.Update = slices.Contains(words("update u up upgrade udpate"), command)
	if t.name != "yarn" && globalFlags[t.name].with(t.value).has(args, "-g", "--global") {
		// A global install has no project, and no workspace that could hold a
		// catalog.
		return t.checkPackages(g, after, false)
	}
	if code := t.projectGate(g, command, args); code != 0 || command == "migrate" {
		return code
	}
	if command == "upgrade-interactive" {
		return 0
	}
	if t.name == "pnpm" && slices.Contains(args, "--workspace") && !slices.Contains(args, "--no-workspace") {
		// pnpm links these from the workspace or fails. It fetches none.
		return 0
	}
	return t.checkPackages(g, after, true)
}

// projectGate checks what the project itself installs.
func (t *jsTool) projectGate(g *Gate, class string, args []string) int {
	if g.Exists(t.project...) {
		if code := g.ScanProject(); code != 0 {
			return code
		}
	}
	return g.PrivateNpm(t.name, class, args)
}

// checkPackages audits the packages that the words after an install command
// name. catalogs: the project can hold the version of one.
func (t *jsTool) checkPackages(g *Gate, after []string, catalogs bool) int {
	named := operands(after, slices.Concat(t.valueAfter[g.Subcommand], t.value))
	if catalogs {
		for i, word := range named {
			named[i] = g.catalogSpec(t.name, word)
		}
	}
	if t.name == "pnpm" {
		if code := g.holdPnpmTypes(after); code != 0 {
			return code
		}
		if !catalogs {
			named = pnpmWords(named)
		}
		return g.checkPnpm(named)
	}
	for i, word := range named {
		named[i] = NpmSpec(word)
	}
	return g.CheckMany("npm", named...)
}

// operands are the words that are neither an option nor the value of one.
// Options end at "--".
func operands(args, value []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		word := args[i]
		switch {
		case word == "--":
			return append(out, args[i+1:]...)
		case word == "":
		case word[0] != '-':
			out = append(out, word)
		case strings.Contains(word, "="):
		case slices.Contains(value, word) || strings.HasPrefix(word, "--@") && strings.HasSuffix(word, ":registry"):
			// Where a value should be, the tools read a dash as an option.
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				i++
			}
		}
	}
	return out
}

func (t *jsTool) selectors(args []string) Selectors {
	s := ReadSelectors("npm", args)
	s.ProjectDir = ""
	for i, word := range args {
		if word == "--" {
			break
		}
		option, value, attached := strings.Cut(word, "=")
		if !attached && i+1 < len(args) {
			value = args[i+1]
		}
		if slices.Contains(t.dir, option) {
			s.ProjectDir = value
		}
		// pnpm takes any setting as --config.<name>=<value>.
		if key, ok := strings.CutPrefix(option, "--config."); ok && attached && t.name == "pnpm" {
			if key == "registry" {
				s.AddRegistry(value)
			} else if strings.HasPrefix(key, "@") && strings.HasSuffix(key, ":registry") {
				s.AddRegistry(key + "=" + value)
			}
		}
	}
	return s
}

// with is the same options and more that take a value.
func (f Flags) with(value []string) Flags {
	return Flags{Value: append(slices.Clone(f.Value), value...), Switch: f.Switch}
}

// has reports whether one of the options is among args, up to "--". The value
// of another option is not one.
func (f Flags) has(args []string, options ...string) bool {
	for i := 0; i < len(args) && args[i] != "--"; i++ {
		if slices.Contains(options, args[i]) {
			return true
		}
		if slices.Contains(f.Value, args[i]) {
			i++
		}
	}
	return false
}
