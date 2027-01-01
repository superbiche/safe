package gate

import (
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
)

// Flags are the options a tool takes before its command. A mistake in either
// list hides the command: an option wrongly listed under Value eats it, and
// one wrongly listed under Switch shows its value in its place. An option in
// neither list refuses the command, with a spelling that passes.
type Flags struct {
	// Value take the next word, Switch do not.
	Value, Switch []string
}

var globalFlags = map[string]Flags{
	"pnpm": {
		Value: words(`--filter -F --filter-prod --dir -C --prefix --reporter --workspace-concurrency --loglevel --registry --store-dir --state-dir
			--npmrc-auth-file --userconfig --workspace-packages --test-pattern --changed-files-ignore-pattern --env-file
			--http-proxy --https-proxy --no-proxy`),
		Switch: words(`--version -v --help -h -w --workspace-root -r --recursive --stream --silent --no-color --global -g --aggregate-output --config
			--ignore-workspace --use-stderr --fail-if-no-match --no-fail-if-no-match --include-workspace-root --no-include-workspace-root
			--sort --no-sort --reverse --parallel --no-progress -y --yes --color`),
	},
	// bun takes the value of --cwd and --config after "=" only, and the code
	// of -e and -p in either form.
	"bun": {
		Value:  words("-e --eval -p --print"),
		Switch: words("--version -v --help -h --silent --global -g --no-cache --no-progress --no-install -i --prefer-offline --prefer-latest"),
	},
	"yarn": {
		Value: words(`--cwd --registry --modules-folder --cache-folder --preferred-cache-folder --global-folder --link-folder --mutex
			--network-timeout --network-concurrency --proxy --https-proxy --prefix --otp --use-yarnrc`),
		Switch: words(`--version -v --help -h --verbose --silent -s --offline --prefer-offline --no-progress --json --flat --force --ignore-scripts --non-interactive --no-lockfile --frozen-lockfile
			--pure-lockfile --immutable --immutable-cache --check-cache --check-files --ignore-engines --ignore-optional --ignore-platform
			--prod --production --emoji --focus --har --latest --pnp --enable-pnp --disable-pnp --link-duplicates --no-bin-links --no-default-rc
			--no-node-version-check --scripts-prepend-node-path --skip-integrity-check --strict-semver --update-checksums`),
	},
	"vp": {Value: words("-C"), Switch: words("--version -V --help -h")},
	"corepack": {
		Value:  words("--install-directory"),
		Switch: words("-g --global --cache-only --json --activate --all --help -h --version -v"),
	},
	"pip": pipFlags, "pip3": pipFlags,
	"uv": {
		Value: words("--cache-dir --config-file --directory --project --color --allow-insecure-host"),
		Switch: words(`--version -V --help -h --offline -q -qq --quiet -v -vv -vvv --verbose --native-tls --system-certs --no-cache -n --no-progress
			--no-config --managed-python --no-managed-python --no-python-downloads`),
	},
	"cargo": {
		Value:  words("--color --config -Z -C"),
		Switch: words("--version -V --help -h -v --verbose -q --quiet --offline --frozen --locked"),
	},
	"composer": {
		Value:  words("-d --working-dir"),
		Switch: words("-v -vv -vvv --verbose -q --quiet -n --no-interaction --profile --no-plugins --no-scripts --ansi --no-ansi -h --help -V --version"),
	},
	// go takes no option before its command.
	"go": {},
}

var pipFlags = Flags{
	Value:  words("--log --proxy --retries --timeout --cache-dir --python --index-url -i --cert --client-cert --use-feature"),
	Switch: words("--version -V --help -h -q --quiet -v -vv -vvv --verbose --isolated --no-input --no-color --require-virtualenv --no-cache-dir --disable-pip-version-check"),
}

func words(list string) []string { return strings.Fields(list) }

// Locate finds the command among args: its index, -1 without one. unknown is
// the option that made it impossible to tell.
func (f Flags) Locate(args []string) (at int, unknown string) {
	for i := 0; i < len(args); i++ {
		word := args[i]
		switch {
		case word == "--":
			if i+1 < len(args) {
				return i + 1, ""
			}
			return -1, ""
		case len(word) < 2 || word[0] != '-':
			return i, ""
		case strings.Contains(word, "="):
		case slices.Contains(f.Value, word):
			i++
		case slices.Contains(f.Switch, word):
			// "--global false" is a switch with its value. No command has
			// one of these two names.
			if i+1 < len(args) && isBoolean(args[i+1]) {
				i++
			}
		default:
			return -1, word
		}
	}
	return -1, ""
}

func isBoolean(word string) bool {
	word = strings.ToLower(word)
	return word == "true" || word == "false"
}

// Route finds the command of a tool, keeps it in Subcommand and returns the
// words before it and after it. code is not 0 when the command was refused.
func (g *Gate) Route(tool string, args []string) (before, after []string, code int) {
	at, unknown := globalFlags[tool].Locate(args)
	g.Subcommand = ""
	if unknown != "" {
		shown := laneredact.Text(unknown)
		return nil, nil, g.refuse(host.Policy, "safe: BLOCKED %s — cannot find the subcommand past unrecognized flag '%s'; to allow: rewrite it as '%s=<value>', then retry; details: safe explain", tool, shown, shown)
	}
	if at < 0 {
		return args, nil, 0
	}
	g.Subcommand = args[at]
	return args[:at], args[at+1:], 0
}

// ExecGate reads a command that fetches a package and runs it: npm exec, pnpm
// dlx, uv tool run.
type ExecGate struct {
	// Label is the command for a refusal: "npm exec".
	Label, Ecosystem string
	// LocalBin: a bare name runs the project's own program when it has one,
	// and nothing is fetched.
	LocalBin bool
	// Own is set when the command is a program of the project and only the
	// options name packages (uv run). It checks what the program itself names.
	// options are the words before the command.
	Own func(options []string, command string) int
	// AfterCommand: the tool reads its long options after the command too, up
	// to "--" (npm).
	AfterCommand bool
	// Package is the package a command word stands for, nil for the word
	// itself. An empty one is on this machine.
	Package func(command string) string
	// Check audits the packages of a tool that takes them from several
	// registries. nil: all are of Ecosystem.
	Check func(g *Gate, words []string) int
	// From options name the package that holds the command, Extra ones a
	// further package. Value options take a word, Switch ones do not. A Refuse
	// option names packages the gate cannot see. An Editable one names a
	// directory of this machine, or a package.
	From, Extra, Editable, Value, Switch, Refuse []string
	// Unknown words the way out for an option in no list, when "write it with
	// =" is not one. nil: it is.
	Unknown func(option string) string
}

// Exec-style gate: every package the command would fetch is checked. An option
// in no list stops the command, since its value could be the package.
func (g *Gate) ExecGate(e ExecGate, args []string) int {
	_, code := g.ExecGateRewrite(e, args)
	return code
}

// ExecGateRewrite behaves like ExecGate and also translates explicit public
// `@latest` package arguments to the newest exact version outside the cooldown,
// returning the rewritten argument vector for delegation.
func (g *Gate) ExecGateRewrite(e ExecGate, args []string) ([]string, int) {
	outArgs := slices.Clone(args)
	blocked := func(format string, a ...any) ([]string, int) {
		return nil, g.refuse(host.Policy, "safe: BLOCKED "+e.Label+" — "+format+"; details: safe explain", a...)
	}
	type argRef struct {
		index  int
		prefix string // e.g. "--package=" when attached, "" when separate arg
	}
	var from, extra, editable []string
	var fromRefs []argRef
	command, found, cmdIndex := "", false, -1
	own := outArgs
	take := func(i int, into *[]string, refs *[]argRef) (int, int) {
		if i+1 >= len(outArgs) {
			return i, 0
		}
		word := outArgs[i+1]
		if len(word) >= 2 && strings.Trim(word, "-") == "" {
			// npm reads the option as given without a value here, and then
			// fetches another package than the one the gate would check.
			_, code := blocked("an option that selects the package is followed by '%s', which is the option terminator, not a package; to allow: name the package (--package=<spec>), then retry", word)
			return i, code
		}
		*into = append(*into, word)
		if refs != nil {
			*refs = append(*refs, argRef{index: i + 1})
		}
		return i + 1, 0
	}
read:
	for i := 0; i < len(outArgs); i++ {
		word := outArgs[i]
		if word == "--" {
			if !found && i+1 < len(outArgs) {
				command, found, cmdIndex = outArgs[i+1], true, i+1
			}
			if !e.AfterCommand {
				own = outArgs[:i]
			}
			break
		}
		if len(word) < 2 || word[0] != '-' {
			if !found {
				command, found, cmdIndex = word, true, i
				if !e.AfterCommand {
					own = outArgs[:i]
					break read
				}
			}
			continue
		}
		option, value, attached := strings.Cut(word, "=")
		long := strings.HasPrefix(word, "--")
		if attached && !long {
			// "-p=x" is no spelling every tool reads the same way.
			option, attached = word, false
		}
		// After the command only the long options are the tool's.
		if found && !long {
			continue
		}
		code := 0
		switch {
		case slices.Contains(e.Refuse, option):
			return blocked("cannot vet the packages named by %s inline; to allow: ask the operator to review them (safe audit package-audit <pkg> --ecosystem %s), then retry", option, e.Ecosystem)
		case slices.Contains(e.From, option) && attached:
			from = append(from, value)
			fromRefs = append(fromRefs, argRef{index: i, prefix: option + "="})
		case slices.Contains(e.Extra, option) && attached:
			extra = append(extra, value)
		case slices.Contains(e.Editable, option) && attached:
			editable = append(editable, value)
		case attached:
		case slices.Contains(e.From, option):
			i, code = take(i, &from, &fromRefs)
		case slices.Contains(e.Extra, option):
			i, code = take(i, &extra, nil)
		case slices.Contains(e.Editable, option):
			i, code = take(i, &editable, nil)
		case found:
			// The command's own option.
		case slices.Contains(e.Value, option):
			i++
		case slices.Contains(e.Switch, option):
			if e.AfterCommand && word != "--silent" && word != "--quiet" && i+1 < len(outArgs) && (outArgs[i+1] == "true" || outArgs[i+1] == "false") {
				i++
			}
		default:
			name := OptionName(word)
			way := "rewrite it as '" + name + "=<value>' (or pass the package via an explicit spec)"
			if strings.Contains(word, "=") {
				way = "write the option and its value as two arguments ('" + name + " <value>'), or its long form (--<name>=<value>)"
			}
			if e.Unknown != nil {
				way = or(e.Unknown(word), way)
			}
			return blocked("cannot identify the package to audit past unrecognized option '%s'; to allow: %s, then retry", name, way)
		}
		if code != 0 {
			return nil, code
		}
	}
	if e.Ecosystem == "python" {
		// The other words are the program's.
		g.Selectors.read("python", own)
	}
	// Translate explicit `@latest` package arguments on direct fetch-and-run
	// commands (skipping project-program `uv run` and initializer `create`).
	translateExecToken := func(token string) (string, bool, int) {
		switch e.Ecosystem {
		case "npm":
			name, ok := projectlane.LatestArg(token)
			if !ok {
				return token, false, 0
			}
			out := g.TranslateLatest(LatestRequest{
				Ecosystem: "npm", Name: name, OrigSpec: token, Command: e.Label, PinSep: "@",
			})
			if out.Code != 0 {
				return "", false, out.Code
			}
			if out.Translated {
				return name + "@" + out.Version, true, 0
			}
		case "python":
			name, ok := pythonLatestArg(token)
			if !ok {
				return token, false, 0
			}
			out := g.TranslateLatest(LatestRequest{
				Ecosystem: "python", Name: name, OrigSpec: token, Command: e.Label, PinSep: "==",
			})
			if out.Code != 0 {
				return "", false, out.Code
			}
			if out.Translated {
				return name + "==" + out.Version, true, 0
			}
		}
		return token, false, 0
	}
	if e.Own == nil {
		for idx, tok := range from {
			pinned, changed, code := translateExecToken(tok)
			if code != 0 {
				return nil, code
			}
			if changed {
				from[idx] = pinned
				ref := fromRefs[idx]
				outArgs[ref.index] = ref.prefix + pinned
			}
		}
	}
	specs := append(extra, from...)
	if e.Ecosystem == "python" {
		specs = nil
		for _, list := range append(extra, from...) {
			for _, spec := range splitRequirements(list) {
				if g.localPath(spec) {
					g.logArtifact(spec)
					continue
				}
				specs = append(specs, spec)
			}
		}
		for _, list := range editable {
			for _, spec := range splitRequirements(list) {
				if !g.localPath(spec) && !isDir(g.Path(spec)) {
					specs = append(specs, spec)
				}
			}
		}
	}
	if len(from) == 0 && command != "" && e.Own == nil && !(e.LocalBin && BareName(command) && g.LocalBin(command)) {
		origCmd := command
		if e.Package != nil {
			command = e.Package(command)
		}
		if command != "" {
			if command == origCmd && cmdIndex >= 0 {
				pinned, changed, code := translateExecToken(command)
				if code != 0 {
					return nil, code
				}
				if changed {
					command = pinned
					outArgs[cmdIndex] = pinned
				}
			}
			specs = append(specs, command)
		}
	}
	if e.Check != nil {
		return outArgs, e.Check(g, specs)
	}
	read := NpmSpec
	if e.Ecosystem == "python" {
		read = PythonSpec
	}
	for i := range specs {
		specs[i] = read(specs[i])
	}
	if code := g.CheckMany(e.Ecosystem, specs...); code != 0 || e.Own == nil {
		return outArgs, code
	}
	return outArgs, e.Own(own, command)
}

func pythonLatestArg(word string) (string, bool) {
	base, ok := strings.CutSuffix(word, "@latest")
	if !ok || base == "" || !plainName.MatchString(base) {
		return "", false
	}
	return base, true
}

// OptionName is the name of an option for a message. What follows "=" is a
// value, which can be a credential, and is never shown.
func OptionName(word string) string {
	name, _, _ := strings.Cut(word, "=")
	name = laneredact.Text(name)
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_.@:/?-", r)) {
			return "<option>"
		}
	}
	return or(name, "<option>")
}

// ReadSelectors reads the sources and the project a command line names. family
// is how the tool spells them: npm, python, cargo or composer.
func ReadSelectors(family string, args []string) Selectors {
	var s Selectors
	s.read(family, args)
	return s
}

func (s *Selectors) read(family string, args []string) {
	set := func(option, value string) {
		switch family {
		case "npm":
			switch option {
			case "--tag":
				s.DistTag = value
			case "--registry":
				s.AddRegistry(value)
			case "--userconfig":
				s.UserConfig = value
			case "--globalconfig":
				s.GlobalConfig = value
			case "--prefix", "--cwd", "--dir", "-C":
				s.ProjectDir = value
			default:
				if strings.HasPrefix(option, "--@") && strings.HasSuffix(option, ":registry") {
					s.AddRegistry(option[2:] + "=" + value)
				}
			}
		case "python":
			switch option {
			case "--index-url", "-i", "--extra-index-url", "--default-index", "--index":
				s.AddRegistry(value)
			case "--find-links", "-f":
				s.AddRegistry(value)
				s.FindLinks = true
			case "--config-file":
				s.UVConfigFile = true
			}
		case "cargo":
			if option == "--registry" || option == "--index" {
				s.AddRegistry(value)
			}
		case "composer":
			switch option {
			case "--repository", "--repository-url":
				s.AddRegistry(value)
			case "--working-dir", "-d":
				s.ProjectDir = value
			}
		}
	}
	for i, word := range args {
		if option, value, ok := strings.Cut(word, "="); ok && strings.HasPrefix(word, "--") {
			set(option, value)
		} else if family == "python" && word == "--no-index" {
			s.AddRegistry("local:no-index")
		} else if family == "python" && len(word) > 2 && (word[:2] == "-f" || word[:2] == "-i") {
			set(word[:2], word[2:])
		}
		if i > 0 && strings.HasPrefix(args[i-1], "-") && !strings.Contains(args[i-1], "=") {
			set(args[i-1], word)
		}
	}
}
