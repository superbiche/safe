package gate

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/pkgaudit"
)

// The install commands of pip and uv.
const (
	pipInstall     = "pip install"
	uvPipInstall   = "uv pip install"
	uvPipSync      = "uv pip sync"
	uvAdd          = "uv add"
	uvToolInstall  = "uv tool install"
	uvToolUpgrade  = "uv tool upgrade"
	uvEveryCommand = "uv"
)

// pythonOptions are all the options of a command: those that take a value and
// the switches. An entry is the name the gate uses, then the other spellings.
// They follow pip 26.0, with the options older releases had and those of
// download, wheel and lock, and uv 0.11 with its hidden aliases. A switch listed under value hides the word after it. The
// other mistake only audits a value.
var pythonOptions = map[string]struct{ value, switches string }{
	pipInstall: {
		value: `--requirement,-r --constraint,-c --build-constraint --requirements-from-script --editable,-e --group
			--index-url,-i,--pypi-url --extra-index-url --find-links,-f --target,-t --platform --python-version --implementation --abi --root --prefix
			--src,--source,--source-dir,--source-directory --upgrade-strategy --config-settings,-C --progress-bar --root-user-action --report
			--all-releases --only-final --no-binary --only-binary --uploaded-prior-to --python --log,--log-file,--local-log --keyring-provider
			--proxy --retries --timeout,--default-timeout --exists-action --trusted-host --cert --client-cert --cache-dir --use-feature
			--use-deprecated --resume-retries --install-option --global-option --build,-b,--build-dir,--build-directory --download,-d
			--download-cache --allow-external --allow-unverified --dest,--destination-dir,--destination-directory --wheel-dir,-w --output,-o`,
		switches: `--no-deps,--no-dependencies --dry-run --user --no-user --upgrade,-U --force-reinstall --ignore-installed,-I
			--ignore-requires-python --no-build-isolation --use-pep517 --no-use-pep517 --check-build-dependencies --break-system-packages --compile
			--no-compile --no-warn-script-location --no-warn-conflicts --require-hashes --no-clean --pre --prefer-binary --no-index --help,-h --debug
			--isolated --require-virtualenv,--require-venv --verbose,-v --version,-V --quiet,-q --no-input --no-cache-dir
			--disable-pip-version-check --no-color --no-python-version-warning --process-dependency-links --use-wheel --no-use-wheel --egg
			--allow-all-external --no-verify`,
	},
	uvEveryCommand: {
		value: `--allow-insecure-host,--trusted-host --cache-dir --color --config-file --config-setting,--config-settings,-C
			--config-settings-package --constraint,--constraints,-c --default-index --directory --exclude-newer --exclude-newer-package
			--extra-index-url --find-links,-f --fork-strategy --index --index-strategy --index-url,-i --keyring-provider --link-mode
			--no-build-isolation-package --no-sources-package --prerelease --preview-features,--preview-feature --project --python,-p --python-fetch
			--python-preference --refresh-package --reinstall-package --resolution --upgrade-group --upgrade-package,-P`,
		switches: `--allow-python-downloads --binary --build --compile-bytecode,--compile --force-reinstall --help,-h --isolated
			--managed-python --native-tls --no-build --no-build-isolation --no-cache,-n,--no-cache-dir --no-color --no-compile-bytecode,--no-compile
			--no-config --no-index --no-managed-python --no-native-tls --no-offline --no-preview --no-progress --no-python-downloads --no-refresh
			--no-reinstall --no-sources --no-upgrade --offline --pre --preview --quiet,-q --refresh --reinstall --show-settings --system-certs
			--upgrade,-U --verbose,-v --version,-V`,
	},
	uvPipInstall: {value: uvPipValue, switches: uvPipSwitches},
	uvPipSync:    {value: uvPipValue, switches: uvPipSwitches},
	// --no-binary and --editable take a value on "uv pip" and none on the two
	// commands below.
	uvAdd: {
		value: `--requirement,--requirements,-r --bounds --branch --extra --group --marker,-m --no-binary-package
			--no-build-package --no-editable-package --no-install-package --optional --package --rev --script --tag`,
		switches: `--active --dev --editable --no-editable --frozen --lfs --locked --no-binary --no-install-local
			--no-install-project --no-install-workspace --no-sync --raw,--raw-sources --workspace --no-workspace`,
	},
	uvToolInstall: {
		value: `--from --with,-w --with-editable --with-executables-from --with-requirements --override,--overrides
			--build-constraint,--build-constraints,-b --exclude,--excludes --no-binary-package --no-build-package --python-platform --torch-backend`,
		switches: `--editable,-e --force --lfs --no-binary`,
	},
	uvToolUpgrade: {
		value:    `--no-binary-package --no-build-package --python-platform --torch-backend`,
		switches: `--all --lfs --no-binary`,
	},
}

const (
	uvPipValue = `--requirement,--requirements,-r --editable,-e --override,--overrides --build-constraint,--build-constraints,-b
		--exclude,--excludes --extra --group --no-binary --only-binary --no-editable-package --prefix --target,-t --python-platform
		--python-version --torch-backend --cert --client-cert`
	uvPipSwitches = `--all-extras --no-all-extras --allow-empty-requirements --no-allow-empty-requirements --break-system-packages
		--no-break-system-packages --deps --no-deps --disable-pip-version-check --dry-run --exact --inexact --no-exact --no-editable
		--require-hashes --no-require-hashes --strict --no-strict --system --no-system --user --verify-hashes --no-verify-hashes`
)

type pythonOption struct {
	name  string
	value bool
}

// pythonInstall is an install command of pip or uv as the tool reads it.
type pythonInstall struct {
	gate *Gate
	// command is its key in pythonOptions, label the command for a message.
	command, label string
	options        map[string]pythonOption

	// packages are audited. local are paths of this machine, files the
	// requirement and constraint files, in the order of the command, and
	// scripts the Python files whose own text names packages.
	packages, local, files, scripts  []string
	sources                          Selectors
	pipSettings                      map[string]string
	privatePipInputs, pipSourceBound bool
	// project: the command takes the project scan. all: it names every tool.
	project, editable, all      bool
	directory, projectDir, from string
	// with are the packages to sort, withEditable those to install in
	// editable mode.
	with, withEditable []string
}

func (g *Gate) readPython(command, label string, args []string) (*pythonInstall, int) {
	p := &pythonInstall{gate: g, command: command, label: label, options: map[string]pythonOption{}}
	if code := g.oneLine(label, args...); code != 0 {
		return p, code
	}
	tables := []string{command}
	if command != pipInstall {
		tables = []string{uvEveryCommand, command}
	}
	for _, table := range tables {
		p.know(pythonOptions[table].value, true)
		p.know(pythonOptions[table].switches, false)
	}
	if code := p.environment(args); code != 0 {
		return p, code
	}
	if code := p.read(args); code != 0 {
		return p, code
	}
	if p.pipSettings != nil {
		if code := p.configuredPipInputs(); code != 0 {
			return p, code
		}
	}
	there := g.at(p.directory)
	for _, spec := range p.with {
		p.add(there, spec)
	}
	for _, spec := range p.withEditable {
		p.addEditable(there, spec)
	}
	return p, 0
}

func (p *pythonInstall) know(entries string, value bool) {
	for _, entry := range words(entries) {
		spellings := strings.Split(entry, ",")
		for _, spelling := range spellings {
			p.options[spelling] = pythonOption{spellings[0], value}
		}
	}
}

func (p *pythonInstall) refuse(format string, args ...any) int {
	return p.gate.refuse(host.Policy, "safe: BLOCKED "+p.label+" — "+format+"; details: safe explain", args...)
}

// environment takes the settings of the environment that name packages or the
// project. pip reads every long option there, after PIP_, and adds the command
// line to a list. uv has a few names, and the command line replaces them.
func (p *pythonInstall) environment(args []string) int {
	env := p.gate.Host.Caller
	if p.command == pipInstall {
		flags := Flags{Value: spellings(pythonOptions[pipInstall].value)}
		isolated := flags.has(args, "--isolated")
		if !flags.has(args, "-h", "--help") {
			p.pipSettings = p.gate.pipConfigured(isolated)
			if p.pipSettings != nil && !isolated {
				for _, key := range []string{"index-url", "extra-index-url", "find-links", "no-index"} {
					if value := env.Get("PIP_" + strings.ToUpper(strings.ReplaceAll(key, "-", "_"))); value != "" {
						p.pipSettings[key] = value
					}
				}
			}
		}
		for _, name := range env.Names() {
			setting, ours := strings.CutPrefix(name, "PIP_")
			option := "--" + strings.ReplaceAll(strings.ToLower(setting), "_", "-")
			if !ours || !slices.Contains(words(pipInputs), option) {
				continue
			}
			if !isolated && env.Get(name) != "" {
				// It replaces the one of the files.
				delete(p.pipSettings, option[2:])
			}
			for _, value := range words(env.Get(name)) {
				if code := p.take(option, value); code != 0 {
					return code
				}
			}
		}
		return 0
	}
	p.directory, p.projectDir = env.Get("UV_WORKING_DIR"), env.Get("UV_PROJECT")
	for name, option := range map[string]string{"UV_CONSTRAINT": "--constraint", "UV_OVERRIDE": "--override", "UV_BUILD_CONSTRAINT": "--build-constraint"} {
		given := slices.ContainsFunc(args, func(word string) bool {
			word, _, _ = strings.Cut(word, "=")
			return p.options[word].name == option
		})
		if _, known := p.options[option]; known && !given {
			p.files = append(p.files, words(env.Get(name))...)
		}
	}
	return 0
}

const pipInputs = "--requirement --constraint --build-constraint --requirements-from-script --editable --group"

// Add only file settings that survived the environment and command line.
// Keep the original argument and environment checks even in warning mode.
func (p *pythonInstall) configuredPipInputs() int {
	var active []string
	for _, option := range words(pipInputs) {
		if p.pipSettings[option[2:]] != "" {
			active = append(active, option)
		}
	}
	if len(active) == 0 {
		return 0
	}
	warn := p.gate.warnManagerCheck(p.label + ": dependencies from pip configuration")
	if sources := pkgaudit.PipConfigSources(p.pipSettings); len(sources) > 0 {
		// A public project scan of configuration-only inputs could publish
		// private names. Still check explicit specs against their actual
		// sources. Configuration is never an explicit private-origin grant.
		p.privatePipInputs = !warn
		p.pipSourceBound = true
		if strings.TrimSpace(p.pipSettings["find-links"]) != "" {
			p.sources.FindLinks = true
		}
		for _, source := range sources {
			p.sources.AddRegistry(source)
		}
		return 0
	}
	if warn {
		return 0
	}
	files, scripts := p.files, p.scripts
	p.files, p.scripts = nil, nil
	for _, option := range active {
		p.gate.errorf("safe: %s: pip's configuration file sets '%s'; what it names is gated as if the command named it", p.label, option[2:])
		for _, value := range words(p.pipSettings[option[2:]]) {
			if code := p.take(option, value); code != 0 {
				return code
			}
		}
	}
	p.files, p.scripts = append(p.files, files...), append(p.scripts, scripts...)
	return 0
}

// pipConfigured are the options that pip's configuration files set for the
// command, in the order pip reads the files: the machine's, the user's, the
// one of pip's own environment, then PIP_CONFIG_FILE, which takes the place of
// the user's.
func (g *Gate) pipConfigured(isolated bool) map[string]string {
	env := g.Host.Caller
	home, named := env.Get("HOME"), env.Get("PIP_CONFIG_FILE")
	if named == os.DevNull {
		return nil
	}
	var files []string
	for _, dir := range strings.Split(or(env.Get("XDG_CONFIG_DIRS"), "/etc/xdg"), ":") {
		if dir != "" {
			files = append(files, dir+"/pip/pip.conf")
		}
	}
	files = append(files, "/etc/pip.conf")
	replaced := false
	if named != "" {
		_, err := os.Stat(g.Path(named))
		replaced = err == nil
	}
	if !isolated && !replaced && home != "" {
		files = append(files, home+"/.pip/pip.conf", or(env.Get("XDG_CONFIG_HOME"), home+"/.config")+"/pip/pip.conf")
	}
	if d, refusal := g.FindDelegate(g.Tool); refusal == nil && d.Argv0 == "" {
		files = append(files, filepath.Dir(filepath.Dir(g.absolute(d.Path)))+"/pip.conf")
	} else if environment := env.Get("VIRTUAL_ENV"); environment != "" {
		files = append(files, environment+"/pip.conf")
	}
	if replaced {
		files = append(files, g.Path(named))
	}
	return pkgaudit.PipSettings(g.Subcommand, files)
}

func (p *pythonInstall) read(args []string) int {
	var named []string
	for i := 0; i < len(args); i++ {
		word := args[i]
		if word == "--" {
			named = append(named, args[i+1:]...)
			break
		}
		if len(word) < 2 || word[0] != '-' {
			named = append(named, word)
			continue
		}
		if strings.HasPrefix(word, "--") {
			name, value, attached := strings.Cut(word, "=")
			option, known, meanings := p.long(name)
			if len(meanings) > 0 {
				return p.refuse("'%s' is an abbreviated option that can stand for: %s; to allow: write the full option name, then retry", OptionName(word), strings.Join(meanings, " "))
			}
			if !known {
				// A package after it is audited whichever way the tool reads
				// it. An option after it may be its value.
				if !attached && i+1 < len(args) && strings.HasPrefix(args[i+1], "-") {
					return p.refuse("cannot tell whether unrecognized option '%s' takes the word after it as its value; to allow: write it as --<name>=<value>, or as the last word of the command, then retry", OptionName(word))
				}
				continue
			}
			if option.value && !attached {
				if i++; i == len(args) {
					// The tool refuses an option without its value.
					break
				}
				value = args[i]
			}
			if code := p.take(option.name, value); code != 0 {
				return code
			}
			continue
		}
		// Short options in one word. The first that takes a value ends it.
		for rest := word[1:]; rest != ""; {
			name := "-" + rest[:1]
			rest = rest[1:]
			option, known := p.options[name]
			if !known {
				return p.refuse("unrecognized short option '%s', so what follows it cannot be told; to allow: write the full option name, then retry", OptionName(name))
			}
			value := ""
			if option.value {
				value = rest
				if p.command != pipInstall {
					// pip keeps an "=" after the letter as part of the value.
					value = strings.TrimPrefix(value, "=")
				}
				if rest == "" {
					if i++; i == len(args) {
						break
					}
					value = args[i]
				}
				rest = ""
			}
			if code := p.take(option.name, value); code != 0 {
				return code
			}
		}
	}

	if p.command == uvPipSync {
		p.files = append(named, p.files...)
		p.project = true
		return 0
	}
	if p.from != "" {
		// "--from <spec> <name>" installs the spec. A name that carries more
		// than a name is audited too.
		if len(named) == 1 && plainName.MatchString(named[0]) {
			named = nil
		}
		named = append([]string{p.from}, named...)
	}
	for _, word := range named {
		if strings.HasPrefix(word, "-") {
			return p.refuse("'%s' stands where a package is expected and starts with a dash; to allow: remove it, then retry", OptionName(word))
		}
	}
	if p.editable && p.command == uvToolInstall {
		p.withEditable = append(p.withEditable, named...)
	} else {
		p.with = append(p.with, named...)
	}
	return 0
}

var plainName = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// long finds a long option. pip takes any prefix that can only be one option.
// uv takes none. meanings are what a refused abbreviation could stand for.
func (p *pythonInstall) long(name string) (option pythonOption, known bool, meanings []string) {
	if option, known = p.options[name]; known {
		return option, true, nil
	}
	for spelling, candidate := range p.options {
		if strings.HasPrefix(spelling, name) && !slices.Contains(meanings, candidate.name) {
			meanings = append(meanings, candidate.name)
			option = candidate
		}
	}
	if len(meanings) == 1 && p.command == pipInstall {
		return option, true, nil
	}
	slices.Sort(meanings)
	return pythonOption{}, false, meanings
}

// take records an option and its value.
func (p *pythonInstall) take(name, value string) int {
	switch name {
	case "--requirement":
		p.requirements(value)
	case "--with-requirements":
		p.requirements(nonEmpty(strings.Split(value, ","))...)
	case "--constraint", "--override", "--build-constraint":
		p.files = append(p.files, p.constraintFiles(value)...)
	case "--requirements-from-script":
		p.scripts = append(p.scripts, value)
	case "--all":
		p.all = true
	case "--editable":
		if p.command == uvToolInstall || p.command == uvAdd {
			p.editable = true
		} else {
			p.project = true
		}
	case "--group":
		if p.command == uvAdd {
			// It names where the package is recorded.
			return 0
		}
		if at := strings.LastIndexByte(value, ':'); at >= 0 && value[:at] != "pyproject.toml" && value[:at] != "./pyproject.toml" {
			return p.refuse("the dependency group is in another project's pyproject.toml, which the scan of this one does not cover; to allow: run the command in that project's directory")
		}
		p.project = true
	case "--index-url", "--extra-index-url", "--default-index", "--index":
		if p.pipSettings != nil {
			if name == "--index-url" {
				p.pipSettings["index-url"] = value
			} else if name == "--extra-index-url" {
				p.pipSettings["extra-index-url"] += " " + value
			}
		}
		p.sources.AddRegistry(value)
	case "--find-links":
		if p.pipSettings != nil {
			p.pipSettings["find-links"] += " " + value
		}
		p.sources.AddRegistry(value)
		p.sources.FindLinks = true
	case "--no-index":
		if p.pipSettings != nil {
			p.pipSettings["no-index"] = "true"
		}
		p.sources.AddRegistry("local:no-index")
	case "--directory":
		p.directory = value
	case "--project":
		p.projectDir = value
	case "--config-file":
		p.sources.UVConfigFile = p.command != pipInstall
	case "--from":
		p.from = value
	case "--with", "--with-executables-from":
		p.with = append(p.with, splitRequirements(value)...)
	case "--with-editable":
		p.withEditable = append(p.withEditable, splitRequirements(value)...)
	}
	return 0
}

// requirements sorts the files that list packages. uv takes a script there,
// for the packages it names.
func (p *pythonInstall) requirements(files ...string) {
	for _, file := range files {
		if p.command != pipInstall && strings.HasSuffix(file, ".py") && filepath.Base(file) != "setup.py" {
			p.scripts = append(p.scripts, file)
			continue
		}
		p.files = append(p.files, file)
		p.project = true
	}
}

// constraintFiles are the files one value names. Before 0.13 uv splits it on
// spaces. When its version cannot be read, both readings count.
func (p *pythonInstall) constraintFiles(value string) []string {
	if p.command == pipInstall || !strings.Contains(value, " ") {
		return []string{value}
	}
	split, known := p.gate.uvSplitsOnSpaces()
	var files []string
	if !known || !split {
		files = append(files, value)
	}
	if !known || split {
		files = append(files, nonEmpty(strings.Split(value, " "))...)
	}
	return files
}

var uvVersion = regexp.MustCompile(`^uv (\d+)\.(\d+)\.`)

func (g *Gate) uvSplitsOnSpaces() (split, known bool) {
	delegate, refusal := g.FindDelegate("uv")
	if refusal != nil {
		return false, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd, finish := g.DelegateCommand(ctx, delegate, "--version")
	defer finish()
	out, err := cmd.Output()
	version := uvVersion.FindSubmatch(out)
	if err != nil || version == nil {
		return false, false
	}
	major, _ := strconv.Atoi(string(version[1]))
	minor, _ := strconv.Atoi(string(version[2]))
	return major == 0 && minor < 13, true
}

func nonEmpty(list []string) []string {
	return slices.DeleteFunc(list, func(member string) bool { return member == "" })
}

// splitRequirements splits a list of requirements as uv does: a comma inside
// an extras list or before a version specifier separates nothing.
func splitRequirements(list string) []string {
	var out []string
	current := ""
	for _, part := range strings.Split(list, ",") {
		if current != "" && (strings.Count(current, "[") > strings.Count(current, "]") || strings.IndexAny(strings.TrimSpace(part), "<>=!~") == 0) {
			current += "," + part
			continue
		}
		out = append(out, strings.TrimSpace(current))
		current = part
	}
	return nonEmpty(append(out, strings.TrimSpace(current)))
}

// localArtifact is an archive of this machine: a file, not the name of a
// package.
func (g *Gate) localArtifact(word string) bool {
	if strings.Contains(word, "://") || strings.HasPrefix(word, "git+") {
		return false
	}
	if !slices.ContainsFunc(words(".whl .tar.gz .tgz .zip"), func(suffix string) bool { return strings.HasSuffix(word, suffix) }) {
		return false
	}
	info, err := os.Stat(g.Path(word))
	return strings.Contains(word, "/") || err == nil && info.Mode().IsRegular()
}

// localPath: no package has a name that starts with a dot or a slash.
func (g *Gate) localPath(word string) bool {
	return strings.HasPrefix(word, ".") || strings.HasPrefix(word, "/") || g.localArtifact(word)
}

// add sorts one package argument. there is where the command reads its paths.
func (p *pythonInstall) add(there *Gate, spec string) {
	address := strings.HasPrefix(spec, "git+") || strings.HasPrefix(spec, "http://") || strings.HasPrefix(spec, "https://")
	switch {
	case spec == "":
	case there.localPath(spec):
		p.local = append(p.local, spec)
	case address && p.command != uvToolInstall:
		// The tool fetches it, and there is no package to audit.
	default:
		p.packages = append(p.packages, PythonSpec(spec))
	}
}

// addEditable sorts what "uv tool install" installs in editable mode: a local
// project, by its path or by the bare name of a directory, or a package.
func (p *pythonInstall) addEditable(there *Gate, spec string) {
	info, err := os.Stat(there.Path(spec))
	if there.localPath(spec) || err == nil && info.IsDir() {
		p.local = append(p.local, spec)
		p.project = true
		return
	}
	p.add(there, spec)
}

// at is the same command read from another directory.
func (g *Gate) at(dir string) *Gate {
	if dir == "" {
		return g
	}
	there := *g
	there.Dir = g.Path(dir)
	return &there
}

// oneLine refuses a word with a line break. The tool reads such a word whole,
// as one file or as "name\n==1.0". A reader behind the gate that works by line
// would see another one. The word is not shown.
func (g *Gate) oneLine(label string, words ...string) int {
	for _, word := range words {
		if strings.ContainsAny(word, "\n\r") {
			return g.refuse(host.Policy, "safe: BLOCKED %s — an argument holds a line break, so the gate could audit another file or package than the one the tool reads; to allow: rename the file, or pass one package or value per argument, without line breaks, then retry; details: safe explain", label)
		}
	}
	return 0
}

// pythonGate gates an install command: its requirement files and the project
// by a scan, then every package it names by an audit. isolate says that the
// installer can run without its own configuration.
func (g *Gate) pythonGate(command, label string, isolate bool, args []string) int {
	p, code := g.readPython(command, label, args)
	if code != 0 {
		return code
	}
	g.Selectors = p.sources
	there := g.at(p.directory)
	if p.directory != "" {
		if info, err := os.Stat(there.Dir); err != nil || !info.IsDir() {
			// uv stops on it.
			return 0
		}
	}
	return p.check(there, isolate)
}

func (p *pythonInstall) check(g *Gate, isolate bool) int {
	files := make([]string, len(p.files))
	for i, file := range p.files {
		if strings.Contains(file, "://") {
			return p.refuse("requirement file '%s' is remote and cannot be audited; download it and pass the local path instead", laneredact.Text(string(laneredact.Redact([]byte(file)))))
		}
		if g.stream(file) {
			return p.refuse("requirements read from '%s' cannot be audited (standard input, a pipe or not a file); save them to a file and pass its path instead", laneredact.Text(file))
		}
		files[i] = file
		if strings.HasPrefix(file, "-") {
			// A program behind the gate would read it as an option.
			files[i] = "./" + file
		}
	}
	if len(files) > 0 {
		if code := g.PrivateProject("python-project", "python", p.label, append([]string{"--"}, files...)...); code != 0 {
			return code
		}
	}
	if p.command == uvAdd && p.projectDir != "" {
		// The command changes that project. Its files stay relative to the
		// directory of the command.
		if info, err := os.Stat(g.Path(p.projectDir)); err == nil && info.IsDir() {
			for i := range files {
				files[i] = g.absolute(files[i])
			}
			g = g.at(p.projectDir)
		}
	}
	// "uv add" installs the project it changes, as "uv sync" does.
	if p.project || p.command == uvAdd && g.Exists(uvProject...) {
		// The tool stops on a file it cannot read.
		readable := slices.DeleteFunc(files, func(file string) bool {
			opened, err := os.Open(g.Path(file))
			opened.Close()
			return err != nil
		})
		if code := g.ScanProject(readable...); code != 0 {
			return code
		}
	}
	for _, path := range p.local {
		g.logArtifact(path)
	}
	for _, script := range p.scripts {
		if code := g.auditScript(p.gate.at(p.directory), p.label, script, p.command != pipInstall, nil); code != 0 {
			return code
		}
	}
	// The installer can do without its configuration only when nothing else
	// in the command needs it.
	isolate = isolate && !p.pipSourceBound && !p.project && len(p.local) == 0 && len(p.scripts) == 0
	g.Selectors.PythonIsolated = isolate
	code := g.CheckMany("python", p.packages...)
	if code == 0 && p.privatePipInputs {
		var d Document
		d.Private.Decision = "private_route_unmodelled"
		d.Private.Detail = "pip configuration adds dependencies from a non-default source; a public scan could disclose private package names"
		d.Private.Hint = "review the configured requirements and their sources at an operator terminal"
		return g.PrivateTerminus(PrivateDecision, "configured dependencies", "python", p.label, d)
	}
	if code == 0 && isolate && g.Session.PrivatePython {
		g.isolatePython()
	}
	return code
}

var uvProject = words("uv.lock pyproject.toml")

// stream is a source that only one program can read, or no file at all.
func (g *Gate) stream(file string) bool {
	if file == "-" || file == "/dev/stdin" || strings.HasPrefix(file, "/dev/fd/") {
		return true
	}
	if held, _ := filepath.Match("/proc/*/fd/*", file); held {
		return true
	}
	info, err := os.Stat(g.Path(file))
	return err == nil && !info.Mode().IsRegular()
}

func (g *Gate) absolute(name string) string {
	name = g.Path(name)
	if here, err := os.Getwd(); err == nil && !strings.HasPrefix(name, "/") {
		return here + "/" + name
	}
	return name
}

// isolatePython starts the installer without a configuration file or a source
// from the environment: the registry a private package was allowed from is
// then the only one it has.
func (g *Gate) isolatePython() {
	env := g.Host.Caller
	if g.Tool == "uv" {
		env.Set("UV_NO_CONFIG", "1")
		env.Unset(words("UV_CONFIG_FILE UV_INDEX UV_INDEX_URL UV_EXTRA_INDEX_URL UV_DEFAULT_INDEX UV_FIND_LINKS UV_NO_INDEX")...)
		return
	}
	env.Set("PIP_CONFIG_FILE", os.DevNull)
	env.Unset(words("PIP_INDEX_URL PIP_EXTRA_INDEX_URL PIP_FIND_LINKS PIP_NO_INDEX")...)
}

// logArtifact records which archive of this machine was installed.
func (g *Gate) logArtifact(path string) {
	if !g.localArtifact(path) {
		return
	}
	extra := "path=" + path
	if info, err := os.Stat(g.Path(path)); err == nil && info.Mode().IsRegular() {
		if real, err := filepath.EvalSymlinks(g.absolute(path)); err == nil {
			extra = "path=" + real
		}
		if file, err := os.Open(g.Path(path)); err == nil {
			defer file.Close()
			sum := sha256.New()
			if _, err := io.Copy(sum, file); err == nil {
				extra += fmt.Sprintf(" sha256=%x", sum.Sum(nil))
			}
		}
	}
	g.Log("python", path, "LOCAL_ARTIFACT", extra)
}

func pip(g *Gate, args []string) int {
	before, after, code := g.Route(g.Tool, args)
	if code != 0 {
		return code
	}
	if slices.Contains(words("install upgrade download wheel lock"), g.Subcommand) {
		// The options before the command count too.
		if code := g.pythonGate(pipInstall, g.Tool+" "+g.Subcommand, true, slices.Concat(before, after)); code != 0 {
			return code
		}
	}
	return g.Exec(g.Tool, args...)
}
