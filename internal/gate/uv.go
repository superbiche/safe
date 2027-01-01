package gate

import (
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/tomlread"
)

// spellings are all the ways to write the options of a table.
func spellings(entries string) []string {
	return strings.FieldsFunc(entries, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' })
}

// uvExec is a command of uv that runs a program in an environment of packages.
// value and switches are the options it has besides those of every command.
func uvExec(label, value, switches string) ExecGate {
	every := pythonOptions[uvEveryCommand]
	return ExecGate{
		Label: label, Ecosystem: "python",
		Extra:    words("--with -w"),
		Editable: words("--with-editable"),
		Refuse:   words("--with-requirements"),
		Value:    spellings(every.value + " --overrides --override --build-constraints --build-constraint --no-build-package --no-binary-package --env-file --python-platform " + value),
		Switch:   spellings(every.switches + " -qq -vv -vvv --no-binary --no-env-file " + switches),
	}
}

var uvRun = uvExec("uv run", "--group --only-group --no-group --extra --no-extra --package",
	`--frozen --locked --no-sync --no-project --all-extras --no-dev --dev --only-dev --no-default-groups --all-groups --all-packages
	--no-editable --exact --inexact --active --script -s --gui-script -m --module`)

var uvToolRun = uvExec("uv tool run", "--torch-backend -b", "--system --no-project --lfs")

func init() {
	uvToolRun.From = words("--from")
}

func uv(g *Gate, args []string) int {
	rewritten, code := g.uvCheckRewrite(args)
	if code != 0 {
		return code
	}
	return g.Exec("uv", rewritten...)
}

func (g *Gate) uvCheck(args []string) int {
	_, code := g.uvCheckRewrite(args)
	return code
}

func (g *Gate) uvCheckRewrite(args []string) ([]string, int) {
	args = slices.Clone(args)
	before, after, code := g.Route("uv", args)
	if code != 0 {
		return nil, code
	}
	command := g.Subcommand
	if command == "pip" || command == "tool" {
		// uv takes its global options between the two words as well.
		between, rest, code := g.Route("uv", after)
		if code != 0 {
			return nil, code
		}
		before, after = slices.Concat(before, between), rest
		command += " " + g.Subcommand
	}
	all := slices.Concat(before, after)
	switch command {
	case "sync":
		env := g.Host.Caller
		directory, _ := optionValue(args, "--directory")
		there := g.at(or(directory, env.Get("UV_WORKING_DIR")))
		if script, ok := optionValue(args, "--script"); ok {
			g.Selectors = ReadSelectors("python", args)
			return args, g.auditScript(there, "uv sync", script, true, nil)
		}
		project, _ := optionValue(args, "--project")
		there = there.at(or(project, env.Get("UV_PROJECT")))
		if there.Exists(uvProject...) {
			return args, there.ScanProject()
		}
	case "lock", "export", "tree":
		// They resolve what the script names, and can build a package to read
		// what it needs. In a project they are the lane's, or only read.
		script, ok := optionValue(args, "--script")
		if !ok || asksHelp(all) || g.uvOffline(all) || g.uvFrozen(all) {
			return args, 0
		}
		directory, _ := optionValue(args, "--directory")
		there := g.at(or(directory, g.Host.Caller.Get("UV_WORKING_DIR")))
		if scriptIsLocked(there.Path(script), all) {
			return args, 0
		}
		if g.warnManagerCheck("uv " + command + ": script dependencies") {
			return args, 0
		}
		g.Selectors = ReadSelectors("python", args)
		return args, g.auditScript(there, "uv "+command, script, true, all)
	case "self":
		g.sayUvSelf(all, after)
	case "run":
		g.Selectors = ReadSelectors("python", before)
		run := uvRun
		run.Own = func(options []string, program string) int {
			return g.uvProgram(slices.Concat(before, options), program)
		}
		return args, g.ExecGate(run, after)
	case "tool run":
		g.Selectors = ReadSelectors("python", before)
		rewritten, code := g.ExecGateRewrite(uvToolRun, after)
		if code != 0 {
			return nil, code
		}
		copy(after, rewritten)
		return args, 0
	case "add":
		return args, g.pythonGate(uvAdd, uvAdd, false, all)
	case "tool install":
		g.Selectors = ReadSelectors("python", all)
		if code := g.translateUVToolInstallLatest(after); code != 0 {
			return nil, code
		}
		return args, g.pythonGate(uvToolInstall, uvToolInstall, false, slices.Concat(before, after))
	case "tool upgrade":
		return args, g.uvToolUpgrade(all)
	case "pip install":
		return args, g.pythonGate(uvPipInstall, uvPipInstall, true, all)
	case "pip sync":
		return args, g.pythonGate(uvPipSync, uvPipSync, false, all)
	}
	return args, 0
}

// translateUVToolInstallLatest rewrites explicit public `<pkg>@latest` targets
// (positional or `--from`) in `uv tool install` to `<pkg>==<version>` outside
// install.cooldown_days so both audit and delegation bind to the exact version.
func (g *Gate) translateUVToolInstallLatest(after []string) int {
	valFlags := spellings(pythonOptions[uvEveryCommand].value + " " + pythonOptions[uvToolInstall].value)
	translate := func(token string) (string, bool, int) {
		name, ok := pythonLatestArg(token)
		if !ok {
			return token, false, 0
		}
		out := g.TranslateLatest(LatestRequest{
			Ecosystem: "python", Name: name, OrigSpec: token, Command: "uv tool install", PinSep: "==",
		})
		if out.Code != 0 {
			return "", false, out.Code
		}
		if out.Translated {
			return name + "==" + out.Version, true, 0
		}
		return token, false, 0
	}
	for i := 0; i < len(after); i++ {
		word := after[i]
		if word == "--" {
			for j := i + 1; j < len(after); j++ {
				pinned, changed, code := translate(after[j])
				if code != 0 {
					return code
				}
				if changed {
					after[j] = pinned
				}
			}
			break
		}
		if strings.HasPrefix(word, "--from=") {
			val := strings.TrimPrefix(word, "--from=")
			pinned, changed, code := translate(val)
			if code != 0 {
				return code
			}
			if changed {
				after[i] = "--from=" + pinned
			}
			continue
		}
		if word == "--from" && i+1 < len(after) {
			pinned, changed, code := translate(after[i+1])
			if code != 0 {
				return code
			}
			if changed {
				after[i+1] = pinned
			}
			i++
			continue
		}
		if strings.HasPrefix(word, "-") {
			if !strings.Contains(word, "=") && slices.Contains(valFlags, word) {
				i++
			}
			continue
		}
		pinned, changed, code := translate(word)
		if code != 0 {
			return code
		}
		if changed {
			after[i] = pinned
		}
	}
	return 0
}

// --- a script that names its own packages -------------------------------------

// uvProgram audits the packages that the program of "uv run" declares in its
// own text. options are those of uv.
func (g *Gate) uvProgram(options []string, program string) int {
	const label = "uv run"
	if program == "" || slices.Contains(options, "-m") || slices.Contains(options, "--module") {
		return 0
	}
	directory, _ := optionValue(options, "--directory")
	there := g.at(or(directory, g.Host.Caller.Get("UV_WORKING_DIR")))
	if program == "-" {
		text, err := g.keepInput()
		if err != nil {
			return g.refuse(host.Policy, "safe: BLOCKED %s — the script on standard input could not be read, so the packages it may name cannot be audited; to allow: save it to a file and run that file, then retry; details: safe explain", label)
		}
		return g.auditBlock(label, "the script on standard input", text, nil, true)
	}
	if lower := strings.ToLower(program); strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://") {
		return g.refuse(host.Policy, "safe: BLOCKED %s — the script is at an address, so neither it nor the packages it names can be audited; to allow: download it, read it, then run the local file; details: safe explain", label)
	}
	script := strings.HasSuffix(strings.ToLower(program), ".py")
	for _, option := range options {
		script = script || option == "-s" || option == "--script" || option == "--gui-script"
	}
	if !script {
		return 0
	}
	return g.auditScript(there, label, program, true, options)
}

// auditScript audits the packages that a script names. uv also reads its own
// settings there, and the script's lockfile.
func (g *Gate) auditScript(there *Gate, label, file string, uv bool, options []string) int {
	if strings.Contains(file, "://") {
		return g.refuse(host.Policy, "safe: BLOCKED %s — the script is at an address, so the packages it names cannot be audited; to allow: download it and name the local file, then retry; details: safe explain", label)
	}
	if there.stream(file) {
		return g.refuse(host.Policy, "safe: BLOCKED %s — the script is no regular file, so the packages it names cannot be audited; to allow: save it to a file and name that file, then retry; details: safe explain", label)
	}
	text, err := os.ReadFile(there.Path(file))
	if err != nil {
		// The tool stops on it.
		return 0
	}
	var lock []byte
	if uv && !slices.ContainsFunc(options, func(option string) bool {
		return option == "-U" || strings.HasPrefix(option, "--upgrade") || option == "-P"
	}) {
		lock, _ = jsonfile.ReadRegular(there.Path(file) + ".lock")
	}
	return g.auditBlock(label, "the script "+ShellWord(file), text, lock, uv)
}

func (g *Gate) auditBlock(label, subject string, text, lock []byte, uv bool) int {
	block, found := scriptBlock(string(text))
	if !found {
		return 0
	}
	doc, err := tomlread.Parse([]byte(block))
	dependencies, whole := doc.Strings("dependencies")
	if err != nil || !whole {
		return g.refuse(host.Policy, "safe: BLOCKED %s — %s names packages in a block that is no valid TOML, so they cannot be audited; to allow: correct the block, then retry; details: safe explain", label, subject)
	}
	settings := tomlread.Table{}
	if uv {
		settings = doc.Table("tool", "uv")
		g.Selectors.uvSettings(settings)
	}
	locked := lockedVersions(lock)
	var specs []string
	for _, dependency := range dependencies {
		r := readRequirement(dependency)
		for _, r := range r.sources(settings.Table("sources")) {
			if version := locked[r.name+" "+r.specifier]; version != "" && r.address == "" {
				r.specifier = "==" + version
			}
			if !r.local {
				specs = append(specs, r.spec())
			}
		}
	}
	return g.CheckMany("python", specs...)
}

// uvFrozen: the lockfile is used as it is, or only looked for.
func (g *Gate) uvFrozen(args []string) bool {
	if slices.Contains(args, "--check-exists") || slices.Contains(args, "--frozen") {
		return true
	}
	return isOn(g.Host.Caller.Get("UV_FROZEN")) && !slices.Contains(args, "--no-frozen")
}

// relocks are options that can make uv choose again what a lockfile holds.
var relocks = words(`-U --upgrade -P --upgrade-package --upgrade-group --refresh --refresh-package --resolution --prerelease --pre --fork-strategy
	--exclude-newer --exclude-newer-package --no-sources --no-sources-package --index --default-index -i --index-url --extra-index-url -f
	--find-links --no-index --index-strategy --config-file --no-config -p --python`)

// scriptIsLocked reports whether the script's lockfile answers for every
// package that the script names. uv then has nothing to fetch.
func scriptIsLocked(file string, args []string) bool {
	for _, word := range args {
		name, _, _ := strings.Cut(word, "=")
		if slices.Contains(relocks, name) || len(name) > 2 && name[1] != '-' && slices.Contains(words("-P -i -f -p"), name[:2]) {
			return false
		}
	}
	lock, err := jsonfile.ReadRegular(file + ".lock")
	text, unread := jsonfile.ReadRegular(file)
	if err != nil || unread != nil {
		return false
	}
	block, found := scriptBlock(string(text))
	doc, err := tomlread.Parse([]byte(block))
	dependencies, whole := doc.Strings("dependencies")
	if !found || err != nil || !whole {
		return false
	}
	settings := doc.Table("tool", "uv")
	for setting := range settings {
		if setting != "sources" {
			// Another one can have changed what the lockfile has to hold.
			return false
		}
	}
	locked, sources := lockedVersions(lock), settings.Table("sources")
	for _, dependency := range dependencies {
		for _, r := range readRequirement(dependency).sources(sources) {
			if !r.local && (r.address != "" || locked[r.name+" "+r.specifier] == "") {
				return false
			}
		}
	}
	return true
}

// scriptBlock is the metadata a Python script carries in comments: from the
// line "# /// script" to the last "# ///" of the comment lines after it.
func scriptBlock(text string) (block string, found bool) {
	var lines []string
	end := -1
	for line := range strings.Lines(text) {
		line = strings.TrimRight(line, " \t\r\n")
		switch {
		case !found:
			found = line == "# /// script"
		case !strings.HasPrefix(line, "#"):
			return strings.Join(lines[:max(end, 0)], "\n"), end >= 0
		case line == "# ///":
			end = len(lines)
			lines = append(lines, "")
		default:
			lines = append(lines, strings.TrimPrefix(line[1:], " "))
		}
	}
	return strings.Join(lines[:max(end, 0)], "\n"), end >= 0
}

// uvSettings are the sources that uv's own settings name.
func (s *Selectors) uvSettings(settings tomlread.Table) {
	for _, key := range []string{"index-url", "extra-index-url", "find-links"} {
		list, _ := settings.Strings(key)
		if one := settings.Text(key); one != "" {
			list = append(list, one)
		}
		for _, source := range list {
			s.AddRegistry(source)
			s.FindLinks = s.FindLinks || key == "find-links"
		}
	}
	indexes, _ := settings.Tables("index")
	for _, index := range indexes {
		if source := index.Text("url"); source != "" {
			s.AddRegistry(source)
		}
	}
}

// requirement is one package as Python tools name it.
type requirement struct {
	name, specifier string
	// address is where it comes from when that is not a registry. local: it
	// is a path of this machine.
	address string
	local   bool
}

var requirementParts = regexp.MustCompile(`^\s*([A-Za-z0-9._-]+)\s*(?:\[[^\]]*\])?\s*(.*)$`)

var nameRuns = regexp.MustCompile(`[-_.]+`)

// distribution is the one spelling of a Python package's name.
func distribution(name string) string {
	return strings.ToLower(nameRuns.ReplaceAllString(name, "-"))
}

func readRequirement(text string) requirement {
	parts := requirementParts.FindStringSubmatch(text)
	if parts == nil {
		return requirement{name: strings.TrimSpace(text)}
	}
	r := requirement{name: distribution(parts[1])}
	if address, ok := strings.CutPrefix(parts[2], "@"); ok {
		// A marker after an address stands behind a space.
		address, _, _ = strings.Cut(strings.TrimSpace(address), " ")
		r.address = address
		r.local = strings.HasPrefix(address, "file:") || !strings.Contains(address, "://")
		return r
	}
	specifier, _, _ := strings.Cut(parts[2], ";")
	r.specifier = strings.Trim(strings.Join(strings.Fields(specifier), ""), "()")
	return r
}

// spec is the requirement for the auditor.
func (r requirement) spec() string {
	if r.address != "" {
		return r.address
	}
	return PythonSpec(r.name + r.specifier)
}

// exact: only one version answers to it.
func (r requirement) exact() bool {
	return r.address == "" && strings.HasPrefix(r.specifier, "==") && !strings.ContainsAny(r.specifier, ",*")
}

// sources applies tool.uv.sources, which says where a package comes from in
// place of the registry. It can give several, for several machines.
func (r requirement) sources(table tomlread.Table) []requirement {
	for name, value := range table {
		if distribution(name) != r.name || r.address != "" {
			continue
		}
		list := []tomlread.Table{}
		if one, ok := value.(tomlread.Table); ok {
			list = append(list, one)
		} else {
			list, _ = table.Tables(name)
		}
		var out []requirement
		for _, source := range list {
			from := r
			from.locate(source)
			out = append(out, from)
		}
		return out
	}
	return []requirement{r}
}

// locate reads the keys that uv writes for a package from elsewhere.
func (r *requirement) locate(source tomlread.Table) {
	switch {
	case source.Text("git") != "":
		r.address = "git+" + strings.TrimPrefix(source.Text("git"), "git+")
	case source.Text("url") != "":
		r.address = source.Text("url")
	default:
		for _, key := range words("path directory editable workspace") {
			if _, here := source[key]; here && source[key] != false {
				r.local = true
			}
		}
	}
}

// lockedVersions are the versions a script's lockfile holds, by the
// requirement they were locked for: "name specifier". uv locks again when the
// script names something else, so only an unchanged requirement counts.
func lockedVersions(raw []byte) map[string]string {
	out := map[string]string{}
	doc, err := tomlread.Parse(raw)
	if err != nil {
		return out
	}
	packages, _ := doc.Tables("package")
	versions := map[string]string{}
	for _, held := range packages {
		name := held.Text("name")
		if _, twice := versions[name]; twice {
			versions[name] = ""
			continue
		}
		versions[name] = held.Text("version")
	}
	named, _ := doc.Table("manifest").Tables("requirements")
	for _, r := range named {
		if version := versions[r.Text("name")]; version != "" {
			out[r.Text("name")+" "+strings.ReplaceAll(r.Text("specifier"), " ", "")] = version
		}
	}
	return out
}

// --- the installed tools ------------------------------------------------------

// uvToolUpgrade audits what "uv tool upgrade" can move: the tools it names and
// the packages installed with them.
func (g *Gate) uvToolUpgrade(args []string) int {
	p, code := g.readPython(uvToolUpgrade, uvToolUpgrade, args)
	if code != 0 {
		return code
	}
	g.Selectors = p.sources
	env := g.Host.Caller
	dir := or(env.Get("UV_TOOL_DIR"), or(env.Get("XDG_DATA_HOME"), env.Get("HOME")+"/.local/share")+"/uv/tools")
	tools := p.packages
	if p.all {
		tools = nil
		entries, _ := os.ReadDir(g.Path(dir))
		for _, entry := range entries {
			if _, err := os.Stat(g.Path(dir) + "/" + entry.Name() + "/uv-receipt.toml"); err == nil {
				tools = append(tools, entry.Name())
			}
		}
	}
	var specs []string
	for _, tool := range tools {
		// The auditor's spelling of a version, "name@1.0", is uv's too.
		name, version, _ := strings.Cut(tool, "@")
		asked := readRequirement(name)
		raw, err := os.ReadFile(g.Path(dir) + "/" + asked.name + "/uv-receipt.toml")
		if err != nil {
			// uv says that it is not installed.
			specs = append(specs, tool)
			continue
		}
		receipt, err := tomlread.Parse(raw)
		installed, whole := receipt.Table("tool").Tables("requirements")
		if err != nil || !whole {
			return g.refuse(host.Policy, "safe: BLOCKED uv tool upgrade — the record of the installed tool %s could not be read, so what an upgrade installs cannot be audited; to allow: install it again (uv tool install --force %s==<version>), then retry; details: safe explain", ShellWord(asked.name), ShellWord(asked.name))
		}
		for _, entry := range installed {
			r := requirement{name: entry.Text("name"), specifier: entry.Text("specifier")}
			r.locate(entry)
			if source := entry.Text("index"); source != "" {
				g.Selectors.AddRegistry(source)
			}
			switch {
			case r.local:
			case r.name == asked.name && (version != "" || asked.specifier != ""):
				specs = append(specs, tool)
			case !r.exact():
				// One pinned to a version stays as it is.
				specs = append(specs, r.spec())
			}
		}
	}
	return g.CheckMany("python", specs...)
}
