package gate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/pkgaudit"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/tomlread"
	"github.com/superbiche/safe/internal/yamlsubset"
)

// A manager also fetches code that no word of the command names, or from a
// place that no audit covers. Those commands worked before the gate knew of
// them. They go on, and the gate says on one line what they can fetch. It asks
// no service and starts nothing for that, and it says nothing when the code is
// on this machine already or the command cannot fetch it.

// notGated is that line. how is the way to have it checked.
func (g *Gate) notGated(what, how string) {
	g.errorf("safe: %s — not audit-gated; %s", what, how)
}

// Only the operator's run configuration selects warning mode. Every
// unknown or malformed value keeps all three checks enabled.
func (g *Gate) warnManagerCheck(what string) bool {
	if g.Config("install", "manager_checks") != "warn" {
		return false
	}
	g.notGated(what, "manager checks are in warning mode (operator: safe run --manager-checks enforce)")
	return true
}

// asksHelp: the command prints its help. Words after "--" are not options.
func asksHelp(args []string) bool {
	return (Flags{}).has(args, "-h", "--help")
}

// isOn reads the value of a switch in the environment.
func isOn(value string) bool {
	value = strings.ToLower(value)
	return value != "" && value != "0" && value != "false" && value != "no" && value != "off" && value != "n" && value != "f"
}

// --- the manager a project pins ------------------------------------------------

// pinCheck is how to look at a manager before it is fetched. Only the names of
// the known managers and an exact version are ever proposed.
func pinCheck(manager, version string) string {
	if !projectlane.StrictVersion(version) {
		return "to have it checked: pin an exact version, then safe audit package-audit " + manager + "@<version> --ecosystem npm"
	}
	return "to check it: safe audit package-audit " + joinSpec(SplitSpec(managerRelease(manager, version))) + " --ecosystem npm"
}

// pnpmOwn are the commands that pnpm 11 and later run themselves whatever the
// project pins.
var pnpmOwn = words(`cat-file cat-index completion completion-server dlx doctor edit env find-hash profile rt runtime self-update setup shim store
	token with`)

// sayPnpmSwitch tells that pnpm replaces itself with the release the project
// pins before it runs the command, --version and --help included.
func (g *Gate) sayPnpmSwitch(args []string, command string) {
	if _, corepack := g.Host.Caller.Lookup("COREPACK_ROOT"); corepack || g.Via == "corepack" {
		return
	}
	dir, err := physical(g.ProjectDir())
	if err != nil {
		return
	}
	root, workspace := dir, (*yamlsubset.Node)(nil)
	if !slices.Contains(args, "--ignore-workspace") {
		for _, above := range upward(dir) {
			if raw, err := jsonfile.ReadRegular(above + "/pnpm-workspace.yaml"); err == nil {
				root = above
				if documents, err := yamlsubset.Parse(raw); err == nil && len(documents) == 1 {
					workspace = documents[0]
				}
				break
			}
		}
	}
	version, field, onFail := pnpmPin(root)
	if version == "" {
		return
	}
	if set := g.pnpmSetting(args, workspace, "pm-on-fail", "pmOnFail"); set != "" {
		onFail = set
	}
	managed := strings.ToLower(g.pnpmSetting(args, workspace, "manage-package-manager-versions", "managePackageManagerVersions"))
	if managed == "false" || managed == "0" {
		return
	}
	if !projectlane.StrictVersion(version) {
		version = or(pnpmLocked(root), version)
	}
	if g.pnpmResident(version) {
		return
	}
	if g.isCorepack("pnpm") {
		// That release was audited.
		return
	}
	running := g.runningVersion("pnpm")
	if !projectlane.StrictVersion(version) && pkgaudit.NpmSatisfies(running, version) {
		return
	}
	major := leading.FindString(running)
	switch {
	case running == version:
		return
	case major == "10" && (field == "devEngines" || command == "self-update" || command == "setup"):
		return
	case major != "10" && (slices.Contains(pnpmOwn, command) || onFail != "" && onFail != "download"):
		return
	case major == "11" && field == "devEngines" && onFail == "":
		// It stops instead.
		return
	case len(major) == 1:
		// It switches only when it is told to, and this one was not.
		if managed == "" {
			return
		}
	}
	g.notGated("pnpm: this project pins pnpm@"+laneredact.Text(version)+" ("+field+"), which pnpm can download and run when missing", pinCheck("pnpm", version))
}

// pnpmPin is the pnpm that a package.json pins. devEngines comes first.
func pnpmPin(root string) (version, field, onFail string) {
	raw, err := jsonfile.ReadRegular(root + "/package.json")
	if err != nil {
		return "", "", ""
	}
	var doc struct {
		PackageManager any `json:"packageManager"`
		DevEngines     struct {
			PackageManager any `json:"packageManager"`
		} `json:"devEngines"`
	}
	json.Unmarshal(raw, &doc)
	if doc.DevEngines.PackageManager != nil {
		engine := doc.DevEngines.PackageManager
		if list, ok := engine.([]any); ok {
			at := slices.IndexFunc(list, func(entry any) bool { return Text(Member(entry, "name")) == "pnpm" })
			if at < 0 {
				return "", "", ""
			}
			engine, onFail = list[at], "ignore"
			if at == len(list)-1 {
				onFail = "error"
			}
		}
		if Text(Member(engine, "name")) != "pnpm" {
			return "", "", ""
		}
		return Text(Member(engine, "version")), "devEngines", or(Text(Member(engine, "onFail")), onFail)
	}
	manager, version, _ := strings.Cut(Text(doc.PackageManager), "@")
	version, _, _ = strings.Cut(version, "+")
	if manager != "pnpm" || !projectlane.StrictVersion(version) {
		// pnpm takes no range and no address there.
		return "", "", ""
	}
	return version, "packageManager", ""
}

// pnpmSetting is a setting of pnpm: the command line, the environment, the
// workspace, then the project's .npmrc.
func (g *Gate) pnpmSetting(args []string, workspace *yamlsubset.Node, name, key string) string {
	if value, given := optionValue(args, "--"+name, "--config."+name, "--config."+key); given {
		return value
	}
	for _, variable := range append(pnpmVariables(name), "npm_config_"+strings.ReplaceAll(name, "-", "_")) {
		if value := g.Host.Caller.Get(variable); value != "" {
			return value
		}
	}
	if workspace != nil {
		if value := workspace.Get(key).String(); value != "" {
			return value
		}
	}
	raw, _ := jsonfile.ReadRegular(g.ProjectDir() + "/.npmrc")
	value := ""
	for line := range strings.Lines(string(raw)) {
		if option, set, ok := strings.Cut(line, "="); ok && strings.TrimSpace(option) == name {
			value = strings.TrimSpace(set)
		}
	}
	return value
}

// pnpmLocked is the pnpm that the first document of the lockfile holds for a
// range.
func pnpmLocked(root string) string {
	raw, err := jsonfile.ReadRegular(root + "/pnpm-lock.yaml")
	if err != nil {
		return ""
	}
	first, _, _ := strings.Cut(strings.TrimPrefix(string(raw), "---\n"), "\n---")
	if !strings.Contains(first, "packageManagerDependencies:") {
		return ""
	}
	documents, err := yamlsubset.Parse([]byte(first + "\n"))
	if err != nil || len(documents) != 1 {
		return ""
	}
	version := documents[0].Get("importers", ".", "packageManagerDependencies", "pnpm", "version").String()
	if !projectlane.StrictVersion(version) {
		return ""
	}
	return version
}

func (g *Gate) dataHome() string {
	env := g.Host.Caller
	return or(env.Get("XDG_DATA_HOME"), env.Get("HOME")+"/.local/share")
}

func anyMatch(patterns ...string) bool {
	return slices.ContainsFunc(patterns, func(pattern string) bool {
		found, _ := filepath.Glob(pattern)
		return len(found) > 0
	})
}

// pnpmResident: pnpm fetched that release before. Release 10 keeps them in
// .tools, later ones in a store.
func (g *Gate) pnpmResident(version string) bool {
	if !projectlane.StrictVersion(version) {
		return false
	}
	home := or(g.Host.Caller.Get("PNPM_HOME"), g.dataHome()+"/pnpm")
	return anyMatch(home+"/.tools/pnpm/"+version, home+"/.tools/@pnpm+exe/"+version,
		home+"/*store/v*/links/@/pnpm/"+version, home+"/*store/v*/links/@pnpm/*/"+version)
}

// runningVersion is the release of the program behind a manager's name, read
// from its package and never asked, since pnpm would switch to answer. Empty
// when that does not tell.
func (g *Gate) runningVersion(name string) string {
	d, refusal := g.FindDelegate(name)
	if refusal != nil {
		return ""
	}
	path := g.absolute(d.Path)
	if d.Argv0 != "" {
		// Reuse a previous Corepack lookup. A warning must never start
		// another version manager just to learn its current version.
		if path = g.Session.managed[g.Dir+"\x00"+name]; path == "" {
			return ""
		}
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return ""
	}
	dirs := upward(filepath.Dir(real))
	// A script in node_modules/.bin starts the package beside it.
	for _, dir := range append([]string{filepath.Dir(filepath.Dir(real)) + "/" + name}, dirs[:min(len(dirs), 4)]...) {
		var manifest struct{ Name, Version string }
		raw, err := jsonfile.ReadRegular(dir + "/package.json")
		if err == nil && json.Unmarshal(raw, &manifest) == nil && (manifest.Name == name || manifest.Name == "@pnpm/exe") {
			return manifest.Version
		}
	}
	return ""
}

// vpStarts are the commands that vp gives to the project's manager or runs
// with it on PATH.
var vpStarts = words("install i add update up dedupe remove rm un uninstall outdated why explain link ln unlink pm run exec dlx")

// sayVpManager tells that vp fetches the manager it starts: the one the
// project pins, or the newest of the one its lockfile is of.
func (g *Gate) sayVpManager(after []string) {
	if !slices.Contains(vpStarts, g.Subcommand) || asksHelp(after) {
		return
	}
	c := g.newCorepack()
	c.dir, _ = physical(g.ProjectDir())
	manager, version := c.pinned()
	version, _, _ = strings.Cut(version, "+")
	source := "which this project pins"
	if manager == "" {
		version, source = "", "the newest, since this project pins none"
		for _, of := range [][2]string{{"pnpm-workspace.yaml", "pnpm"}, {"pnpm-lock.yaml", "pnpm"}, {"yarn.lock", "yarn"}, {"bun.lock", "bun"}, {"bun.lockb", "bun"}} {
			if manager == "" && c.holds(of[0]) {
				manager = of[1]
			}
		}
	}
	if manager == "" || manager != "bun" && managerOf[manager] != manager || g.vpResident(manager, version) {
		// Another name is not one of vp's managers, and it is not repeated.
		return
	}
	shown := manager
	if version != "" {
		shown += "@" + laneredact.Text(version)
	}
	g.notGated("vp "+g.Subcommand+": vp can download "+shown+", "+source+", and starts that copy itself", pinCheck(manager, version))
}

// holds: the file is in the directory of the command or above it.
func (c *corepackState) holds(name string) bool {
	found := false
	c.above(func(dir string) bool {
		_, err := os.Stat(dir + "/" + name)
		found = err == nil
		return found
	})
	return found
}

func (g *Gate) vpResident(manager, version string) bool {
	if !projectlane.StrictVersion(version) {
		return false
	}
	env := g.Host.Caller
	homes := []string{env.Get("HOME") + "/.vite-plus", g.dataHome() + "/vite-plus"}
	for _, home := range []string{env.Get("VP_HOME"), env.Get("VITE_PLUS_HOME"), env.Get("VP_DATA_DIR")} {
		if home != "" {
			homes = append(homes, home)
		}
	}
	return slices.ContainsFunc(homes, func(home string) bool {
		kept := home + "/package_manager/" + manager + "/"
		return anyMatch(kept+version+"/"+manager, kept+".*-v1/"+version+"/*/"+manager)
	})
}

// --- plugins and releases from a place of their own ------------------------------

// sayYarnPlugin: a plugin is code that each later command of Yarn runs. Yarn
// takes it from its repository or from an address, never from the registry.
func (g *Gate) sayYarnPlugin(after []string) {
	named := operands(after, words("--path --repository --branch"))
	if len(named) < 2 || named[0] != "import" || asksHelp(after) {
		return
	}
	plugin := named[1]
	if plugin == "from" && len(named) > 2 && named[2] == "sources" {
		g.notGated("yarn plugin import from sources: Yarn downloads its repository, builds the plugin and runs it in each later command", "read its source before you commit it")
		return
	}
	if localPlugin.MatchString(plugin) {
		return
	}
	g.notGated("yarn plugin import: Yarn downloads the plugin "+laneredact.Text(plugin)+" outside the npm registry and runs it in each later command", "read the file it writes in .yarn/plugins before you commit it")
}

var localPlugin = regexp.MustCompile(`^\.{0,2}[\\/]`)

// sayUvSelf: "uv self update" takes a release of uv's own, which the package
// of the same version on PyPI does not vouch for.
func (g *Gate) sayUvSelf(all, after []string) {
	named := operands(after, spellings(pythonOptions[uvEveryCommand].value+" --token"))
	if len(named) == 0 || named[0] != "update" || asksHelp(after) || slices.Contains(all, "--dry-run") || g.uvOffline(all) {
		return
	}
	how := "review the release if in doubt"
	if d, refusal := g.FindDelegate("uv"); refusal == nil && strings.HasSuffix(d.Path, ".original") {
		how = "then run safe status: uv installs itself where safe's wrapper is, and can replace it"
	}
	g.notGated("uv self update: uv downloads its own release and replaces itself", how)
}

func (g *Gate) uvOffline(args []string) bool {
	if slices.Contains(args, "--no-offline") {
		return false
	}
	return slices.Contains(args, "--offline") || isOn(g.Host.Caller.Get("UV_OFFLINE"))
}

// sayComposerSelf: Composer takes its releases from getcomposer.org. name can
// be an abbreviation.
func (g *Gate) sayComposerSelf(name string, before, after []string) {
	if len(name) < 3 || !strings.HasPrefix("self-update", name) && !strings.HasPrefix("selfupdate", name) {
		return
	}
	if all := slices.Concat(before, after); asksHelp(all) || (Flags{}).has(all, "-r", "--rollback", "--set-channel-only", "--update-keys") {
		// It goes back to a copy of this machine, or changes a setting.
		return
	}
	g.notGated("composer self-update: Composer downloads its own release from getcomposer.org and replaces itself", "review the release if in doubt")
}

// --- what Bun installs while a program runs -----------------------------------------

var bunScripts = words(".ts .tsx .mts .cts .js .jsx .mjs .cjs")

// bunCommands are Bun's own. Any other word is a file or a script.
var bunCommands = words(`add a audit bake build c check ci compile completions create dev discord exec format getcompletes help i info init install
	link lint login logout list outdated patch patch-commit pm publish r remove repl rm test u udpate unlink up update upgrade why whoami x`)

// bunRunValue are options of "bun run" that can take the next word.
var bunRunValue = words(`-r --preload --require --import --env-file --cwd -c --config --tsconfig-override -d --define -l --loader --port --conditions
	--install --filter -F`)

// sayBunInstall tells which packages Bun would fetch for a program that runs
// without a node_modules. They are named by the program's own text, so nothing
// else knows them, and their versions are chosen as it runs.
func (g *Gate) sayBunInstall(before, after []string) {
	if slices.Contains(bunCommands, g.Subcommand) {
		return
	}
	options, target := before, g.Subcommand
	if target == "run" {
		at := operandIndices(after, bunRunValue)
		code := Flags{Value: bunRunValue}.has(after, "-e", "--eval", "-p", "--print")
		switch {
		case len(at) > 0 && !code:
			options, target = slices.Concat(before, after[:at[0]]), after[at[0]]
		case code:
			options, target = slices.Concat(before, after), ""
		default:
			return
		}
	}
	if asksHelp(options) {
		return
	}
	dir, _ := optionValue(options, "--cwd")
	there := g.at(dir)
	code, inline := optionValue(options, "-e", "--eval", "-p", "--print")
	file := ""
	switch {
	case inline:
	case target == "":
		return
	default:
		if g.Subcommand == "run" && there.packageScript(target) {
			return
		}
		if file = scriptFile(there.absolute(target)); file == "" {
			return
		}
	}
	mode := there.bunInstalls(options)
	if mode == "disable" {
		return
	}
	from, err := physical(there.Path("."))
	if file != "" {
		from, err = physical(filepath.Dir(file))
	}
	if err != nil || mode == "auto" && slices.ContainsFunc(upward(from), func(dir string) bool { return isDir(dir + "/node_modules") }) {
		return
	}
	packages := importedPackages(from, code, file)
	if len(packages) == 0 {
		return
	}
	more := ""
	if len(packages) > 8 {
		packages, more = packages[:8], ", ..."
	}
	what := "the code"
	if file != "" {
		what = ShellWord(target)
	}
	why := "there is no node_modules here"
	if mode != "auto" {
		why = "its automatic installation is on"
	}
	g.notGated("bun: "+why+", so Bun can download what "+what+" imports while it runs ("+strings.Join(packages, ", ")+more+")",
		"to have them checked: name them in package.json and run bun install first")
}

// packageScript: "bun run" takes a script of package.json before a file.
func (g *Gate) packageScript(name string) bool {
	var manifest struct{ Scripts map[string]any }
	raw, err := jsonfile.ReadRegular(g.Path("package.json"))
	return err == nil && json.Unmarshal(raw, &manifest) == nil && manifest.Scripts[name] != nil
}

// bunInstalls is Bun's setting: auto, fallback, force or disable.
func (g *Gate) bunInstalls(options []string) string {
	if slices.Contains(options, "--no-install") {
		return "disable"
	}
	if slices.Contains(options, "-i") {
		return "fallback"
	}
	if mode, given := optionValue(options, "--install"); given {
		return or(mode, "force")
	}
	env, mode := g.Host.Caller, "auto"
	// The file of the project wins over the one of the user.
	for _, file := range []string{or(env.Get("XDG_CONFIG_HOME"), env.Get("HOME")) + "/.bunfig.toml", g.Path("bunfig.toml")} {
		raw, err := jsonfile.ReadRegular(file)
		if err != nil {
			continue
		}
		doc, err := tomlread.Parse(raw)
		if err != nil {
			continue
		}
		switch value := doc.Table("install")["auto"].(type) {
		case string:
			mode = value
		case bool:
			if mode = "disable"; value {
				mode = "fallback"
			}
		}
	}
	return mode
}

// scriptFile is the file that a path names with or without its ending.
func scriptFile(path string) string {
	for _, end := range append([]string{""}, bunScripts...) {
		if info, err := os.Stat(path + end); err == nil && info.Mode().IsRegular() {
			return path + end
		}
	}
	for _, end := range bunScripts {
		if info, err := os.Stat(path + "/index" + end); err == nil && info.Mode().IsRegular() {
			return path + "/index" + end
		}
	}
	return ""
}

var (
	importWord  = regexp.MustCompile(`\b(?:from|import|require|require\.resolve)\s*\(?\s*(?:"([^"\n]+)"|'([^'\n]+)')`)
	packageName = regexp.MustCompile(`^(?:@[a-z0-9~-][a-z0-9._~-]*/)?[a-zA-Z0-9~-][a-zA-Z0-9._~-]*`)
	nodeModules = words(`assert async_hooks buffer bun child_process cluster console constants crypto dgram diagnostics_channel dns domain events
		fs http http2 https inspector module net os path perf_hooks process punycode querystring readline repl stream string_decoder sys timers tls
		trace_events tty undici url util v8 vm wasi worker_threads ws zlib`)
)

// The files that are followed, and how much of each is read.
const (
	importFiles = 200
	importBytes = 1 << 20
)

// importedPackages are the packages that a program names, itself or through
// the files it imports. A name that is made while it runs is not seen.
func importedPackages(dir, code, file string) []string {
	var packages []string
	seen, queue := map[string]bool{}, []string{}
	read := func(text, dir string) {
		for _, match := range importWord.FindAllStringSubmatch(text, -1) {
			word := match[1] + match[2]
			if strings.HasPrefix(word, ".") || strings.HasPrefix(word, "/") {
				if !strings.HasPrefix(word, "/") {
					word = dir + "/" + word
				}
				if next := scriptFile(word); next != "" {
					queue = append(queue, next)
				}
				continue
			}
			name := packageName.FindString(word)
			first, _, _ := strings.Cut(word, "/")
			if name == "" || strings.Contains(word, ":") || slices.Contains(nodeModules, first) || slices.Contains(packages, name) {
				continue
			}
			packages = append(packages, name)
		}
	}
	if file == "" {
		read(code, dir)
	} else {
		queue = append(queue, file)
	}
	for len(queue) > 0 && len(seen) < importFiles {
		file, queue = queue[0], queue[1:]
		file = filepath.Clean(file)
		if seen[file] || !slices.Contains(bunScripts, filepath.Ext(file)) && len(seen) > 0 {
			continue
		}
		seen[file] = true
		if info, err := os.Stat(file); err == nil && info.Size() <= importBytes {
			raw, _ := jsonfile.ReadRegular(file)
			read(string(raw), filepath.Dir(file))
		}
	}
	return packages
}
