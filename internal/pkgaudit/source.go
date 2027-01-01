package pkgaudit

import (
	"cmp"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/laneredact"
)

// publicNpm is the registry npm uses when nothing selects another one.
const publicNpm = "https://registry.npmjs.org"

// A selection is what one command line, the caller's environment and the
// configuration files say about where a package comes from.
type selection struct {
	caller *callerenv.Env
	// registry holds the sources of the command line, in order. One that is
	// written "@scope:registry=URL" is for that scope only.
	registry     []string
	installer    string
	projectDir   string
	userConfig   string // the file npm's --userconfig names
	globalConfig string
	npmProblem   string // display location only, separate from the source identity
}

func (s selection) home() string { return s.caller.Get("HOME") }

func (s selection) project(file string) string {
	if s.projectDir == "" {
		return "./" + file
	}
	return s.projectDir + "/" + file
}

// first is the first variable of the caller that has a value.
func (s selection) first(names ...string) string {
	for _, name := range names {
		if value := s.caller.Get(name); value != "" {
			return value
		}
	}
	return ""
}

var (
	userinfo       = regexp.MustCompile(`\A([a-zA-Z][a-zA-Z0-9+.-]*://)([^/]*@)(.+)\z`)
	inlineUserinfo = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s]*@)`)
)

// canonicalSource is the form of a source in identities, receipts and
// messages. What can hold a credential (the user, the query, the fragment) is
// not in it.
func canonicalSource(source string) string {
	prefix, rawURL := splitSourcePrefix(source)
	if strings.Contains(rawURL, "://") {
		rawURL, _, _ = strings.Cut(rawURL, "#")
		rawURL, _, _ = strings.Cut(rawURL, "?")
		if m := userinfo.FindStringSubmatch(rawURL); m != nil {
			rawURL = m[1] + m[3]
		}
	}
	return laneredact.Lines(prefix + strings.TrimRight(rawURL, "/"))
}

// redactCredentials strips URL userinfo (including when username or password
// holds "@") and applies laneredact to remove any remaining credential shapes.
func redactCredentials(s string) string {
	if s == "" {
		return s
	}
	return laneredact.Lines(inlineUserinfo.ReplaceAllString(s, `${1}***@`))
}

// splitSourcePrefix separates "@scope:registry=" or a uv named-index prefix
// ("name=") from its URL.
func splitSourcePrefix(source string) (prefix, url string) {
	if scope, rest := splitScoped(source); scope != "" {
		return scope, rest
	}
	if name, rest, ok := strings.Cut(source, "="); ok && indexName.MatchString(name) && strings.Contains(rest, "://") {
		return name + "=", rest
	}
	return "", source
}

// splitScoped separates "@scope:registry=" from its URL.
func splitScoped(source string) (scope, url string) {
	if strings.HasPrefix(source, "@") && strings.Contains(source, ":registry=") {
		at := strings.IndexByte(source, '=') + 1
		return source[:at], source[at:]
	}
	return "", source
}

func sourceURL(source string) string {
	_, url := splitScoped(source)
	return url
}

// sourceSet is a list of sources in canonical form. The last of two equal ones
// stays: a later option of npm wins.
func sourceSet(sources []string) []string {
	var set []string
	for _, source := range sources {
		source = canonicalSource(source)
		if source == "" {
			continue
		}
		set = slices.DeleteFunc(set, func(s string) bool { return s == source })
		set = append(set, source)
	}
	return set
}

func scanLines(file string, line func(string)) {
	raw, err := jsonfile.ReadRegular(file)
	if err != nil {
		return
	}
	for text := range strings.SplitSeq(string(raw), "\n") {
		line(strings.TrimSuffix(text, "\r"))
	}
}

// npm ignores a member's .npmrc. Without running workspace discovery we can
// only give a project precedence when no ancestor could own it.
func standaloneNpmProject(dirs []string) bool {
	for i, dir := range dirs {
		raw, err := jsonfile.ReadRegular(filepath.Join(dir, "package.json"))
		if i != 0 && errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return false
		}
		doc, err := decode(raw)
		manifest, ok := doc.(map[string]any)
		if err != nil || !ok {
			return false
		}
		if _, workspace := manifest["workspaces"]; i != 0 && workspace {
			return false
		}
	}
	return true
}

// npmConfigSettings reads all registry settings files of npm, pnpm, Yarn and
// Bun from the project directory upward, along with user, home, XDG and global
// config files. unreadable is the base name of the first existing file that
// could not be read or parsed.
func (s *selection) npmConfigSettings() (settings npmSettings, unreadable string) {
	home := s.home()
	if home != "" {
		home = absOrClean(home)
	}
	xdg := s.caller.Get("XDG_CONFIG_HOME")
	if xdg != "" {
		xdg = absOrClean(xdg)
	}
	var userNpmrc, globalNpmrc string
	if s.installer == "bun" {
		if xdg != "" {
			userNpmrc = filepath.Join(xdg, ".npmrc")
		}
	} else {
		if u := cmp.Or(s.userConfig, s.first("npm_config_userconfig", "NPM_CONFIG_USERCONFIG")); u != "" {
			userNpmrc = absOrClean(u)
		}
		if g := cmp.Or(s.globalConfig, s.first("npm_config_globalconfig", "NPM_CONFIG_GLOBALCONFIG")); g != "" {
			globalNpmrc = absOrClean(g)
		}
	}

	// Keep the diagnostic location separate from the path. Explicit config
	// paths and the contents of any file can contain sensitive data.
	type candidate struct {
		npmConfigFile
		label string
	}
	var files []candidate
	seen := map[string]bool{}
	add := func(path, label string, read func([]byte) error) {
		if !seen[path] {
			seen[path] = true
			files = append(files, candidate{npmConfigFile{path, read}, label})
		}
	}

	// Only npm with an identified project has project-over-user precedence.
	// Keep looking for other scopes, ancestor/workspace settings, manager files
	// and read errors. A lockfile alone cannot establish this precedence.
	ancestors := ancestorDirs(s.projectDir)
	var overrides npmSettings
	projectFile := func(raw []byte) error {
		if s.installer != "npm" || s.projectDir == "" || !standaloneNpmProject(ancestors) {
			return settings.npmrc(raw)
		}
		if err := overrides.npmrc(raw); err != nil {
			return err
		}
		settings.mergeNpmrc(overrides, npmSettings{})
		return nil
	}
	fallback := func(raw []byte) error {
		var file npmSettings
		if err := file.npmrc(raw); err != nil {
			return err
		}
		settings.mergeNpmrc(file, overrides)
		return nil
	}
	addDir := func(dir, label string, npmrc func([]byte) error) {
		file := func(name string, read func([]byte) error) {
			add(filepath.Join(dir, name), label+"/"+name, read)
		}
		yarn := func() {
			file(".yarnrc.yml", settings.yarnrc)
			file(".yarnrc", settings.yarnrcClassic)
		}
		bun := func() {
			file("bunfig.toml", settings.bunfig)
			file(".bunfig.toml", settings.bunfig)
		}
		if s.installer == "yarn" {
			yarn()
		}
		if s.installer == "bun" {
			bun()
		}
		if npmrc != nil {
			file(".npmrc", npmrc)
		}
		file("pnpm-workspace.yaml", settings.pnpmWorkspace)
		if s.installer != "yarn" {
			yarn()
		}
		if s.installer != "bun" {
			bun()
		}
	}

	addUser := func() {
		if s.installer == "bun" && xdg != "" {
			add(filepath.Join(xdg, ".bunfig.toml"), "$XDG_CONFIG_HOME/.bunfig.toml", settings.bunfig)
		}
		if userNpmrc != "" {
			add(userNpmrc, "npm userconfig", fallback)
		}
	}
	homeFile := fallback
	if userNpmrc != "" {
		homeFile = nil
	}
	for i, dir := range ancestors {
		switch {
		case i == 0:
			addDir(dir, "project", projectFile)
		case dir == home:
			addUser()
			// Yarn Classic also visits every ancestor independently of its userconfig.
			if s.installer == "yarn" {
				homeFile = settings.npmrc
			}
			addDir(dir, "~", homeFile)
		default:
			addDir(dir, "project"+strings.Repeat("/..", i), settings.npmrc)
		}
	}
	addUser()
	if home != "" && !slices.Contains(ancestors, home) {
		addDir(home, "~", homeFile)
	}
	if xdg != "" {
		add(filepath.Join(xdg, ".bunfig.toml"), "$XDG_CONFIG_HOME/.bunfig.toml", settings.bunfig)
		add(filepath.Join(xdg, "pnpm", "rc"), "$XDG_CONFIG_HOME/pnpm/rc", settings.npmrc)
	}
	if home != "" {
		add(filepath.Join(home, ".config", ".bunfig.toml"), "~/.config/.bunfig.toml", settings.bunfig)
		add(filepath.Join(home, ".config", "pnpm", "rc"), "~/.config/pnpm/rc", settings.npmrc)
	}
	if globalNpmrc != "" {
		add(globalNpmrc, "npm globalconfig", fallback)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f.path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err == nil {
			err = f.read(raw)
		}
		if err != nil {
			s.npmProblem = f.label
			return settings, filepath.Base(f.path)
		}
	}
	return settings, ""
}

// npmRegistry is the registry npm, pnpm, yarn, or bun takes a package from.
// It can hold a credential: only the request may use it.
func (s *selection) npmRegistry(name string) string {
	s.npmProblem = ""
	bun := s.installer == "bun"
	var cfg npmSettings
	var cfgUnreadable string
	var cfgLoaded bool
	loadCfg := func() {
		if !cfgLoaded {
			cfg, cfgUnreadable = s.npmConfigSettings()
			cfgLoaded = true
		}
	}

	if scope, _, ok := strings.Cut(name, "/"); ok && strings.HasPrefix(name, "@") {
		// The registry of a scope is a key of its own. A general --registry
		// does not replace it.
		key := scope + ":registry"
		url := ""
		for _, source := range s.registry {
			if rest, ok := strings.CutPrefix(source, key+"="); ok {
				url = rest
			}
		}
		if url != "" {
			return strings.TrimRight(url, "/")
		}
		if !bun {
			if url = s.first("npm_config_"+key, "NPM_CONFIG_"+key); url != "" {
				return strings.TrimRight(url, "/")
			}
		}
		loadCfg()
		if cfgUnreadable != "" {
			return "unreadable:" + cfgUnreadable
		}
		if cfgURL, set := cfg.registryForScope(scope); set {
			if cfgURL == "" {
				return "unreadable:npm-config"
			}
			return strings.TrimRight(cfgURL, "/")
		}
	}
	for _, source := range slices.Backward(s.registry) {
		if scope, _ := splitScoped(source); scope == "" {
			return strings.TrimRight(source, "/")
		}
	}
	if bun {
		// bun reads the names in this order and drops what is not a URL.
		for _, variable := range []string{"BUN_CONFIG_REGISTRY", "NPM_CONFIG_REGISTRY", "npm_config_registry"} {
			if url := s.caller.Get(variable); strings.HasPrefix(url, "http://") || strings.HasPrefix(url, "https://") {
				return strings.TrimRight(url, "/")
			}
		}
	} else if url := s.first("npm_config_registry", "NPM_CONFIG_REGISTRY"); url != "" {
		return strings.TrimRight(url, "/")
	}
	loadCfg()
	if cfgUnreadable != "" {
		return "unreadable:" + cfgUnreadable
	}
	if cfgURL, set := cfg.registryDefault(); set {
		if cfgURL == "" {
			return "unreadable:npm-config"
		}
		return strings.TrimRight(cfgURL, "/")
	}
	return publicNpm
}

// noIndex stands for a resolution that asks no index at all.
const noIndex = "local:no-index"

func pythonTrue(value string) bool {
	switch strings.ToLower(value) {
	case "1", "true", "t", "yes", "y", "on":
		return true
	}
	return false
}

// pythonSources are the indexes pip and uv get from the environment and from
// pip's files. uv.toml, pyproject.toml and the files of /etc are not read:
// the operator or a reviewed project owns them.
func (s selection) pythonSources() []string {
	var out []string
	for _, name := range []string{
		"PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "UV_DEFAULT_INDEX", "UV_INDEX_URL", "UV_INDEX",
		"PIP_FIND_LINKS", "UV_FIND_LINKS", "UV_EXTRA_INDEX_URL",
	} {
		out = append(out, strings.Fields(s.caller.Get(name))...)
	}
	if pythonTrue(s.caller.Get("PIP_NO_INDEX")) || pythonTrue(s.caller.Get("UV_NO_INDEX")) {
		out = append(out, noIndex)
	}
	var files []pipConfig
	if file := s.caller.Get("PIP_CONFIG_FILE"); file != "" {
		files = append(files, readPipConfig(file))
	}
	if venv := s.caller.Get("VIRTUAL_ENV"); venv != "" {
		files = append(files, readPipConfig(venv+"/pip.conf"))
	}
	files = append(files, readPipConfig(s.home()+"/.config/pip/pip.conf"), readPipConfig(s.home()+"/.pip/pip.conf"))
	if s.caller.Get("PIP_INDEX_URL") == "" {
		for _, file := range files {
			if index := file.values("index-url"); len(index) > 0 {
				out = append(out, strings.Fields(index[len(index)-1])...)
				break
			}
		}
	}
	for _, file := range files {
		for _, key := range []string{"extra-index-url", "find-links"} {
			for _, value := range file.values(key) {
				out = append(out, strings.Fields(value)...)
			}
		}
		if value := file.values("no-index"); len(value) > 0 && pythonTrue(value[len(value)-1]) {
			out = append(out, noIndex)
		}
	}
	return out
}

// A pipConfig holds the lines of each option, by section.
type pipConfig map[string]map[string][]string

// values are the lines of one option for an install: [install] wins over
// [global].
func (c pipConfig) values(option string) []string {
	for _, section := range []string{"install", "global"} {
		if lines, ok := c[section][option]; ok {
			return slices.DeleteFunc(slices.Clone(lines), func(line string) bool { return line == "" })
		}
	}
	return nil
}

// readPipConfig reads a file as pip does: "=" or ":" after the option,
// comments, values that go on over deeper lines, and option names in any case
// with "_" or "-".
func readPipConfig(file string) pipConfig {
	config := pipConfig{}
	section, option, indent := "", "", -1
	scanLines(file, func(raw string) {
		line := strings.Trim(raw, " \t\r")
		if line == "" || line[0] == '#' || line[0] == ';' {
			return
		}
		depth := len(raw) - len(strings.TrimLeft(raw, " \t"))
		if option != "" && depth > indent {
			config[section][option] = append(config[section][option], line)
			return
		}
		option = ""
		if line[0] == '[' {
			name, _, _ := strings.Cut(line[1:], "]")
			section = strings.ToLower(strings.Trim(name, " \t"))
			return
		}
		at := strings.IndexAny(line, "=:")
		if at < 0 {
			return
		}
		option = strings.ReplaceAll(strings.ToLower(strings.TrimRight(line[:at], " \t")), "_", "-")
		option, indent = strings.TrimPrefix(option, "--"), depth
		if config[section] == nil {
			config[section] = map[string][]string{}
		}
		config[section][option] = []string{strings.Trim(line[at+1:], " \t\r")}
	})
	return config
}

// goSources are the entries of GOPROXY that are not the public proxy.
func (s selection) goSources() []string {
	var out []string
	for _, part := range strings.FieldsFunc(s.caller.Get("GOPROXY"), func(r rune) bool { return strings.ContainsRune(",| \t\n", r) }) {
		switch strings.TrimSuffix(part, "/") {
		case "https://proxy.golang.org", "direct", "off":
		default:
			out = append(out, part)
		}
	}
	return out
}

// publicGoProxy reports whether go asks the public proxy first, as it does by
// default. With "direct" or "off" it never asks it, and no one else should.
func (s selection) publicGoProxy() bool {
	first, _, _ := strings.Cut(strings.ReplaceAll(s.caller.Get("GOPROXY"), "|", ","), ",")
	first = strings.TrimSuffix(strings.TrimSpace(first), "/")
	return first == "" || first == "https://proxy.golang.org"
}

// cargoSource is the source of a registry of cargo by its name, empty for the
// built-in one. A name without an index in the environment can have one in a
// config.toml, which safe does not read: the name is then the identity.
func (s selection) cargoSource(name string) string {
	if name == "crates-io" {
		return ""
	}
	variable := "CARGO_REGISTRIES_" + strings.ToUpper(strings.NewReplacer("-", "_", ".", "_").Replace(name)) + "_INDEX"
	return cmp.Or(s.caller.Get(variable), "cargo-registry:"+name)
}

// cargoSources rewrites the registry names of the command line as sources.
func (s selection) cargoSources() []string {
	names := s.registry
	if len(names) == 0 {
		// The default registry applies only when the command names none.
		if name := s.caller.Get("CARGO_REGISTRY_DEFAULT"); name != "" {
			names = []string{name}
		}
	}
	var out []string
	for _, name := range names {
		if strings.Contains(name, "://") || strings.HasPrefix(name, "local:") || strings.HasPrefix(name, "cargo-registry:") {
			out = append(out, name)
		} else if source := s.cargoSource(name); source != "" {
			out = append(out, source)
		}
	}
	return out
}

// composerHome is composer's own directory, found as composer finds it.
func (s selection) composerHome() string {
	if dir := s.caller.Get("COMPOSER_HOME"); dir != "" {
		return dir
	}
	var candidates []string
	xdg := slices.ContainsFunc(s.caller.Names(), func(name string) bool { return strings.HasPrefix(name, "XDG_") })
	if xdg || isDir("/etc/xdg") {
		candidates = append(candidates, cmp.Or(s.caller.Get("XDG_CONFIG_HOME"), s.home()+"/.config")+"/composer")
	}
	candidates = append(candidates, s.home()+"/.composer")
	for _, dir := range candidates {
		if isDir(dir) {
			return dir
		}
	}
	return candidates[0]
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// noPackagist stands for a composer whose public repository is turned off.
const noPackagist = "local:packagist-disabled"

// composerSources are the repositories of composer's own config.json, which it
// adds to every command. The repositories of a project's composer.json are the
// project's reviewed choice. A file composer cannot read stops composer, so it
// adds nothing here.
func (s selection) composerSources() []string {
	type repository struct {
		name  string
		value any
	}
	var repositories []repository
	switch written := member(readJSON(s.composerHome()+"/config.json"), "repositories").(type) {
	case []any:
		for _, value := range written {
			repositories = append(repositories, repository{text(member(value, "name")), value})
		}
	case map[string]any:
		for _, name := range sortedKeys(written) {
			repositories = append(repositories, repository{name, written[name]})
		}
	}
	disabled := func(name string) bool { return name == "packagist.org" || name == "packagist" }
	var out []string
	add := func(value any) {
		if url, ok := value.(string); ok {
			out = append(out, strings.Fields(url)...)
		}
	}
	for _, r := range repositories {
		if r.value == false {
			if disabled(r.name) {
				out = append(out, noPackagist)
			}
			continue
		}
		entry, ok := r.value.(map[string]any)
		if !ok {
			continue
		}
		if keys := sortedKeys(entry); len(keys) == 1 && entry[keys[0]] == false {
			if disabled(keys[0]) {
				out = append(out, noPackagist)
			}
			continue
		}
		add(entry["url"])
		packages, ok := entry["package"].([]any)
		if !ok {
			packages = []any{entry["package"]}
		}
		// composer can take either address of a package written in place.
		for _, p := range packages {
			add(member(p, "dist", "url"))
			add(member(p, "source", "url"))
		}
	}
	return out
}

// sources are where a package of an ecosystem can come from, besides the
// ecosystem's public default: empty when nothing selects another place.
func (s *selection) sources(ecosystem, name string) []string {
	set := sourceSet(s.registry)
	var more []string
	switch ecosystem {
	case "npm":
		more = []string{s.npmRegistry(name)}
	case "python":
		more = s.pythonSources()
	case "go":
		more = s.goSources()
	case "rust":
		return sourceSet(s.cargoSources())
	case "php":
		more = s.composerSources()
	}
	for _, source := range more {
		source = canonicalSource(source)
		if source == "" || publicDefault(ecosystem, source) {
			continue
		}
		if !slices.ContainsFunc(set, func(known string) bool { return sourceURL(known) == sourceURL(source) }) {
			set = append(set, source)
		}
	}
	return set
}

// publicDefault reports a source that is only the default, written out.
func publicDefault(ecosystem, source string) bool {
	switch ecosystem + " " + source {
	case "npm " + publicNpm,
		"python https://pypi.org", "python https://pypi.org/simple",
		"php https://repo.packagist.org", "php https://packagist.org":
		return true
	}
	return false
}

// implicitDefault is the identity of the ecosystem's public default source.
const implicitDefault = "implicit-default"

// sourceIdentity names the sources of one check in receipts and approvals. A
// decision holds for the same artifact from the same place only.
func sourceIdentity(sources []string) string {
	if len(sources) == 0 {
		return implicitDefault
	}
	return "explicit:" + strings.Join(sources, " ")
}
