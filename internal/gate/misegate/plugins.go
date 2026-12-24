package misegate

import (
	"regexp"
	"slices"
	"strings"
)

// A plugin is a repository of scripts, or of Lua, that mise clones with git
// to install a tool, list its versions or manage its packages. mise runs the
// scripts at once, and no advisory source knows them. So the operator decides
// about each plugin before mise fetches it. One that is installed asks
// nothing more.

// plugin is code mise fetches and runs.
type plugin struct{ name, url string }

func (p plugin) String() string {
	if p.url == "" || p.url == p.name {
		return p.name
	}
	return p.name + " (" + p.url + ")"
}

// key is one name for the forms a plugin has: mise puts asdf:own/asdf-foo in
// the directory asdf-own-asdf-foo, and vfox:v2 of the configuration in v2.
func (p plugin) key() string { return squash(pluginName(p.name)) }

func squash(name string) string {
	return strings.Map(func(c rune) rune {
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'z' {
			return c
		}
		if c >= 'A' && c <= 'Z' {
			return c + 'a' - 'A'
		}
		return -1
	}, name)
}

// pluginName drops the kind of a plugin.
func pluginName(name string) string {
	for _, prefix := range []string{"asdf:", "vfox:", "vfox-backend:"} {
		if rest, ok := strings.CutPrefix(name, prefix); ok {
			return rest
		}
	}
	return name
}

var tomlEntry = regexp.MustCompile(`\A("[^"\\]*"|'[^']*'|[A-Za-z0-9_-]+)\s*=\s*(.*)\z`)

// parsePlugins reads a table of plugins, a name and an address on each line.
// A line in another form counts as a plugin that is not installed.
func parsePlugins(table string) []plugin {
	var out []plugin
	for _, line := range strings.Split(table, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		if m := tomlEntry.FindStringSubmatch(line); m != nil {
			out = append(out, plugin{strings.Trim(m[1], `"'`), strings.Trim(m[2], `"'`)})
		} else {
			out = append(out, plugin{name: line})
		}
	}
	return out
}

// declared are the plugins the configuration names in one table.
func (r *run) declared(key string) ([]plugin, error) {
	paths, err := r.configs()
	if err != nil {
		return nil, err
	}
	var out []plugin
	for _, path := range paths {
		table, err := r.table(path, key)
		if err != nil {
			return nil, err
		}
		out = append(out, parsePlugins(table)...)
	}
	return out, nil
}

// embedded are the registry names whose plugin mise 2026.12.15 carries in its
// own binary: it fetches no plugin code for them. mise cannot be asked which
// they are. Another name for the same tool ("op" for "1password") is fetched.
var embedded = words(`1password aapt2 ag android-sdk ant asciidoctorj azure-functions-core-tools bfs bpkg carthage
	chezscheme chicken chromedriver clickhouse clojure elasticsearch emsdk gcc-arm-none-eabi gcloud graalvm
	groovy jib leiningen lua mysql neovim oci php pipenv poetry scala spring-boot teleport-community
	teleport-ent tinytex v yarn`)

// hasPlugin asks mise for the installed plugins, once. With a configuration
// mise also lists the plugins it only names.
func (r *run) hasPlugin(names ...string) (bool, error) {
	if r.plugins == nil {
		out, err := r.g.Mise("--no-config", "plugins", "ls")
		if err != nil {
			return false, err
		}
		r.plugins = map[string]bool{}
		for _, line := range strings.Split(string(out), "\n") {
			if fields := strings.Fields(line); len(fields) > 0 {
				r.plugins[squash(fields[0])] = true
			}
		}
	}
	return slices.ContainsFunc(names, func(name string) bool {
		return r.plugins[squash(name)] || r.plugins[squash(pluginName(name))]
	}), nil
}

// pluginOf is the plugin that serves a tool, when mise has yet to fetch it.
// A backend safe does not know is a plugin of that name: mise has it, takes
// it from the configuration, or fails.
func (r *run) pluginOf(spec string) (p plugin, missing bool, err error) {
	stripped, _, ok := stripOptions(spec)
	if !ok {
		return plugin{}, false, nil // refused later
	}
	name := specName(stripped)
	full := name
	if !strings.Contains(name, ":") {
		if full, ok = r.resolveBare(name); !ok {
			return plugin{}, false, nil
		}
	}
	backend, source, _ := strings.Cut(full, ":")
	if backend != "asdf" && backend != "vfox" || backend == "vfox" && embedded[name] {
		return plugin{}, false, nil
	}
	has, err := r.hasPlugin(name, full)
	return plugin{name, source}, err == nil && !has, err
}

// gatePlugins gates the plugins some tools need and those the named tables of
// the configuration hold. mise clones every one of [plugins] even to print
// its environment, so this comes before safe asks for that.
func (r *run) gatePlugins(specs []string, tables ...string) int {
	var missing []plugin
	for _, key := range tables {
		plugins, err := r.declared(key)
		if err != nil {
			return r.unreadPlugins()
		}
		for _, p := range plugins {
			has, err := r.hasPlugin(p.name)
			if err != nil {
				return r.unlistedPlugins()
			}
			if !has {
				missing = append(missing, p)
			}
		}
	}
	for _, spec := range specs {
		p, absent, err := r.pluginOf(spec)
		if err != nil {
			return r.unlistedPlugins()
		}
		if absent {
			missing = append(missing, p)
		}
	}
	return r.approvePlugins(missing)
}

func (r *run) unreadPlugins() int {
	return r.infra("cannot read the plugins of the configuration (mise config failed or returned malformed output) — mise would fetch their code and run it")
}

func (r *run) unlistedPlugins() int {
	return r.infra("cannot list the installed plugins (mise plugins ls failed) — safe cannot tell which plugin code mise would fetch")
}

// approvePlugins puts the plugins to the operator in one question. An answer
// holds for the whole command.
func (r *run) approvePlugins(plugins []plugin) int {
	var names []string
	asked := map[string]bool{}
	for _, p := range plugins {
		if key := p.key(); !r.approved[key] && !asked[key] {
			asked[key] = true
			names = append(names, p.String())
		}
	}
	if len(names) == 0 {
		return 0
	}
	what := "the plugin " + names[0]
	if len(names) > 1 {
		what = "the plugins " + strings.Join(names, ", ")
	}
	if code := r.g.Approve(Approval{
		Subject:  strings.Join(names, ", "),
		Event:    "MISE_PLUGIN",
		Says:     "safe: mise " + r.verb + " fetches " + what + " and runs the code in it. No audit covers that code.",
		Question: "safe: fetch and run it, this once?",
		Refusal:  "mise " + r.verb + " — it would fetch " + what + " and run the code in it, which no audit covers; an operator runs the same command at their terminal and confirms (an installed plugin is not asked about again)",
	}); code != 0 {
		return code
	}
	if r.approved == nil {
		r.approved = asked
	}
	for key := range asked {
		r.approved[key] = true
	}
	return 0
}

// pluginValue are the value flags of the commands below.
var pluginValue = words("-C --cd -E --env -j --jobs --minimum-release-age --before")

// plain are the words of a command that are not flags.
func plain(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		switch {
		case pluginValue[args[i]]:
			i++
		case !strings.HasPrefix(args[i], "-"):
			out = append(out, args[i])
		}
	}
	return out
}

// short is true when a cluster of one-letter flags holds the letter.
func short(args []string, letter string) bool {
	return slices.ContainsFunc(args, func(arg string) bool {
		return strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && !pluginValue[arg[:min(2, len(arg))]] && strings.Contains(arg, letter)
	})
}

// gatePluginCommand gates `mise plugins`. An update brings new code into a
// plugin the operator already has, and is only said.
func (r *run) gatePluginCommand(args []string) int {
	r.context(args)
	names := plain(args)
	if len(names) == 0 {
		return 0
	}
	sub, names := names[0], names[1:]
	switch sub {
	case "install", "i", "a", "add":
	case "update", "up", "upgrade":
		r.say("safe: mise plugins update: new plugin code is not audited — review manually if untrusted")
		return 0
	default:
		return 0
	}
	r.verb = "plugins install"
	force := has(args, "--force") || short(args, "f")
	if has(args, "--all") || short(args, "a") {
		if !force {
			return r.gatePlugins(nil, "plugins")
		}
		plugins, err := r.declared("plugins")
		if err != nil {
			return r.unreadPlugins()
		}
		return r.approvePlugins(plugins)
	}
	if len(names) == 0 {
		return 0
	}
	p := plugin{name: names[0]}
	if len(names) > 1 {
		p.url = names[1]
	} else if strings.Contains(p.name, "://") {
		p = plugin{pluginFromURL(p.name), p.name}
	}
	if !force {
		has, err := r.hasPlugin(p.name)
		if err != nil {
			return r.unlistedPlugins()
		}
		if has {
			return 0
		}
	}
	return r.approvePlugins([]plugin{p})
}

// pluginFromURL is the name mise gives a plugin named by its address alone.
func pluginFromURL(url string) string {
	name, _, _ := strings.Cut(url, "#")
	name = strings.TrimSuffix(strings.TrimRight(name, "/"), ".git")
	name = name[strings.LastIndex(name, "/")+1:]
	for _, prefix := range []string{"asdf-", "vfox-", "mise-"} {
		name = strings.TrimPrefix(name, prefix)
	}
	return name
}

// gateVersions gates latest and ls-remote: the plugin of a tool lists its
// versions, so mise fetches it first.
func (r *run) gateVersions(args []string) int {
	r.context(args)
	names := plain(args)
	if len(names) == 0 {
		return 0
	}
	plugins, err := r.declared("plugins")
	if err != nil {
		return r.unreadPlugins()
	}
	tool := plugin{name: specName(names[0])}
	for _, p := range plugins {
		if p.key() != tool.key() {
			continue
		}
		has, err := r.hasPlugin(p.name)
		if err != nil {
			return r.unlistedPlugins()
		}
		if has {
			return 0
		}
		return r.approvePlugins([]plugin{p})
	}
	return r.gatePlugins(names[:1])
}

// gateLock gates lock, which resolves every configured tool and those of the
// tasks.
func (r *run) gateLock(args []string) int {
	r.context(args)
	if r.loadRows() != nil {
		return r.infra("cannot enumerate configured tools (mise ls failed or returned malformed output) — mise lock would fetch their plugins")
	}
	var specs []string
	for _, row := range r.rows {
		specs = append(specs, row.key)
	}
	tasks, err := r.loadTasks()
	if err != nil {
		return r.infra("cannot read the tools of the tasks (mise tasks ls failed or returned malformed output) — mise lock would fetch their plugins")
	}
	for _, t := range tasks {
		for _, tool := range t.targets {
			specs = append(specs, tool.spec)
		}
	}
	return r.gatePlugins(specs, "plugins")
}
