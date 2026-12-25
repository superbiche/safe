package pkgaudit

import (
	"bytes"
	"cmp"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/audittool"
	"github.com/superbiche/safe/internal/privtrust"
)

// npmRegistries is a program for node. npm does not print a registry whose
// URL holds a credential, though it uses it. Its own loader says it to the
// program, which prints it without the credential.
//
//go:embed npm-registries.cjs
var npmRegistries string

// scopeRegistry is the registry npm itself gives a scope, in the directory
// and with the options of the command. It is empty when npm has none for it.
func (a *Auditor) scopeRegistry(s selection, scope string) (string, error) {
	dir := cmp.Or(s.projectDir, ".")
	npm, err := a.tools.Manager(a.ctx, "npm", dir)
	if err != nil {
		return "", err
	}
	key := scope + ":registry"
	var options []string
	for _, source := range s.registry {
		if strings.HasPrefix(source, key+"=") {
			options = append(options, "--"+source)
		}
	}
	if s.userConfig != "" {
		options = append(options, "--userconfig="+s.userConfig)
	}
	if s.globalConfig != "" {
		options = append(options, "--globalconfig="+s.globalConfig)
	}
	// npm asks its default registry whether there is a new npm, and a project
	// chooses that address. This question must ask the network nothing. It
	// comes last, so that nothing before it turns the check on again.
	options = append(options, "--update-notifier=false")
	out, err := a.askManager(npm, dir, append([]string{"config", "get", key}, options...)...)
	if err != nil {
		return a.loadedRegistry(npm, dir, key, options)
	}
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	registry := strings.Join(strings.Fields(lines[len(lines)-1]), "")
	if registry == "undefined" || registry == "null" {
		registry = ""
	}
	return registry, nil
}

// askManager runs the caller's own package manager for a question.
func (a *Auditor) askManager(path, dir string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(a.ctx, 30*time.Second)
	defer cancel()
	cmd := a.host.AsCaller(ctx, path, args...)
	cmd.Env, cmd.Dir = audittool.StepEnv(a.host), dir
	var out bytes.Buffer
	cmd.Stdout = &out
	err := runLimited(cmd)
	return out.Bytes(), err
}

var errUnread = errors.New("npm did not say its registry")

// npmHome is the directory of the npm behind a command, empty when there is
// none beside it. The command can be a link to npm's own program, or, in a
// version manager's directory, a script that starts it.
func npmHome(npm string) string {
	program, err := filepath.EvalSymlinks(npm)
	if err != nil {
		return ""
	}
	if filepath.Base(program) != "npm-cli.js" {
		program = filepath.Dir(filepath.Dir(program)) + "/lib/node_modules/npm/bin/npm-cli.js"
	}
	if !isFile(program) {
		return ""
	}
	return filepath.Dir(filepath.Dir(program))
}

func (a *Auditor) loadedRegistry(npm, dir, key string, options []string) (string, error) {
	home := npmHome(npm)
	if home == "" {
		return "", errUnread
	}
	node, err := a.tools.Manager(a.ctx, "node", dir)
	if err != nil {
		return "", errUnread
	}
	// "--" keeps an option of npm from being read as one of node.
	args := append([]string{"-e", npmRegistries, "--", home, key}, options...)
	out, err := a.askManager(node, dir, args...)
	var registry string
	if err != nil || json.Unmarshal(out, &registry) != nil {
		return "", errUnread
	}
	return registry, nil
}

// A lockEntry is one package of an npm lockfile, under every name it has: the
// directory it installs to, the name it declares, and the package an alias
// stands for.
type lockEntry struct {
	path, declared, alias string
	version, resolved     string
	link, bundled         bool
}

// aliasTarget is the package behind "npm:name@range".
func aliasTarget(value any) string {
	target, ok := strings.CutPrefix(text(value), "npm:")
	if !ok {
		return ""
	}
	if at := strings.LastIndexByte(target, '@'); at > 0 {
		target = target[:at]
	}
	return target
}

var lockDependencies = []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"}

// lockEntries reads a lockfile of npm, of any version.
func lockEntries(lock, manifest any) ([]lockEntry, bool) {
	var entries []lockEntry
	if packages, ok := member(lock, "packages").(map[string]any); ok {
		// An entry does not always say the package behind its alias. The range
		// that asked for it does.
		aliases := map[string][]string{}
		collect := func(from any) {
			for _, group := range lockDependencies {
				ranges, _ := member(from, group).(map[string]any)
				for _, key := range sortedKeys(ranges) {
					if target := aliasTarget(ranges[key]); target != "" && !slices.Contains(aliases[key], target) {
						aliases[key] = append(aliases[key], target)
					}
				}
			}
		}
		collect(manifest)
		for _, key := range sortedKeys(packages) {
			collect(packages[key])
		}
		for _, key := range sortedKeys(packages) {
			at := strings.LastIndex(key, "node_modules/")
			if at < 0 || at > 0 && key[at-1] != '/' {
				continue
			}
			entry := packages[key]
			base := lockEntry{
				path: key[at+len("node_modules/"):], declared: text(member(entry, "name")), version: text(member(entry, "version")),
				resolved: text(member(entry, "resolved")), link: member(entry, "link") == true, bundled: member(entry, "inBundle") == true,
			}
			if len(aliases[base.path]) == 0 {
				entries = append(entries, base)
			}
			for _, alias := range aliases[base.path] {
				base.alias = alias
				entries = append(entries, base)
			}
		}
		return entries, true
	}
	dependencies, ok := member(lock, "dependencies").(map[string]any)
	var walk func(map[string]any)
	walk = func(level map[string]any) {
		for _, key := range sortedKeys(level) {
			entry := level[key]
			version := text(member(entry, "version"))
			one := lockEntry{
				path: key, alias: aliasTarget(version), version: version, resolved: text(member(entry, "resolved")),
				link: strings.HasPrefix(version, "file:") || strings.HasPrefix(version, "link:"), bundled: member(entry, "bundled") == true,
			}
			if strings.HasPrefix(version, "npm:") {
				one.version = version[strings.LastIndexByte(version, '@')+1:]
			}
			entries = append(entries, one)
			deeper, _ := member(entry, "dependencies").(map[string]any)
			walk(deeper)
		}
	}
	walk(dependencies)
	return entries, ok
}

func (e lockEntry) names() []string {
	names := []string{e.path, e.declared, e.alias}
	return slices.DeleteFunc(names, func(name string) bool { return name == "" })
}

type lockedPrivate struct {
	name, version string
	match         privtrust.Match
	link          bool // a package of the project itself: nothing is fetched
}

// lockedPrivates are the private entries of a lockfile. npm fetches an entry
// from the URL the lockfile holds, so each must lie under the origin of its
// registry. With only, the entries of that package alone count. A refusal ends
// the reading.
func (a *Auditor) lockedPrivates(view *privtrust.View, file string, manifest any, only string) ([]lockedPrivate, *privateAnswer) {
	entries, ok := lockEntries(readJSON(file), manifest)
	if !ok {
		return nil, ask("private_project_unmodelled",
			"the npm lockfile "+filepath.Base(file)+" could not be read, so safe cannot show where its private entries come from",
			"regenerate the lockfile with a current npm"+confirmHint).about(cmp.Or(only, "project"), "lockfile")
	}
	var found []lockedPrivate
	for _, entry := range entries {
		if only != "" && !slices.Contains(entry.names(), only) {
			continue
		}
		for _, name := range entry.names() {
			m := view.Match("npm", name)
			if !isPrivate(m) {
				continue
			}
			version := cmp.Or(entry.version, "unknown")
			var p *privateAnswer
			switch {
			case m.Lane == "conflict":
				p = conflict(m)
			case entry.link:
				found = append(found, lockedPrivate{name: name, version: version, match: m, link: true})
				continue
			case entry.bundled:
				p = ask("private_project_unmodelled",
					"the lockfile installs this private name bundled inside another package, so its bytes do not come from "+m.Origin,
					"depend on it directly from the private registry"+confirmHint)
			case entry.resolved == "":
				p = ask("private_project_unmodelled",
					"the lockfile entry "+entry.path+" records no resolved URL, so safe cannot show it comes from "+m.Origin,
					"regenerate the lockfile against the private registry"+confirmHint)
			case !privtrust.UnderOrigin(entry.resolved, m.Origin):
				p = crossRegistry("the lockfile resolves this private name (entry "+entry.path+") from "+sourceLabel(entry.resolved)+
					", not from its private registry "+m.Origin, "regenerate the lockfile against the private registry")
			default:
				p = a.blocked("npm", name, version)
			}
			if p != nil {
				return nil, p.about(name, version)
			}
			found = append(found, lockedPrivate{name: name, version: version, match: m})
		}
	}
	return found, nil
}

// redirectsLockfile reports an option that makes npm read another lockfile,
// or none.
func redirectsLockfile(arg string) bool {
	switch arg {
	case "--", "-C", "-g", "--no-package-lock", "--package-lock=false":
		return true
	}
	name, _, _ := strings.Cut(arg, "=")
	return slices.Contains([]string{"--prefix", "--cwd", "--dir", "--global", "--location", "--lockfile-version"}, name)
}

// NpmProject is the "private-npm-project" command: before a command of a
// project runs, every registered scope must map to its origin, and every
// private entry of the lockfile must come from there.
func (a *Auditor) NpmProject(options map[string]string, argv []string) int {
	dir := strings.TrimSuffix(cmp.Or(options["--project-dir"], "."), "/")
	view, err := a.privateView()
	if err != nil {
		return a.host.Refuse(exitInfrastructure, "safe audit: %v", err)
	}
	if view == nil || !isFile(dir+"/package.json") || len(view.Registries("npm")) == 0 {
		return exitGO
	}
	tool, gate := options["--tool"], options["--gate"] == "install"
	manifest := readJSON(dir + "/package.json")
	lock := ""
	for _, name := range []string{"npm-shrinkwrap.json", "package-lock.json"} {
		if lock == "" && isFile(dir+"/"+name) {
			lock = dir + "/" + name
		}
	}
	finish := func(p *privateAnswer) int { return a.finish("npm", gate, false, *p) }
	visible := privateNames(view, manifest, lock, argv)
	if len(visible) > 0 {
		reason := ""
		root, _ := manifest.(map[string]any)
		_, workspaces := root["workspaces"]
		redirect := slices.IndexFunc(argv, redirectsLockfile)
		switch {
		case tool != "npm":
			reason = tool + " resolution is not modelled by the private-registry lane"
		case workspaces:
			reason = "npm workspace roots are not modelled by the private-registry lane"
		case redirect >= 0:
			name, _, _ := strings.Cut(argv[redirect], "=")
			reason = "the npm argument " + name + " redirects or disables the lockfile safe reads"
		}
		if reason != "" {
			names := make([]string, len(visible))
			for i, m := range visible {
				names[i] = m.Name
			}
			return finish(ask("private_project_unmodelled",
				"this "+tool+" project operation touches private-registry names ("+strings.Join(names, ", ")+"), and "+reason,
				"use npm without that argument in the project root, or an operator may confirm at an interactive terminal").about(names[0], "project"))
		}
	} else if tool != "npm" {
		return exitGO
	}
	if p := a.scopeMappings(view, selection{
		caller: a.host.Caller, projectDir: dir, userConfig: options["--npm-userconfig"], globalConfig: options["--npm-globalconfig"],
	}); p != nil {
		return finish(p)
	}
	var lines []privateLine
	seen := map[string]bool{}
	say := func(spec, line string) {
		lines = append(lines, privateLine{spec, line})
		a.host.Errorf("[safe audit] ALLOWED_VIA_PRIVATE_REGISTRY: %s — %s", audittool.Clean(spec), line)
	}
	if lock != "" {
		found, p := a.lockedPrivates(view, lock, manifest, "")
		if p != nil {
			return finish(p)
		}
		for _, entry := range found {
			seen[entry.name] = true
			spec := entry.name + "@" + entry.version
			if entry.link || slices.ContainsFunc(lines, func(l privateLine) bool { return l.Package == spec }) {
				continue
			}
			say(spec, auditLine(entry.match, entry.name, entry.version, "", ""))
		}
	}
	// A name with no entry yet resolves through the mapping that was checked.
	command := "npm-" + cmp.Or(options["--class"], "install")
	for _, m := range visible {
		if m.Lane != "private" || seen[m.Name] {
			continue
		}
		if p := a.blocked("npm", m.Name, "unknown"); p != nil {
			return finish(p)
		}
		line := auditLine(m, m.Name, "unknown", "", command)
		lines = append(lines, privateLine{m.Name + "@" + command, line})
		a.host.Errorf("[safe audit] ALLOWED_VIA_PRIVATE_REGISTRY: %s — %s", audittool.Clean(m.Name), line)
	}
	return a.allowed(lines)
}

// scopeMappings checks where npm takes each registered scope from. A scope
// npm does not map at all would come from the public registry.
func (a *Auditor) scopeMappings(view *privtrust.View, s selection) *privateAnswer {
	origins := view.NpmScopeOrigins()
	for _, scope := range sortedKeys(origins) {
		registry, err := a.scopeRegistry(s, scope)
		if err != nil {
			return unasked(err, "npm could not report its registry for "+scope).about(scope, "project")
		}
		for _, origin := range origins[scope] {
			if registry == "" || !privtrust.UnderOrigin(registry, origin) {
				return crossRegistry("npm maps "+scope+" to "+sourceLabel(registry)+", not to its private registry "+origin,
					"map the scope to the private registry ("+scope+":registry="+origin+"/ in .npmrc)").about(scope, "project")
			}
		}
	}
	return nil
}

// privateNames are the private packages a command can be seen to touch: those
// of the manifest, of the lockfile and of the command line.
func privateNames(view *privtrust.View, manifest any, lock string, argv []string) []privtrust.Match {
	var names []string
	for _, group := range lockDependencies {
		ranges, _ := member(manifest, group).(map[string]any)
		for key, value := range ranges {
			names = append(names, key, aliasTarget(value))
		}
	}
	for _, arg := range argv {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if _, target, ok := strings.Cut(arg, "@npm:"); ok {
			arg = target
		}
		name, _ := splitSpec(arg)
		names = append(names, name)
	}
	if lock != "" {
		entries, _ := lockEntries(readJSON(lock), nil)
		for _, entry := range entries {
			names = append(names, entry.names()...)
		}
	}
	slices.Sort(names)
	var found []privtrust.Match
	for _, name := range slices.Compact(names) {
		if m := view.Match("npm", name); name != "" && isPrivate(m) {
			found = append(found, m)
		}
	}
	return found
}
