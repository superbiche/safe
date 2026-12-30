//go:build linux

package pnpm

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
)

const breakageAbove = "fix the pnpm installation or its configuration, then retry"

// hooks are the files pnpm loads as code to resolve.
var hooks = []string{".pnpmfile.cjs", ".pnpmfile.mjs"}

// Read establishes what the plan rests on. Everything that is read from a file
// comes before the first pnpm in a copy of the project.
func (c *command) Read(r *lane.Run) *lane.Stop { return c.ungated(r, c.readAll(r)) }

func (c *command) readAll(r *lane.Run) *lane.Stop {
	policy, err := lane.Cooldown(r.Config)
	if err != nil {
		return lane.Refuse(host.Policy, "the configuration key install.cooldown_days is "+laneredact.Text(err.Error())+", which the lane cannot honour (a whole number of days from 0 to 36500)",
			"set install.cooldown_days in the operator's run configuration to a whole number of days from 0 to 36500 (0 disables the cooldown), then retry")
	}
	r.Policy = policy
	if !host.Executable(r.Gate.Host.Dir + "/safe-audit") {
		return lane.Missing("the advisory reader is unavailable", "rerun install.sh")
	}
	for _, step := range []func(*lane.Run) *lane.Stop{c.copyProject, c.arguments, c.lockfiles} {
		if stop := step(r); stop != nil {
			return stop
		}
	}
	if stop := c.admit(r, c.names, false); stop != nil {
		return stop
	}
	if stop := c.decide(r); stop != nil {
		return stop
	}
	if stop := c.project(r); stop != nil {
		return stop
	}
	if stop := c.settings(r); stop != nil {
		return stop
	}
	if stop := c.admit(r, c.names, true); stop != nil {
		return stop
	}
	return c.translateLatest(r)
}

// decide ends the routing. pnpm remove goes to the ordinary gate for any cause.
func (c *command) decide(r *lane.Run) *lane.Stop {
	stop := r.Decide(c.snapshot, ".npmrc")
	if stop != nil && stop.Route == lane.Refused && c.line.verb == "remove" {
		return r.OneShot(stop.Stake)
	}
	return stop
}

// copyProject takes the one copy every later step reads.
func (c *command) copyProject(r *lane.Run) *lane.Stop {
	at := func(name string) string { return r.Project + "/" + name }
	c.live = map[string]string{}
	if !lane.Exists(at("package.json")) {
		for _, name := range []string{"package.yaml", "package.json5"} {
			if lane.Exists(at(name)) {
				if stop := c.copyFile(r, name); stop != nil {
					return stop
				}
				r.Collect("a project whose manifest is "+name, name)
				return c.decide(r)
			}
		}
		// pnpm add writes the manifest, and a workspace can do without one at
		// its root.
		if c.line.verb != "add" && !lane.Exists(at("pnpm-workspace.yaml")) {
			return r.OneShot("without a package.json pnpm " + r.Verb + " installs nothing")
		}
		c.bare = true
	}
	for _, name := range append([]string{"package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml", ".npmrc"}, hooks...) {
		c.live[name] = "absent"
		if lane.Exists(at(name)) {
			if stop := c.copyFile(r, name); stop != nil {
				return stop
			}
		}
	}
	for _, name := range hooks {
		if c.live[name] != "absent" {
			r.Collect("a pnpmfile, code that pnpm loads to resolve", name)
		}
	}
	if c.live["pnpm-lock.yaml"] != "absent" {
		r.Plan.Before = c.snapshot + "/pnpm-lock.yaml"
	}
	if info, err := os.Lstat(at("node_modules")); err == nil && !info.IsDir() {
		c.place("a node_modules that is a symbolic link")
	}
	if stop := c.npmrc(r); stop != nil {
		return stop
	}
	if stop := c.workspaces(r); stop != nil {
		return stop
	}
	for _, dir := range c.members {
		if info, err := os.Lstat(at(dir + "/node_modules")); !c.line.lockOnly && err == nil && !info.IsDir() {
			return r.Unsupported("a " + laneredact.Text(dir+"/node_modules") + " that is a symbolic link or not a directory")
		}
	}
	for _, file := range c.workspace.patches {
		if stop := c.copyFile(r, file); stop != nil {
			return stop
		}
	}
	return c.manifests(r)
}

func (c *command) copyFile(r *lane.Run, name string) *lane.Stop {
	file := filepath.Clean(r.Project + "/" + name)
	if !lane.Regular(file) || lane.Physical(file) != file {
		return r.Unsupported("a " + laneredact.Text(name) + " that is missing, a link or a special file")
	}
	raw, err := lane.ReadFile(file)
	if err == nil {
		err = lane.WriteFile(c.snapshot+"/"+name, raw)
	}
	if err != nil {
		return lane.Broken("cannot snapshot "+name, "verify the project files and retry")
	}
	c.live[name] = lane.Digest(raw)
	if !slices.Contains(c.files, name) {
		c.files = append(c.files, name)
	}
	return nil
}

func (c *command) read(name string) []byte {
	raw, _ := lane.ReadFile(c.snapshot + "/" + name)
	return raw
}

// settingWord is a name that every reader of an .npmrc reads the same way.
var settingWord = regexp.MustCompile(`\A[a-z][a-z0-9-]*\z`)

// npmrc holds the project's own .npmrc to the same allow-list as npm's lane
// before any pnpm reads it. A credential helper refuses outright; any other
// setting outside the allow-list takes the one-shot route when committed, and
// refuses by setting name when introduced.
func (c *command) npmrc(r *lane.Run) *lane.Stop {
	if c.live[".npmrc"] == "absent" {
		return nil
	}
	lines := strings.Split(string(c.read(".npmrc")), "\n")
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		key, _, given := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		switch {
		case isTokenHelper(key):
			return r.Unsupported("a tokenHelper, a program pnpm starts, in the project's .npmrc")
		case given && settingWord.MatchString(key) && !takes(key):
			lines[i] = "" // left from before pnpm 11, which takes no such setting from this file
		}
	}
	view, stop := r.Private()
	if stop != nil {
		return stop
	}
	for _, refusal := range projectlane.AdmitNpmrcWithPrivate([]byte(strings.Join(lines, "\n")), view) {
		text := refusal.Where + ": " + refusal.Reason
		if refusal.Text != "" {
			text += " (" + refusal.Text + ")"
		}
		r.Collect(laneredact.Text(text), ".npmrc")
	}
	return nil
}

func (c *command) workspaces(r *lane.Run) *lane.Stop {
	if c.live["pnpm-workspace.yaml"] == "absent" {
		return nil
	}
	workspace, err := readWorkspace(c.read("pnpm-workspace.yaml"))
	if err != nil {
		r.Collect("a pnpm-workspace.yaml that safe does not read ("+err.Error()+")", "pnpm-workspace.yaml")
		return nil
	}
	c.workspace = workspace
	for _, why := range workspace.placed {
		c.place(why)
	}
	for _, doubt := range workspace.doubts {
		r.Collect(laneredact.Text(doubt), "pnpm-workspace.yaml")
	}
	c.require(r, "pnpm-workspace.yaml", workspace.specs)
	if c.line.alone {
		r.Collect("--ignore-workspace in a project with pnpm-workspace.yaml", "pnpm-workspace.yaml")
		return nil
	}
	list, bad := patterns(workspace.patterns)
	if bad != "" {
		r.Collect("the workspace pattern "+laneredact.Text(bad), "pnpm-workspace.yaml")
		return nil
	}
	if stop := c.walk(r, list, ""); stop != nil {
		return stop
	}
	if c.within != "" && !slices.Contains(c.members, c.within) && lane.Exists(r.Project+"/"+c.within+"/package.json") {
		// Some versions of pnpm take it for a project of its own.
		file := c.within + "/package.json"
		if stop := c.copyFile(r, file); stop != nil {
			return stop
		}
		r.Collect("a directory of the workspace that is no member of it ("+laneredact.Text(c.within)+")", file, "pnpm-workspace.yaml")
	}
	return nil
}

// walk finds the workspaces. It goes into no installed tree and through no
// link.
func (c *command) walk(r *lane.Run, list []pattern, dir string) *lane.Stop {
	entries, err := os.ReadDir(r.Project + "/" + dir)
	if err != nil {
		return lane.Broken("the workspace directory "+laneredact.Text(dir)+" cannot be read", "fix its permissions and retry")
	}
	for _, entry := range entries {
		name := entry.Name()
		at := path.Join(dir, name)
		if name == "node_modules" || name == "bower_components" || name == ".git" || !member(list, at, true) {
			continue
		}
		if entry.Type()&os.ModeSymlink != 0 {
			if member(list, at, false) && lane.Exists(r.Project+"/"+at+"/package.json") {
				r.Collect("a workspace that is a symbolic link ("+laneredact.Text(at)+")", "pnpm-workspace.yaml")
			}
			continue
		}
		if !entry.IsDir() {
			continue
		}
		if member(list, at, false) {
			switch here := r.Project + "/" + at; {
			case lane.Exists(here + "/package.json"):
				if !projectlane.ValidWorkspaceRel(at) {
					r.Collect("a workspace whose path safe does not take ("+laneredact.Text(at)+")", "pnpm-workspace.yaml")
					break
				}
				if stop := c.copyFile(r, at+"/package.json"); stop != nil {
					return stop
				}
				c.members = append(c.members, at)
				if lane.Exists(here + "/.npmrc") {
					// pnpm reads it for a command in that directory, and the
					// lane's runs are in the project.
					if stop := c.copyFile(r, at+"/.npmrc"); stop != nil {
						return stop
					}
					r.Collect("a workspace with an .npmrc of its own ("+laneredact.Text(at)+")", at+"/.npmrc")
				}
			case lane.Exists(here + "/package.yaml"), lane.Exists(here + "/package.json5"):
				r.Collect("a workspace whose manifest is not a package.json ("+laneredact.Text(at)+")", "pnpm-workspace.yaml")
			}
		}
		if stop := c.walk(r, list, at); stop != nil {
			return stop
		}
	}
	return nil
}

// manifests reads the package.json of the project and of each workspace.
func (c *command) manifests(r *lane.Run) *lane.Stop {
	for _, dir := range append([]string{""}, c.members...) {
		file := path.Join(dir, "package.json")
		if dir == "" && c.bare {
			continue
		}
		m, err := readManifest(c.read(file))
		if err != nil {
			return lane.Refuse(host.Policy, "the "+laneredact.Text(file)+" cannot be read ("+laneredact.Text(err.Error())+")", "repair the manifest and retry")
		}
		if dir == "" {
			c.pin(r, m)
		}
		for _, doubt := range m.doubts {
			r.Collect(doubt, file)
		}
		c.require(r, file, m.specs)
		if dir == "" {
			continue
		}
		// pnpm links the commands of a workspace only when their files are
		// there.
		for _, bin := range m.bins {
			if at := path.Join(dir, bin); insideProject(bin) && !strings.Contains("/"+at+"/", "/node_modules/") && lane.Regular(r.Project+"/"+at) && !slices.Contains(c.files, at) {
				if stop := c.copyFile(r, at); stop != nil {
					return stop
				}
				c.bins = append(c.bins, at)
			}
		}
	}
	return nil
}

// require notes the packages that specs name, and the sources that are none.
func (c *command) require(r *lane.Run, file string, specs []spec) {
	for _, s := range specs {
		names, ok := s.registry()
		if !ok {
			r.Collect(laneredact.Text(fmt.Sprintf("a source that is no registry package (%s %s: %s)", s.where, s.name, s.value)), file)
			continue
		}
		c.names = append(c.names, names...)
	}
}

// arguments reads the packages the command names. A range is taken: what is
// judged is the version it resolves to, and that very version is installed.
func (c *command) arguments(r *lane.Run) *lane.Stop {
	r.Plan.LockOnly, r.Plan.DryRun, r.Plan.LockOnlyOption = c.line.lockOnly, c.line.dryRun, "--lockfile-only"
	for _, arg := range c.line.specs {
		if c.line.verb == "remove" || c.line.verb == "update" && strings.ContainsAny(arg, "*!") {
			if strings.HasPrefix(arg, "-") {
				return r.Unsupported("the argument " + arg).As(lane.CommandForm)
			}
			continue
		}
		if otherRegistry.MatchString(arg) {
			return r.Unsupported("the argument " + arg + ", a crate or a Python package, whose dependencies the lane has no evidence on,").As(lane.CommandForm)
		}
		name, value := named(arg)
		names, ok := spec{"argument", name, value}.registry()
		if !projectlane.ValidPackageName(name) || !ok {
			return r.Unsupported("the argument " + arg + ", which names no registry package").As(lane.CommandForm)
		}
		c.names = append(c.names, names...)
	}
	return nil
}

// otherRegistry marks a crate or a Python package, which pnpm 12 installs too.
var otherRegistry = regexp.MustCompile(`\A(?:[^/:]+@)?(?:crate|pypi):|\Apkg:(?:cargo|pypi)/`)

// named reads a package of the command line. npm:name@version is a package
// under its own name.
func named(arg string) (name, value string) {
	arg = strings.TrimPrefix(arg, "npm:")
	if name, value, versioned := cutKey(arg); versioned {
		return name, value
	}
	return arg, "*"
}

// --- the lockfiles there are ------------------------------------------------------

const cannotTell = ", so what the command introduces cannot be told"

func (c *command) lockfiles(r *lane.Run) *lane.Stop {
	base, stop := r.ChooseBaseline(r.Plan.Before, func(raw []byte) bool {
		_, err := readLockfile(raw)
		return err == nil || errors.Is(err, errLockVersion)
	})
	if stop != nil {
		return stop
	}
	if base.File != "" {
		if stop := c.lockfile(r, base.File, "the "+base.Kind+" lockfile", base); stop != nil {
			return stop
		}
	}
	if r.Plan.Before != "" && !base.IsDisk {
		return c.lockfile(r, r.Plan.Before, "the lockfile on disk", lane.Baseline{Kind: "disk"})
	}
	return nil
}

func (c *command) lockfile(r *lane.Run, file, text string, base lane.Baseline) *lane.Stop {
	raw, err := lane.ReadFile(file)
	if err != nil {
		return base.Refuse(text+" cannot be read"+cannotTell, "repair the lockfile and retry")
	}
	l, err := readLockfile(raw)
	switch {
	case errors.Is(err, errLockVersion):
		r.Collect(text+" is not of version 9", "pnpm-lock.yaml")
		return nil
	case err != nil:
		return base.Refuse(text+" cannot be decoded ("+laneredact.Text(err.Error())+")"+cannotTell, "repair the lockfile and retry")
	}
	for _, doubt := range l.doubts() {
		r.Collect(text+" with "+laneredact.Text(doubt), "pnpm-lock.yaml")
	}
	c.names = append(c.names, l.names()...)
	return nil
}

// --- the registry rules --------------------------------------------------------------

// admit holds package names to the registry rules, in the one place that has
// them. In effect, the registries pnpm would ask are held to them as well.
func (c *command) admit(r *lane.Run, names []string, inEffect bool) *lane.Stop {
	view, stop := r.Private()
	if stop != nil {
		return stop
	}
	dependencies := map[string]string{}
	for _, name := range names {
		dependencies[name] = "*"
	}
	raw, _ := json.Marshal(map[string]any{"dependencies": dependencies})
	in := projectlane.AdmitInput{ManifestFile: r.Scratch + "/names.json", Private: view}
	if inEffect {
		in.RegistriesFile = r.Scratch + "/registries.json"
	}
	if lane.WriteFile(in.ManifestFile, raw) != nil {
		return lane.Broken("cannot prepare the admission", "fix temporary storage and retry")
	}
	admission, err := projectlane.Admit(in)
	if err != nil {
		return lane.Broken("admission cannot read its inputs ("+err.Error()+")", "repair the manifest or lockfile and retry")
	}
	// A private registry can serve no publish time, and its packages are not
	// under the public cooldown.
	c.exclude(admission.PrivateNamespaces...)
	for _, code := range []int{host.Blocked, host.Operator, host.Policy, 0} {
		for _, refusal := range admission.Refusals {
			if refusal.Exit != code {
				continue
			}
			text := strings.Replace(refusal.Where, "manifest.dependencies.", "the package ", 1) + ": " + strings.Replace(refusal.Reason, "npm maps ", "pnpm maps ", 1)
			if refusal.Text != "" {
				text += " (" + refusal.Text + ")"
			}
			if code == 0 {
				if inEffect && !c.asked("registry") && len(c.chosen(r)) == 0 {
					// The user's own mirror is there for every command.
					r.Collect("a registry of the user's configuration, "+laneredact.Text(text), shape...)
					return c.decide(r)
				}
				return r.Unsupported(laneredact.Text(text)).As(lane.ManagerSetting)
			}
			return lane.Refuse(code, text, "map the scope to its registered private origin in ~/.npmrc or the project's .npmrc (or remove a stale registry via safe run private-registry remove), then retry")
		}
	}
	return nil
}

// shape are the files that make a project established for a cause that is in
// none of them.
var shape = []string{"package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml"}

// asked reports whether the command or its environment gives a setting: the
// user's own files do for the others.
func (c *command) asked(key string) bool {
	return slices.Contains(c.rt.asked, key) || slices.ContainsFunc(c.line.settings, func(setting string) bool {
		return strings.HasPrefix(setting, "--config."+kebab(key)+"=")
	})
}

func (c *command) exclude(names ...string) {
	c.excludes = append(c.excludes, names...)
	slices.Sort(c.excludes)
	c.excludes = slices.Compact(c.excludes)
}

// --- the settings in effect ------------------------------------------------------------

// project makes the copy pnpm resolves in.
func (c *command) project(r *lane.Run) *lane.Stop {
	if err := os.RemoveAll(c.projection); err != nil {
		return lane.Broken("cannot prepare the projection", "fix temporary storage and retry")
	}
	for _, name := range c.files {
		if lane.Copy(c.snapshot+"/"+name, c.projection+"/"+name) != nil {
			return lane.Broken("cannot prepare the projection", "fix temporary storage and retry")
		}
	}
	if os.MkdirAll(c.projection+"/"+c.within, 0o700) != nil {
		return lane.Broken("cannot prepare the projection", "fix temporary storage and retry")
	}
	return nil
}

// settings asks pnpm which settings are in effect in the copy, whether they
// come from the project, the user's files or the environment.
func (c *command) settings(r *lane.Run) *lane.Stop {
	if c.line.alone {
		c.rt.env = append(c.rt.env, settingPrefix+"ignore_workspace=true")
		// pnpm add looks for the option itself before it adds to a root.
		c.rt.settings = append(slices.Clone(c.rt.settings), "--ignore-workspace")
	}
	user := c.user(r)
	effective, ok := user.effective(c.projection)
	if !ok {
		return lane.Broken("pnpm's settings in effect cannot be read", breakageAbove)
	}
	c.ownStore = effective["storeDir"] != nil
	text := func(key string) string {
		var value any
		if json.Unmarshal(effective[key], &value) != nil || value == nil {
			return ""
		}
		return fmt.Sprint(value)
	}
	for _, key := range slices.Sorted(maps.Keys(effective)) {
		allowed, limited := values[key]
		switch value := text(key); {
		case value == "" || value == "[]" || value == "map[]" || laneDecides(key) || key == "ignoreWorkspace" && c.line.alone:
		case placing(key) || layouts[key] == value:
			if len(c.placed) == 0 {
				c.place("the pnpm setting " + key + ": " + value)
			}
		case follows(key) && (!limited || slices.Contains(allowed, value)):
		case strings.HasPrefix(key, "//") && isTokenHelper(key) && !c.asked(key):
			// The operator's own user configuration keeps its credential helper.
		case c.asked(key):
			return r.Unsupported("the pnpm setting " + key + ": " + laneredact.Text(value) + ", from the command or the environment,").As(lane.ManagerSetting)
		default:
			// The user's own configuration is there for every command.
			r.Collect("the setting "+key+" of the user's pnpm configuration", shape...)
		}
	}
	if stop := c.decide(r); stop != nil {
		return stop
	}
	c.linker = text("nodeLinker")
	c.windowed = effective["minimumReleaseAge"] != nil
	for key, to := range map[string]any{"minimumReleaseAge": &c.window, "minimumReleaseAgeExclude": &c.exempt} {
		// The lane passes on both, so it must have read them.
		if raw := effective[key]; raw != nil && json.Unmarshal(raw, to) != nil {
			return r.Unsupported("the pnpm setting " + key + ", in a form safe does not read").As(lane.ManagerSetting)
		}
	}
	c.age = effective
	c.userScriptsOff = c.operatorKeepsScriptsOff(r)
	c.noBuilds = c.userScriptsOff || c.workspace.scriptsOff
	c.from = registries{normal: text("registry"), scopes: map[string]string{}}
	document := projectlane.RegistriesConfig{SchemaVersion: projectlane.RegistriesSchema, Registry: c.from.normal, Scoped: map[string]string{}}
	for key := range effective {
		if scope, ok := strings.CutSuffix(key, ":registry"); ok && strings.HasPrefix(scope, "@") {
			c.from.scopes[scope], document.Scoped[key] = text(key), text(key)
		}
	}
	raw, _ := json.Marshal(document)
	if lane.WriteFile(r.Scratch+"/registries.json", raw) != nil {
		return lane.Broken("pnpm's registry mapping cannot be prepared", "fix temporary storage and retry")
	}
	return nil
}

// operatorKeepsScriptsOff reports whether the operator's own pnpm
// configuration keeps scripts off. That configuration wins over a command flag.
func (c *command) operatorKeepsScriptsOff(r *lane.Run) bool {
	home := r.Gate.Host.Roots.Home
	config := home + "/.config"
	if xdg := r.Gate.Host.Caller.Get("XDG_CONFIG_HOME"); lane.OperatorsOwn(r.Gate, xdg, r.Project) {
		config = xdg
	}
	raw, err := os.ReadFile(config + "/pnpm/config.yaml")
	return err == nil && configKeepsScriptsOff(raw)
}
