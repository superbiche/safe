//go:build linux

package yarn

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
)

const (
	breakageAbove = "fix the cause Yarn printed above, then retry"
	cannotTell    = ", so what the command introduces cannot be told"
)

// Read establishes what the plan rests on. Everything that is read from a file
// comes before the first Yarn in a copy of the project.
func (c *command) Read(r *lane.Run) *lane.Stop {
	policy, err := lane.Cooldown(r.Config)
	if err != nil {
		return lane.Refuse(host.Policy, "the configuration key install.cooldown_days is "+laneredact.Text(err.Error())+", which the lane cannot honour (a whole number of days from 0 to 36500)",
			"set install.cooldown_days in the operator's run configuration to a whole number of days from 0 to 36500 (0 disables the cooldown), then retry")
	}
	r.Policy = policy
	if !host.Executable(r.Gate.Host.Dir + "/safe-audit") {
		return lane.Missing("the advisory reader is unavailable", "rerun install.sh")
	}
	if c.line.beyond != "" {
		return r.Unsupported("the argument " + c.line.beyond).As(lane.CommandForm)
	}
	r.Plan.LockOnly, r.Plan.LockOnlyOption = c.line.lockOnly, "--mode=update-lockfile"
	for _, step := range []func(*lane.Run) *lane.Stop{c.copyProject, c.settingsFiles, c.arguments, c.workspaces, c.manifests, c.lockfiles} {
		if stop := step(r); stop != nil {
			return stop
		}
		if c.unread {
			return c.decide(r)
		}
	}
	if stop := c.effective(r); stop != nil {
		return stop
	}
	if stop := c.admit(r, c.names); stop != nil {
		return stop
	}
	if stop := c.decide(r); stop != nil {
		return stop
	}
	return c.translateLatest(r)
}

// decide ends the routing. On the one-shot route Yarn loads the project's
// plugins, so each of them has to be an established one as well.
func (c *command) decide(r *lane.Run) *lane.Stop {
	for _, p := range c.project.plugins {
		rel := path.Clean(p.path)
		if !c.causes {
			break
		}
		if !projectlane.ValidWorkspaceRel(rel) {
			return r.Unsupported("a plugin that is no file of the project")
		}
		if stop := c.copyFile(r, rel); stop != nil {
			return stop
		}
		if c.committed(r, rel) != "" {
			c.collect(r, "a plugin of Yarn ("+rel+")", rel)
		}
	}
	return r.Decide(c.snapshot, configFile)
}

// copyProject takes the one copy every later step reads.
func (c *command) copyProject(r *lane.Run) *lane.Stop {
	for _, name := range []string{"package.json", configFile} {
		if raw, ok := c.raw[name]; ok {
			if lane.WriteFile(c.snapshot+"/"+name, raw) != nil {
				return lane.Broken("cannot snapshot "+name, "fix temporary storage and retry")
			}
		}
	}
	if c.live["package.json"] == "absent" {
		c.outside(r, "a project without a package.json", "package.json")
		return nil
	}
	c.files = append(c.files, "package.json")
	c.live["yarn.lock"] = "absent"
	if lane.Exists(r.Project + "/yarn.lock") {
		if stop := c.copyFile(r, "yarn.lock"); stop != nil {
			return stop
		}
		r.Plan.Before = c.snapshot + "/yarn.lock"
	}
	if info, err := os.Lstat(r.Project + "/node_modules"); !r.Plan.LockOnly && err == nil && !info.IsDir() {
		return r.Unsupported("a node_modules that is a symbolic link or not a directory")
	}
	return nil
}

func (c *command) copyFile(r *lane.Run, name string) *lane.Stop {
	if _, copied := c.live[name]; copied && slices.Contains(c.files, name) {
		return nil
	}
	file := r.Project + "/" + name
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
	c.files = append(c.files, name)
	return nil
}

func (c *command) read(name string) []byte {
	raw, _ := lane.ReadFile(c.snapshot + "/" + name)
	return raw
}

// settingsFiles holds the settings to what the lane covers.
func (c *command) settingsFiles(r *lane.Run) *lane.Stop {
	if len(c.home.outside) > 0 {
		return r.Unsupported(c.home.outside[0]).As(lane.ManagerSetting)
	}
	if c.above != "" {
		return r.Unsupported(c.above).As(lane.ManagerSetting)
	}
	for at := c.within; at != "" && at != "."; at = path.Dir(at) {
		if name := at + "/" + configFile; lane.Exists(r.Project + "/" + name) {
			if stop := c.copyFile(r, name); stop != nil {
				return stop
			}
			c.collect(r, "a "+configFile+" in a directory below the project ("+laneredact.Text(name)+")", name)
		}
	}
	for _, reason := range c.project.outside {
		c.collect(r, reason, configFile)
	}
	return nil
}

// arguments reads the packages the command names.
func (c *command) arguments(r *lane.Run) *lane.Stop {
	named, why := c.line.packages()
	if why != "" {
		return r.Unsupported("the argument " + why + ", which names no registry package").As(lane.CommandForm)
	}
	for _, a := range named {
		if a.pattern {
			continue
		}
		c.names = append(c.names, targetOf(a.name, a.spec))
		if projectlane.StrictVersion(strings.TrimPrefix(a.spec, "npm:")) {
			// safe's own reading judges a version the command names, and has its
			// date.
			c.let(a.name)
		}
	}
	return nil
}

func (c *command) let(names ...string) {
	c.exempt = append(c.exempt, names...)
	slices.Sort(c.exempt)
	c.exempt = slices.Compact(c.exempt)
}

// targetOf is the package a range leads to: another one for npm:name@range.
func targetOf(name, rng string) string {
	if below, ok := strings.CutPrefix(rng, "npm:"); ok {
		if d, alias := splitIdent(below); alias {
			return d.name
		}
	}
	return name
}

// --- the workspaces -------------------------------------------------------------

// workspaces asks Yarn which directories are workspaces: it reads their
// manifests in the project, and writes nothing. It finds none of the project's
// settings there, since the lane gives the settings file another name.
func (c *command) workspaces(r *lane.Run) *lane.Stop {
	var root struct {
		Workspaces json.RawMessage `json:"workspaces"`
	}
	if err := json.Unmarshal(c.raw["package.json"], &root); err != nil {
		return lane.Refuse(host.Policy, "the package.json cannot be read ("+laneredact.Text(err.Error())+")", "repair the manifest and retry")
	}
	if len(root.Workspaces) == 0 || string(root.Workspaces) == "null" {
		return nil
	}
	if stop := c.write(r, r.Scratch+"/home"); stop != nil {
		return stop
	}
	out, code := c.rt.run(r.Project, askLimit, "workspaces", "list", "--json")
	if code != 0 {
		return failed(r, "Yarn could not list the workspaces", out, code, breakageAbove)
	}
	for line := range strings.Lines(string(out)) {
		var found struct {
			Location string `json:"location"`
			Name     string `json:"name"`
		}
		if json.Unmarshal([]byte(line), &found) != nil || found.Location == "" || found.Location == "." {
			continue
		}
		if !projectlane.ValidWorkspaceRel(found.Location) || lane.Physical(r.Project+"/"+found.Location) != r.Project+"/"+found.Location {
			c.collect(r, "a workspace whose directory is a link, is outside the project or has a name safe does not take ("+laneredact.Text(found.Location)+")", "package.json")
			c.unread = true
			return nil
		}
		if stop := c.copyFile(r, found.Location+"/package.json"); stop != nil {
			return stop
		}
		c.members = append(c.members, member{found.Location, found.Name})
	}
	return nil
}

// dirs are the workspaces but the project itself.
func (c *command) dirs() (dirs []string) {
	for _, m := range c.members {
		dirs = append(dirs, m.dir)
	}
	return dirs
}

// --- the sources ------------------------------------------------------------------

// manifest is what the lane reads of a package.json.
type manifest struct {
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	Resolutions          map[string]string `json:"resolutions"`
}

// source is a package a file of the project asks for.
type source struct{ where, name, rng string }

func (m manifest) sources() (list []source) {
	for _, group := range []struct {
		where string
		from  map[string]string
	}{{"dependencies", m.Dependencies}, {"devDependencies", m.DevDependencies}, {"optionalDependencies", m.OptionalDependencies}} {
		for _, name := range sortedNames(group.from) {
			list = append(list, source{group.where, name, group.from[name]})
		}
	}
	for _, key := range sortedNames(m.Resolutions) {
		list = append(list, source{"resolutions", replaced(key), m.Resolutions[key]})
	}
	return list
}

// resolutionKey is a key of resolutions: the package at its end is the one
// whose resolution is replaced, alone or below another one.
var resolutionKey = regexp.MustCompile(`\A(?:.*/)??((?:@[^/@]+/)?[^/@]+)(?:@.+)?\z`)

func replaced(key string) string {
	if found := resolutionKey.FindStringSubmatch(key); found != nil && projectlane.ValidPackageName(found[1]) {
		return found[1]
	}
	return ""
}

func (c *command) manifests(r *lane.Run) *lane.Stop {
	for _, dir := range append([]string{""}, c.dirs()...) {
		file := path.Join(dir, "package.json")
		var m manifest
		if err := json.Unmarshal(c.read(file), &m); err != nil {
			return lane.Refuse(host.Policy, "the "+laneredact.Text(file)+" cannot be read ("+laneredact.Text(err.Error())+")", "repair the manifest and retry")
		}
		if stop := c.require(r, file, dir, m.sources()); stop != nil {
			return stop
		}
	}
	return c.require(r, configFile, "", settingSources(c.project.doc))
}

// settingSources are the packages a settings file asks for: its catalogs, and
// the dependencies it adds to those of other packages.
func settingSources(doc map[string]any) (list []source) {
	take := func(where string, from any) {
		entries, _ := from.(map[string]any)
		for _, name := range sortedNames(entries) {
			text, _ := entries[name].(string)
			list = append(list, source{where, name, text})
		}
	}
	take("catalog", doc["catalog"])
	catalogs, _ := doc["catalogs"].(map[string]any)
	for _, name := range sortedNames(catalogs) {
		take("catalogs", catalogs[name])
	}
	extensions, _ := doc["packageExtensions"].(map[string]any)
	for _, key := range sortedNames(extensions) {
		extension, _ := extensions[key].(map[string]any)
		take("packageExtensions", extension["dependencies"])
	}
	return list
}

// require notes the packages that sources name, copies the patches of the
// project, and collects what comes from no registry.
func (c *command) require(r *lane.Run, file, dir string, sources []source) *lane.Stop {
	for _, s := range sources {
		found, what, is := patched(s.rng, dir)
		if is && what != "" {
			c.collect(r, what+" ("+s.where+" "+s.name+")", file)
			continue
		}
		if is {
			for _, name := range found.files {
				if stop := c.copyFile(r, name); stop != nil {
					return stop
				}
			}
			s.name, s.rng = found.name, found.reference
		}
		if s.name == "" || !projectlane.ValidPackageName(s.name) || !registryRange(s.rng) {
			c.collect(r, fmt.Sprintf("a source that is no registry package (%s %s: %s)", s.where, s.name, s.rng), file)
			continue
		}
		if !strings.HasPrefix(s.rng, "workspace:") {
			c.names = append(c.names, targetOf(s.name, s.rng))
		}
	}
	return nil
}

// --- the lockfiles there are ------------------------------------------------------

func (c *command) lockfiles(r *lane.Run) *lane.Stop {
	base, stop := r.ChooseBaseline(r.Plan.Before, func(raw []byte) bool {
		_, err := readLockfile(raw)
		return err == nil || errors.Is(err, errLegacy)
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
	lock, err := readLockfile(raw)
	switch {
	case errors.Is(err, errLegacy):
		c.collect(r, text+" is one of Yarn Classic, and Yarn "+c.rt.version+" would replace it", "yarn.lock")
		return nil
	case errors.Is(err, errConflict):
		return lane.Refuse(host.Policy, text+" holds the marks of an unfinished merge", "take one side of it (git checkout --ours yarn.lock, or --theirs), run yarn install to complete it, then retry").As(lane.ProjectShape)
	case err != nil:
		return base.Refuse(text+" cannot be decoded ("+laneredact.Text(err.Error())+")"+cannotTell, "repair the lockfile and retry")
	}
	names, doubt := lock.sources()
	c.names = append(c.names, names...)
	if doubt != "" {
		c.collect(r, text+" with "+doubt, "yarn.lock")
	}
	return nil
}

// sources are the packages a lockfile takes from a registry, and the first
// entry that comes from somewhere else.
func (lock *lockfile) sources() (names []string, doubt string) {
	for _, e := range lock.entries {
		_, isMember := e.workspace()
		_, _, fromRegistry := e.registry()
		_, _, isPatch := patched(e.reference, "")
		switch {
		case isMember, isPatch && lock.below(e) != nil:
		case fromRegistry:
			names = append(names, e.name)
		case doubt == "" && isPatch:
			doubt = "a patch of a package that is not in it (" + e.locator + ")"
		case doubt == "":
			doubt = "an entry that comes from no registry (" + e.locator + ")"
		}
	}
	return names, doubt
}

// below is the registry's package under a patch, or the entry itself.
func (lock *lockfile) below(e *entry) *entry {
	for range 8 {
		found, what, is := patched(e.reference, "")
		if !is {
			return e
		}
		under := lock.at[found.name+"@"+found.reference]
		if what != "" || under == nil {
			return nil
		}
		e = under
	}
	return nil
}

// --- the settings in effect ------------------------------------------------------------

// copyTo makes a copy that Yarn can resolve in.
func (c *command) copyTo(r *lane.Run, dir string) *lane.Stop {
	if err := os.RemoveAll(dir); err != nil {
		return lane.Broken("cannot prepare the projection", "fix temporary storage and retry")
	}
	for _, name := range c.files {
		if lane.Copy(c.snapshot+"/"+name, dir+"/"+name) != nil {
			return lane.Broken("cannot prepare the projection", "fix temporary storage and retry")
		}
	}
	if r.Plan.Before == "" {
		// It keeps Yarn from looking for a project further up.
		if lane.WriteFile(dir+"/yarn.lock", nil) != nil {
			return lane.Broken("cannot prepare the projection", "fix temporary storage and retry")
		}
	}
	if os.MkdirAll(dir+"/"+c.within, 0o700) != nil {
		return lane.Broken("cannot prepare the projection", "fix temporary storage and retry")
	}
	return c.write(r, dir)
}

// write puts the lane's settings files down: the operator's in Yarn's home
// directory, with every registry, and the project's in dir.
func (c *command) write(r *lane.Run, dir string) *lane.Stop {
	home := c.home.over(c.project)
	for _, name := range []string{configFile, c.rt.rc} {
		// Yarn 3 looks for the operator's file under the name of the project's.
		if lane.WriteFile(r.Scratch+"/home/"+name, home.file()) != nil {
			return lane.Broken("cannot prepare the settings of Yarn", "fix temporary storage and retry")
		}
	}
	if dir != r.Scratch+"/home" && lane.WriteFile(dir+"/"+c.rt.rc, c.projectConfig()) != nil {
		return lane.Broken("cannot prepare the settings of Yarn", "fix temporary storage and retry")
	}
	return nil
}

func (c *command) projectConfig() []byte { return c.project.alone().file() }

// effective makes the projection, and asks Yarn for the settings in effect in
// it, whether they come from the project, the operator or the environment.
func (c *command) effective(r *lane.Run) *lane.Stop {
	if stop := c.copyTo(r, c.projection); stop != nil {
		return stop
	}
	known, said := c.rt.settings(c.projection + "/" + c.within)
	if known == nil {
		return failed(r, "Yarn does not take its settings", said, 1, breakageAbove)
	}
	c.known = known
	env := r.Gate.Host.Caller
	if linker := known["nodeLinker"].text(); linker != "node-modules" {
		what := "a project whose nodeLinker is " + linker
		if env.Get("YARN_NODE_LINKER") != "" {
			return r.Unsupported(what).As(lane.ManagerSetting)
		}
		c.collect(r, what, configFile)
	}
	if _, ok := known["enableScripts"]; !ok {
		return lane.Broken("Yarn does not say whether it runs scripts", "report it with safe doctor")
	}
	c.from = projectlane.Registries{Default: known["npmRegistryServer"].text(), Scoped: c.home.over(c.project).scopes()}
	if scope := c.project.differs(c.home); scope != "" {
		c.collect(r, "a registry of the project for "+scope+" that is not the one of the operator's own "+configFile, configFile)
	}
	c.rt.impose(known, ours(r.Storage.Dir("yarn")))
	return c.window(r)
}

// admit holds the registries of the named packages to the rules, before Yarn
// or the lane asks one of them for a name.
func (c *command) admit(r *lane.Run, names []string) *lane.Stop {
	view, stop := r.Private()
	if stop != nil {
		return stop
	}
	slices.Sort(names)
	refusals := projectlane.CheckRegistries("yarn", c.from, slices.Compact(names), view)
	for _, code := range []int{host.Blocked, host.Operator, host.Policy, 0} {
		for _, refusal := range refusals {
			if refusal.Exit != code {
				continue
			}
			text := laneredact.Text(refusal.Where + ": " + refusal.Reason + " (" + refusal.Text + ")")
			switch {
			case code != 0:
				return lane.Refuse(code, text, "give the scope its registered private origin under npmScopes, in the "+configFile+" of the project or of the home directory (or remove a stale registry via safe run private-registry remove), then retry")
			case r.Gate.Host.Caller.Get("YARN_NPM_REGISTRY_SERVER") != "":
				return r.Unsupported(text).As(lane.ManagerSetting)
			}
			c.collect(r, text, configFile)
		}
	}
	return nil
}
