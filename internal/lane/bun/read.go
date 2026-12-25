//go:build linux

package bun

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
	"github.com/superbiche/safe/internal/strictjson"
)

const (
	breakageAbove = "fix the Bun installation or its configuration, then retry"
	cannotTell    = ", so what the command introduces cannot be told"
	bunfig        = "bunfig.toml"
)

// Read establishes what the plan rests on. All of it is read from files before
// the first Bun starts.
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
	r.Plan.LockOnly, r.Plan.DryRun, r.Plan.LockOnlyOption = c.line.lockOnly, c.line.dryRun, "--lockfile-only"
	for _, step := range []func(*lane.Run) *lane.Stop{c.copyProject, c.readSettings, c.workspaces, c.arguments, c.lockfiles} {
		if stop := step(r); stop != nil {
			return stop
		}
	}
	if stop := c.admit(r, c.names); stop != nil {
		return stop
	}
	if stop := c.decide(r); stop != nil {
		return stop
	}
	if len(c.line.widened) > 0 {
		r.Say("the whole workspace is installed: the lane does not install a selection of it (%s)", laneredact.Text(strings.Join(c.line.widened, " ")))
	}
	return c.project(r)
}

// decide ends the routing. bun remove names nothing to install, and the
// ordinary gate has always let it through: it goes there for any cause.
func (c *command) decide(r *lane.Run) *lane.Stop {
	stop := r.Decide(c.snapshot, bunfig, ".npmrc")
	if stop != nil && stop.Route == lane.Refused && c.line.verb == "remove" {
		return r.OneShot(stop.Stake)
	}
	return stop
}

// foreignLocks are the lockfiles Bun makes its own from when it has none.
var foreignLocks = []string{"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"}

// copyProject takes the one copy every later step reads.
func (c *command) copyProject(r *lane.Run) *lane.Stop {
	c.live = map[string]string{}
	at := func(name string) string { return r.Project + "/" + name }
	if !lane.Exists(at("package.json")) {
		return r.Unsupported("a project without a package.json").As(lane.ProjectShape)
	}
	for _, name := range []string{"package.json", "bun.lock", bunfig, ".npmrc"} {
		c.live[name] = "absent"
		if lane.Exists(at(name)) {
			if stop := c.copyFile(r, name); stop != nil {
				return stop
			}
		}
	}
	if c.live["bun.lock"] != "absent" {
		r.Plan.Before = c.snapshot + "/bun.lock"
	} else {
		for _, name := range append([]string{"bun.lockb"}, foreignLocks...) {
			if !lane.Exists(at(name)) {
				continue
			}
			if stop := c.copyFile(r, name); stop != nil {
				return stop
			}
			// It is no input of the lane's own runs.
			c.files = slices.DeleteFunc(c.files, func(file string) bool { return file == name })
			delete(c.live, name)
			if name == "bun.lockb" {
				r.Collect("a binary lockfile (bun.lockb); to have a text one the lane reads: bun install --save-text-lockfile --frozen-lockfile --lockfile-only, then commit bun.lock and remove bun.lockb", name)
			} else {
				r.Collect("a project with no bun.lock and the lockfile of another manager ("+name+"), which Bun would make its own from", name)
			}
			break
		}
	}
	if info, err := os.Lstat(at("node_modules")); !r.Plan.LockOnly && err == nil && !info.IsDir() {
		return r.Unsupported("a node_modules that is a symbolic link or not a directory")
	}
	return nil
}

func (c *command) copyFile(r *lane.Run, name string) *lane.Stop {
	if slices.Contains(c.files, name) {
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

// --- the settings ------------------------------------------------------------------

// inDotenv is a line of a .env file that Bun takes a setting of its own from.
var inDotenv = regexp.MustCompile(`(?im)^[ \t]*(?:export[ \t]+)?(?:BUN_CONFIG_|NPM_CONFIG_|BUN_OPTIONS|BUN_INSTALL)`)

// readSettings reads the four files, the nearest last, and the registry of the
// environment.
func (c *command) readSettings(r *lane.Run) *lane.Stop {
	// Bun loads these before it installs, and they are seldom committed.
	for _, name := range words(".env .env.local .env.development .env.development.local .env.production .env.production.local") {
		if raw, err := os.ReadFile(r.Project + "/" + name); err == nil && inDotenv.Match(raw) {
			return r.Unsupported("a " + name + " that has settings of Bun in it (put them in bunfig.toml)").As(lane.ManagerSetting)
		}
	}
	env := r.Gate.Host.Caller
	realHome := lane.Physical(r.Gate.Host.Roots.Home)
	underHome := func(dir string) bool {
		realDir := lane.Physical(dir)
		return realDir != "" && realHome != "" && (realDir == realHome || strings.HasPrefix(realDir, strings.TrimSuffix(realHome, "/")+"/"))
	}
	home, all := env.Get("HOME"), noSettings()
	homeOwn := realHome != "" && lane.Physical(home) == realHome
	bunfigHome, bunfigOwn := home+"/.bunfig.toml", homeOwn
	if at := env.Get("XDG_CONFIG_HOME"); at != "" && lane.Exists(at+"/.bunfig.toml") {
		bunfigHome, bunfigOwn = at+"/.bunfig.toml", underHome(at)
	}
	operator := noSettings()
	if raw, err := os.ReadFile(home + "/.npmrc"); err == nil {
		operator = readNpmrc(raw, homeOwn)
	}
	npmrc := readNpmrc(c.read(".npmrc"), false)
	all = npmrc.over(operator)
	if raw, err := os.ReadFile(bunfigHome); err == nil {
		own, err := readBunfig(raw, bunfigOwn)
		if err != nil {
			return lane.Refuse(host.Policy, "the .bunfig.toml of the home directory cannot be read ("+laneredact.Text(err.Error())+")", "repair that file and retry")
		}
		operator.doubts, operator.carries = append(operator.doubts, own.doubts...), append(operator.carries, own.carries...)
		all = own.over(all)
	}
	if len(operator.doubts) > 0 {
		if !homeOwn || !bunfigOwn {
			return r.Unsupported(laneredact.Text(operator.doubts[0]) + ", in a home directory the caller chose")
		}
		return r.Unsupported(laneredact.Text(operator.doubts[0]) + ", in the home directory").As(lane.ManagerSetting)
	}
	project, err := readBunfig(c.read(bunfig), false)
	if err != nil {
		r.Collect("a bunfig.toml that safe does not read ("+laneredact.Text(err.Error())+")", bunfig)
	}
	all = project.over(all)
	for _, doubt := range npmrc.doubts {
		r.Collect(laneredact.Text(doubt), ".npmrc")
	}
	for _, doubt := range project.doubts {
		r.Collect(laneredact.Text(doubt), bunfig)
	}
	for _, over := range []string{c.registry, c.line.registry} {
		if over != "" {
			all.registry = &server{url: over}
		}
	}
	all.public()
	c.settings = all
	c.line.without = append(c.line.without, all.without...)
	if c.line.verb == "install" && !c.line.thawed {
		c.line.frozen = c.line.frozen || all.frozen
	}
	c.from = projectlane.Registries{Default: all.registry.url, Scoped: map[string]string{}}
	for scope, at := range all.scopes {
		c.from.Scoped[scope] = at.url
	}
	c.rt.environment(env, all.carries)
	r.Conceal(c.rt.secrets...)
	return nil
}

// --- the manifests ---------------------------------------------------------------------

func (c *command) workspaces(r *lane.Run) *lane.Stop {
	found, err := projectlane.DiscoverWorkspaces(r.Project, "", projectlane.WorkspaceLimits{})
	switch {
	case err != nil:
		return lane.Broken("workspace discovery failed ("+err.Error()+")", "repair package.json and retry")
	case !found.Ok:
		r.Collect("a workspace configuration that safe does not follow ("+laneredact.Text(found.Reason+": "+found.Detail)+")", "package.json")
	}
	if stop := c.manifest(r, ""); stop != nil {
		return stop
	}
	for _, candidate := range found.Candidates {
		// Those of the patterns alone: Bun reads no other one.
		if !slices.ContainsFunc(found.Patterns, func(pattern string) bool { return fits(pattern, candidate.Path) }) {
			continue
		}
		if stop := c.copyFile(r, candidate.Path+"/package.json"); stop != nil {
			return stop
		}
		if stop := c.manifest(r, candidate.Path); stop != nil {
			return stop
		}
		// Bun links the commands of a workspace only when their files are there.
		for _, bin := range candidate.Bins {
			at := path.Join(candidate.Path, bin)
			if projectlane.ValidWorkspaceRel(at) && strings.HasPrefix(at, candidate.Path+"/") && lane.Regular(r.Project+"/"+at) {
				if stop := c.copyFile(r, at); stop != nil {
					return stop
				}
			}
		}
	}
	return nil
}

// manifest is what the lane reads of a package.json.
type manifest struct {
	Dependencies         map[string]string            `json:"dependencies"`
	DevDependencies      map[string]string            `json:"devDependencies"`
	OptionalDependencies map[string]string            `json:"optionalDependencies"`
	PeerDependencies     map[string]string            `json:"peerDependencies"`
	Overrides            map[string]json.RawMessage   `json:"overrides"`
	Resolutions          map[string]json.RawMessage   `json:"resolutions"`
	Patches              map[string]string            `json:"patchedDependencies"`
	Catalog              map[string]string            `json:"catalog"`
	Catalogs             map[string]map[string]string `json:"catalogs"`
	Workspaces           json.RawMessage              `json:"workspaces"`
}

func (c *command) manifest(r *lane.Run, dir string) *lane.Stop {
	file := path.Join(dir, "package.json")
	raw := c.read(file)
	var m manifest
	err := strictjson.RejectRepeatedMembersBy(raw, func(name string) string { return name })
	if err == nil {
		err = json.Unmarshal(raw, &m)
	}
	if err != nil {
		return lane.Refuse(host.Policy, "the "+laneredact.Text(file)+" cannot be read ("+laneredact.Text(err.Error())+")", "repair the manifest and retry")
	}
	catalogs := []map[string]string{m.Catalog}
	for _, catalog := range m.Catalogs {
		catalogs = append(catalogs, catalog)
	}
	var grouped struct {
		Catalog  map[string]string            `json:"catalog"`
		Catalogs map[string]map[string]string `json:"catalogs"`
	}
	if json.Unmarshal(m.Workspaces, &grouped) == nil {
		catalogs = append(catalogs, grouped.Catalog)
		for _, catalog := range grouped.Catalogs {
			catalogs = append(catalogs, catalog)
		}
	}
	for where, group := range map[string]map[string]string{"dependencies": m.Dependencies, "devDependencies": m.DevDependencies, "optionalDependencies": m.OptionalDependencies, "peerDependencies": m.PeerDependencies} {
		c.require(r, file, where, group)
	}
	for _, catalog := range catalogs {
		c.require(r, file, "catalog", catalog)
	}
	c.requireSpecs(r, file, replaced("overrides", m.Overrides))
	c.requireSpecs(r, file, replaced("resolutions", m.Resolutions))
	if dir != "" {
		return nil
	}
	for _, name := range sortedKeys(m.Patches) {
		patch := path.Clean(m.Patches[name])
		if !projectlane.ValidWorkspaceRel(patch) {
			r.Collect("a patch that is no file of the project", file)
			continue
		}
		if stop := c.copyFile(r, patch); stop != nil {
			return stop
		}
	}
	return nil
}

// replaced are the packages that overrides or resolutions name, at any depth.
func replaced(where string, rules map[string]json.RawMessage) []spec {
	return replacedUnder(where, "", rules)
}

func replacedUnder(where, parent string, rules map[string]json.RawMessage) []spec {
	var all []spec
	for _, key := range sortedKeys(rules) {
		raw := rules[key]
		name := parent
		if key != "." || parent == "" {
			names := split(key)
			name = names[len(names)-1]
			if at := strings.LastIndexByte(name, '@'); at > 0 {
				name = name[:at]
			}
		}
		var text string
		var below map[string]json.RawMessage
		if json.Unmarshal(raw, &text) == nil {
			// "$name" is the range the project has for a package.
			if !strings.HasPrefix(text, "$") && name != "." {
				all = append(all, spec{where, name, text})
			}
		} else if json.Unmarshal(raw, &below) == nil {
			all = append(all, replacedUnder(where, name, below)...)
		}
	}
	return all
}

// require notes the packages that ranges name, and the sources that are none.
func (c *command) require(r *lane.Run, file, where string, group map[string]string) {
	specs := make([]spec, 0, len(group))
	for _, name := range sortedKeys(group) {
		specs = append(specs, spec{where, name, group[name]})
	}
	c.requireSpecs(r, file, specs)
}

func (c *command) requireSpecs(r *lane.Run, file string, specs []spec) {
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
	for _, arg := range c.line.specs {
		if strings.HasPrefix(arg, "-") {
			return r.Unsupported("the argument " + laneredact.Text(arg)).As(lane.CommandForm)
		}
		if c.line.verb == "remove" || c.line.verb == "update" && strings.ContainsAny(arg, "*!") {
			continue
		}
		s, ok := argument(arg)
		names, known := s.registry()
		if !ok || !known {
			return r.Unsupported("the argument " + laneredact.Text(arg) + ", which names no registry package").As(lane.CommandForm)
		}
		c.names = append(c.names, names...)
	}
	return nil
}

// --- the lockfiles there are ------------------------------------------------------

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
		r.Collect(text+" is of a format safe does not know", "bun.lock")
		return nil
	case err != nil:
		return base.Refuse(text+" cannot be decoded ("+laneredact.Text(err.Error())+")"+cannotTell, "repair the lockfile and retry")
	}
	for _, doubt := range l.doubts() {
		r.Collect(text+" with "+laneredact.Text(doubt), "bun.lock")
	}
	c.names = append(c.names, l.names()...)
	return nil
}

// --- the registry rules --------------------------------------------------------------

// admit holds the registries of the named packages to the rules, before Bun or
// the lane asks one of them for a name.
func (c *command) admit(r *lane.Run, names []string) *lane.Stop {
	view, stop := r.Private()
	if stop != nil {
		return stop
	}
	names = slices.Clone(names)
	slices.Sort(names)
	names = slices.Compact(names)
	// A private registry can serve no publish time, and its packages are not
	// under the public cooldown. Bun lets names through and no scope.
	for _, namespace := range view.NpmNamespaces() {
		for _, name := range names {
			if name == namespace || strings.HasPrefix(name, strings.TrimSuffix(namespace, "/*")+"/") {
				c.exclude(name)
			}
		}
	}
	refusals := projectlane.CheckRegistries("bun", c.from, names, view)
	for _, code := range []int{host.Blocked, host.Operator, host.Policy, 0} {
		for _, refusal := range refusals {
			if refusal.Exit != code {
				continue
			}
			text := laneredact.Text(refusal.Where + ": " + refusal.Reason + " (" + refusal.Text + ")")
			switch {
			case code != 0:
				return lane.Refuse(code, text, "give the scope its registered private origin under [install.scopes] of bunfig.toml, or in .npmrc, in the project or the home directory (or remove a stale registry via safe run private-registry remove), then retry")
			case c.registry != "" || c.line.registry != "":
				return r.Unsupported(text).As(lane.ManagerSetting)
			}
			r.Collect(text, bunfig)
		}
	}
	return nil
}

func (c *command) exclude(names ...string) {
	c.excludes = append(c.excludes, names...)
	slices.Sort(c.excludes)
	c.excludes = slices.Compact(c.excludes)
}

// project makes the copy Bun resolves in, without the settings files.
func (c *command) project(r *lane.Run) *lane.Stop {
	err := os.RemoveAll(c.projection)
	for _, name := range c.files {
		if err == nil && name != bunfig && name != ".npmrc" {
			err = lane.Copy(c.snapshot+"/"+name, c.projection+"/"+name)
		}
	}
	if err == nil {
		err = os.MkdirAll(c.projection+"/"+c.within, 0o700)
	}
	if err != nil {
		return lane.Broken("cannot prepare the projection", "fix temporary storage and retry")
	}
	return nil
}
