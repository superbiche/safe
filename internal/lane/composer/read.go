//go:build linux

package composer

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
)

const authFile = "auth.json"

// Read establishes everything the plan rests on: the one copy of the project's
// files, the settings, repositories and plugins in effect, and the baseline.
// What only the project's shape keeps the lane from judging is collected, and
// decides the route once every check was made.
func (c *command) Read(r *lane.Run) *lane.Stop {
	if stop := c.copyProject(r); stop != nil {
		return stop
	}
	if !host.Executable(r.Gate.Host.Dir + "/safe-audit") {
		return lane.Missing("the advisory reader is unavailable", "rerun install.sh")
	}
	policy, err := lane.Cooldown(r.Config)
	if err != nil {
		return lane.Refuse(host.Policy, "the configuration key install.cooldown_days is "+laneredact.Text(err.Error())+", which the lane cannot honour (a whole number of days from 0 to 36500)",
			"set install.cooldown_days in the operator's run configuration to a whole number of days from 0 to 36500 (0 disables the cooldown), then retry")
	}
	r.Policy = policy
	if value := r.Gate.Host.Caller.Get("COMPOSER_NO_DEV"); value != "" && value != "0" && value != "false" {
		c.line.noDev = true
	}
	if c.hasLock {
		if raw, err := lane.ReadFile(r.Plan.Before); err == nil {
			if _, err := readLock(raw); err != nil {
				return r.OutOfReach("a composer.lock that cannot be parsed (" + err.Error() + ")")
			}
		}
	}
	if _, stop := r.ChooseBaseline(r.Plan.Before, func(raw []byte) bool { _, err := readLock(raw); return err == nil }); stop != nil {
		return stop
	}
	own, err := readManifest(c.snapshot + "/composer.json")
	if err != nil {
		return r.OutOfReach("a composer.json that cannot be parsed (" + err.Error() + ")")
	}
	c.own = own
	if stop := c.configure(r, own); stop != nil {
		return stop
	}
	if stop := c.disk(r); stop != nil {
		return stop
	}
	c.autoload(r, own)
	if stop := r.Decide(c.snapshot); stop != nil {
		return stop
	}
	return c.translateLatest(r)
}

// copyProject takes the one copy every later step reads. composer require
// makes a composer.json where there is none; nothing else can start from
// nothing, and Composer says so.
func (c *command) copyProject(r *lane.Run) *lane.Stop {
	at := func(name string) string { return r.Project + "/" + name }
	names := []string{"composer.json", "composer.lock", authFile}
	for _, name := range names {
		if lane.Exists(at(name)) && !lane.Regular(at(name)) {
			return r.OutOfReach("a " + name + " that is a link or a special file")
		}
	}
	if !lane.Exists(at("composer.json")) && c.line.verb != "require" {
		return &lane.Stop{Route: lane.HandOver}
	}
	c.live = map[string]string{}
	for _, name := range names {
		c.live[name] = "absent"
		var raw []byte
		switch {
		case lane.Exists(at(name)):
			read, err := lane.ReadFile(at(name))
			if err != nil {
				return lane.Broken("cannot snapshot "+name, "verify the project files and retry")
			}
			raw, c.live[name] = read, lane.Digest(read)
		case name == "composer.json":
			raw = []byte("{\n}\n")
		default:
			continue
		}
		for _, to := range []string{c.snapshot, c.projection, c.frozen} {
			if lane.WriteFile(to+"/"+name, raw) != nil {
				return lane.Broken("cannot snapshot "+name, "fix temporary storage and retry")
			}
		}
	}
	c.hasLock, c.auth = c.live["composer.lock"] != "absent", c.live[authFile] != "absent"
	if c.hasLock {
		r.Plan.Before = c.snapshot + "/composer.lock"
	}
	r.Plan.Manifest, r.Plan.Lockfile = c.projection+"/composer.json", c.projection+"/composer.lock"
	r.Plan.DryRun = c.line.dryRun
	if c.line.noInstall {
		r.Plan.LockOnly, r.Plan.LockOnlyOption = true, "--no-install"
	}
	if info, err := os.Lstat(at("vendor")); err == nil && !info.IsDir() && !r.Plan.LockOnly {
		return r.OutOfReach("a vendor that is a symbolic link or not a directory")
	}
	if c.line.verb == "reinstall" && !c.hasLock {
		return r.OutOfReach("composer reinstall without a composer.lock")
	}
	if c.line.verb == "reinstall" {
		// Reinstalling keeps the choice the tree was installed with.
		if raw, err := lane.ReadFile(at(installedFile)); err == nil {
			if doc, err := decodeObject(raw); err == nil && doc["dev"] == false {
				c.line.noDev = true
			}
		}
	}
	return nil
}

// readAuth validates project auth.json, global auth.json and COMPOSER_AUTH
// before Composer runs and conceals every credential they hold. Parse failures
// name the source and never print its content.
func (c *command) readAuth(r *lane.Run) (homeAuth, projectAuth, envAuth object, stop *lane.Stop) {
	conceal := func(values ...string) {
		c.rt.addSecrets(values...)
		r.Conceal(values...)
	}
	if c.auth {
		raw, err := lane.ReadFile(c.snapshot + "/" + authFile)
		if err != nil {
			return nil, nil, nil, lane.Broken("cannot read back the snapshot of "+authFile, "fix temporary storage and retry")
		}
		doc, err := decodeObject(raw)
		if err != nil {
			return nil, nil, nil, lane.Refuse(host.Policy, authFile+" cannot be parsed as a JSON object", "repair "+authFile+" and retry")
		}
		projectAuth = doc
		conceal(extractSecrets(doc)...)
	}
	if c.rt.home != "" {
		globalPath := c.rt.home + "/" + authFile
		raw, err := os.ReadFile(globalPath)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return nil, nil, nil, lane.Refuse(host.Policy, laneredact.Text(globalPath)+" cannot be read", "repair "+laneredact.Text(globalPath)+" and retry")
		default:
			doc, err := decodeObject(raw)
			if err != nil {
				return nil, nil, nil, lane.Refuse(host.Policy, laneredact.Text(globalPath)+" cannot be parsed as a JSON object", "repair "+laneredact.Text(globalPath)+" and retry")
			}
			homeAuth = doc
			conceal(extractSecrets(doc)...)
		}
	}
	if raw := r.Gate.Host.Caller.Get("COMPOSER_AUTH"); raw != "" {
		doc, err := decodeObject([]byte(raw))
		if err != nil {
			return nil, nil, nil, lane.Refuse(host.Policy, "the environment variable COMPOSER_AUTH cannot be parsed as a JSON object", "repair COMPOSER_AUTH and retry")
		}
		envAuth = doc
		conceal(append(extractSecrets(doc), raw)...)
	}
	return homeAuth, projectAuth, envAuth, nil
}

// extractSecrets returns every credential string from a Composer auth or
// config object.
func extractSecrets(doc object) (values []string) {
	add := func(value string) {
		if value != "" && !slices.Contains(values, value) {
			values = append(values, value)
		}
	}
	for _, key := range []string{"bearer", "github-oauth", "gitlab-oauth", "gitlab-token", "forgejo-token"} {
		for _, entry := range doc.object(key) {
			switch v := entry.(type) {
			case string:
				add(v)
			case map[string]any:
				add(object(v).text("token"))
			}
		}
	}
	for _, entry := range doc.object("http-basic") {
		if m, ok := entry.(map[string]any); ok {
			add(object(m).text("password"))
		}
	}
	for _, entry := range doc.object("bitbucket-oauth") {
		if m, ok := entry.(map[string]any); ok {
			o := object(m)
			add(o.text("consumer-key"))
			add(o.text("consumer-secret"))
		}
	}
	for _, entry := range doc.object("custom-headers") {
		if list, ok := entry.([]any); ok {
			for _, item := range list {
				if header, ok := item.(string); ok {
					add(header)
					if _, after, hasColon := strings.Cut(header, ":"); hasColon {
						add(strings.TrimSpace(after))
					}
				}
			}
		}
	}
	return values
}

// configure reads the settings of the operator and of the project. Composer
// joins the two, and the project's win.
func (c *command) configure(r *lane.Run, own manifest) *lane.Stop {
	homeAuth, projectAuth, envAuth, stop := c.readAuth(r)
	if stop != nil {
		return stop
	}
	if envAuth != nil {
		if names := nonAuthKeys(envAuth); len(names) > 0 {
			return r.Unsupported("COMPOSER_AUTH with the non-authentication setting " + strings.Join(names, ", ")).As(lane.CommandForm)
		}
	}
	if projectAuth != nil {
		if names := nonAuthKeys(projectAuth); len(names) > 0 {
			r.Collect("auth.json with the non-authentication setting "+strings.Join(names, ", "), authFile)
		}
	}
	home := manifest{object{}}
	if raw, err := os.ReadFile(c.rt.home + "/config.json"); err == nil {
		doc, err := decodeObject(raw)
		if err != nil {
			if r.Gate.Host.Caller.Get("COMPOSER_HOME") == "" {
				return r.OutOfReach("a global config.json of Composer that cannot be parsed (" + err.Error() + ")")
			}
			return lane.Refuse(host.Policy, "Composer's own config.json cannot be parsed ("+err.Error()+")", "repair "+c.rt.home+"/config.json and retry")
		}
		home.object = doc
	}
	for _, cfg := range []object{home.object.object("config"), own.object.object("config")} {
		secrets := extractSecrets(cfg)
		c.rt.addSecrets(secrets...)
		r.Conceal(secrets...)
	}
	type configSource struct {
		doc   manifest
		where string
		files []string
	}
	sources := []configSource{{home, "Composer's global configuration", nil}}
	if homeAuth != nil {
		sources = append(sources, configSource{manifest{object{"config": map[string]any(homeAuth)}}, "Composer's global auth.json", nil})
	}
	sources = append(sources, configSource{own, "composer.json", []string{"composer.json"}})
	for _, from := range sources {
		config := from.doc.object.object("config")
		var found []string
		if names := unknownSettings(config); len(names) > 0 {
			found = append(found, from.where+" with the setting "+strings.Join(names, ", "))
		}
		followed, others := repositories(from.doc.object)
		if len(followed) > 0 {
			c.hasOtherRepos = true
		}
		if packagistDisabled(from.doc.object) {
			c.packagistDisabled = true
		}
		if len(others) > 0 {
			found = append(found, from.where+" with "+strings.Join(others, ", "))
		}
		for _, text := range found {
			if from.files == nil && r.Gate.Host.Caller.Get("COMPOSER_HOME") != "" {
				// The caller chose that file: it is no established state.
				return r.Unsupported(text).As(lane.ManagerSetting)
			}
			r.Collect(text, from.files...)
		}
		for _, repository := range followed {
			if repository.kind == "path" {
				c.show(r, repository.url, from.files...)
			}
		}
		if rules, given := config["allow-plugins"]; given {
			c.settings.allow = append(c.settings.allow, readAllowances(rules)...)
		}
		c.settings.optimize = c.settings.optimize || config.is("optimize-autoloader") || config.is("classmap-authoritative")
	}
	c.settings.optimize = c.settings.optimize || c.line.optimize
	c.settings.noPlugins = c.line.noPlugins
	return nil
}

// disk reads the composer.lock the command starts from.
func (c *command) disk(r *lane.Run) *lane.Stop {
	if !c.hasLock {
		return nil
	}
	raw, err := lane.ReadFile(r.Plan.Before)
	if err != nil {
		return lane.Broken("cannot read back the snapshot of composer.lock", "fix temporary storage and retry")
	}
	lock, err := readLock(raw)
	if err != nil {
		return lane.Refuse(host.Policy, "composer.lock cannot be parsed ("+err.Error()+")", "repair composer.lock and retry")
	}
	c.shape(r, lock)
	return nil
}

// shape collects what of a lockfile the lane cannot judge, and says it of each
// package.
func (c *command) shape(r *lane.Run, lock *lockfile) (odd map[string]string) {
	const file = "composer.lock"
	odd = lock.outside()
	if len(odd) > 0 {
		r.Collect(listed(odd), file)
	}
	for _, p := range lock.packages {
		if p.local() {
			c.show(r, p.url, file)
		}
	}
	var others []oddPlugin
	c.settings.plugins, others = c.sortPlugins(r, c.own, lock)
	for _, other := range others {
		r.Collect(other.String(), other.files...)
		odd[other.name] = other.String()
	}
	return odd
}

// autoload names the entries of the project that Composer reads for the
// autoloader. The frozen install runs in a directory of its own, with a link
// to each of them.
func (c *command) autoload(r *lane.Run, own manifest) {
	if r.Plan.LockOnly || c.line.noAutoloader {
		return
	}
	for _, scanned := range own.scanned(c.settings.optimize) {
		clean := path.Clean(scanned)
		first, _, _ := strings.Cut(clean, "/")
		info, err := os.Lstat(r.Project + "/" + first)
		switch {
		case clean == "." || first == ".." || path.IsAbs(clean) || first == "vendor" || strings.ContainsAny(clean, "*?"):
			r.Collect("an autoload path that is not a directory of the project's own ("+laneredact.Text(scanned)+")", "composer.json")
		case err == nil && !info.IsDir() && !info.Mode().IsRegular():
			r.Collect("an autoload path through a link ("+laneredact.Text(scanned)+")", "composer.json")
		default:
			if _, pathErr := projectPath(r.Project, clean); pathErr != nil && !errors.Is(pathErr, fs.ErrNotExist) {
				if errors.Is(pathErr, errOutsideProject) {
					r.Collect("an autoload path outside the project ("+laneredact.Text(scanned)+")", "composer.json")
				} else {
					r.Collect("an autoload path that cannot be read ("+laneredact.Text(scanned)+")", "composer.json")
				}
				continue
			}
			if !slices.Contains(c.links, first) {
				c.links = append(c.links, first)
			}
		}
	}
}
