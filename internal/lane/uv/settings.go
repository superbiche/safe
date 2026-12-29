//go:build linux

package uv

import (
	"net/url"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/tomlread"
)

// free are the settings under [tool.uv], or in a uv.toml, that cannot change
// which bytes are installed without the plan showing it, or that the lane's own
// environment and options decide. Of any other one the lane knows no effect, so
// the project keeps today's gate.
var free = map[string]bool{}

func init() {
	for _, name := range strings.Fields(`index index-url extra-index-url default-index sources workspace package managed
		dependency-groups default-groups dev-dependencies override-dependencies constraint-dependencies exclude-dependencies build-constraint-dependencies
		environments required-environments conflicts required-version resolution prerelease fork-strategy index-strategy
		exclude-newer exclude-newer-package upgrade upgrade-package reinstall reinstall-package no-build no-build-package
		compile-bytecode link-mode cache-dir cache-keys no-cache offline concurrent-downloads concurrent-installs concurrent-builds
		preview preview-features python-preference python-downloads python-install-mirror pypy-install-mirror python-downloads-json-url
		no-sources no-sources-package dependency-metadata pip publish-url trusted-publishing check-url add-bounds build-backend
		config-settings config-settings-package native-tls system-certs keyring-provider`) {
		free[name] = true
	}
}

func unknownSettings(settings tomlread.Table) (names []string) {
	for name := range settings {
		if !free[name] {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// index is an index that a file defines.
type index struct{ name, url string }

func indexes(settings tomlread.Table) (found []index) {
	entries, _ := settings.Tables("index")
	for _, entry := range entries {
		found = append(found, index{entry.Text("name"), entry.Text("url")})
	}
	return found
}

// configure reads the settings in effect. A uv.toml wins over the [tool.uv] of
// the pyproject.toml beside it; without either, uv takes the first directory
// above the project that has one.
func (c *command) configure(r *lane.Run) *lane.Stop {
	settings, where := c.root.uv(), "pyproject.toml"
	switch raw, err := lane.ReadFile(c.at(r.Project + "/uv.toml")); {
	case err == nil:
		doc, err := tomlread.Parse(raw)
		if err != nil {
			return c.beyond(r, "a uv.toml that safe cannot read ("+err.Error()+")")
		}
		c.fromFile = doc
		settings, where = doc, "uv.toml"
	case settings == nil:
		if stop := c.above(r); stop != nil {
			return stop
		}
	}
	if names := unknownSettings(settings); len(names) > 0 {
		before, _ := tomlread.Parse(c.head(r, r.Project, where))
		if where == "pyproject.toml" {
			before = manifest{before}.uv()
		}
		same := !slices.ContainsFunc(names, func(name string) bool { return !reflect.DeepEqual(before[name], settings[name]) })
		c.collect(where+" with the uv setting "+strings.Join(names, ", "), same)
	}
	if settings["offline"] == true {
		return c.beyond(r, "the uv setting offline")
	}
	c.settings = settings
	c.ownAge = c.line.ownAge
	for _, table := range []tomlread.Table{settings, c.root.uv()} {
		for _, name := range []string{"exclude-newer", "exclude-newer-package"} {
			_, given := table[name]
			c.ownAge = c.ownAge || given
		}
	}
	return nil
}

// above takes the settings of a directory above the project.
func (c *command) above(r *lane.Run) *lane.Stop {
	for dir := filepath.Dir(r.Project); ; dir = filepath.Dir(dir) {
		var settings tomlread.Table
		name := ""
		var unread error
		if raw, err := os.ReadFile(dir + "/uv.toml"); err == nil {
			name = dir + "/uv.toml"
			settings, unread = tomlread.Parse(raw)
		} else if raw, err := os.ReadFile(dir + "/pyproject.toml"); err == nil {
			if doc, err := tomlread.Parse(raw); err == nil && doc.Table("tool", "uv") != nil {
				name, settings = dir+"/pyproject.toml", doc.Table("tool", "uv")
			}
		}
		if name != "" {
			c.higher = name
			if stop := c.take(r, name); stop != nil {
				return stop
			}
			if unread != nil {
				return c.beyond(r, "a "+name+" that safe cannot read ("+unread.Error()+")")
			}
			if unknown := unknownSettings(settings); len(unknown) > 0 {
				return c.beyond(r, "the uv setting "+strings.Join(unknown, ", ")+" of "+name)
			}
			c.fromFile = settings
			return nil
		}
		if dir == "/" {
			return nil
		}
	}
}

// operatorSettings is the operator's own uv.toml, nil without one.
func (rt *runtime) operatorSettings() tomlread.Table {
	dir := rt.config()
	if dir == "" {
		return nil
	}
	raw, err := os.ReadFile(dir + "/uv.toml")
	if err != nil {
		return nil
	}
	settings, _ := tomlread.Parse(raw)
	return settings
}

// keyring reports whether uv asks the keyring program for credentials.
func (c *command) keyring(r *lane.Run, args []string) bool {
	const program = "subprocess"
	return r.Gate.Host.Caller.Get("UV_KEYRING_PROVIDER") == program || c.settings.Text("keyring-provider") == program ||
		c.rt.operatorSettings().Text("keyring-provider") == program ||
		slices.Contains(args, "--keyring-provider="+program) || slices.Contains(args, program) && slices.Contains(args, "--keyring-provider")
}

var credential = regexp.MustCompile(`\AUV_INDEX_([A-Z0-9_]+)_(?:USERNAME|PASSWORD)\z`)

// credentials are the variables with a user or a password for a named index
// that uv gets. A credential is carried only when the operator's own uv.toml
// defines that index or it is registered as private, and no project file,
// option or variable binds that name to another address.
func (c *command) credentials(r *lane.Run) (carried []string, stop *lane.Stop) {
	view, stop := r.Private()
	if stop != nil {
		return nil, stop
	}
	own := indexes(c.rt.operatorSettings())
	external, unreadable := c.externalIndexes(r)
	for _, name := range r.Gate.Host.Caller.Names() {
		m := credential.FindStringSubmatch(name)
		if m == nil {
			continue
		}
		allow, foreign := allowCredential(m[1], own, external, unreadable, func(address string) bool { return registered(view, address) })
		if !allow {
			if foreign != "" {
				r.Say("%s is not given to uv: that index points to %s, which is not a registry the operator registered (safe run private-registry list)", name, laneredact.Text(hostOf(foreign)))
			}
			continue
		}
		carried = append(carried, name)
	}
	return carried, nil
}

// externalIndexes are all named indexes outside the operator's own uv.toml:
// project files, command options, index variables, and any other uv.toml the
// caller's config variables point uv to.
func (c *command) externalIndexes(r *lane.Run) (found []index, unreadable bool) {
	found = append(found, indexes(c.root.uv())...)
	found = append(found, indexes(c.fromFile)...)
	for _, dir := range c.members {
		if dir == "" {
			continue
		}
		if m, err := readManifest(c.at(path.Join(c.projectDir, dir, "pyproject.toml"))); err == nil {
			found = append(found, indexes(m.uv())...)
		}
	}
	for i := 0; i+1 < len(c.line.resolution); i++ {
		switch c.line.resolution[i] {
		case "--index", "--default-index":
			if idx, ok := namedIndex(c.line.resolution[i+1]); ok {
				found = append(found, idx)
			}
		}
	}
	caller := r.Gate.Host.Caller
	for _, word := range strings.Fields(caller.Get("UV_INDEX")) {
		if idx, ok := namedIndex(word); ok {
			found = append(found, idx)
		}
	}
	if idx, ok := namedIndex(strings.TrimSpace(caller.Get("UV_DEFAULT_INDEX"))); ok {
		found = append(found, idx)
	}
	var altFiles []string
	if dir := caller.Get("XDG_CONFIG_HOME"); filepath.IsAbs(dir) {
		altFiles = append(altFiles, dir+"/uv/uv.toml")
	} else if home := caller.Get("HOME"); filepath.IsAbs(home) {
		altFiles = append(altFiles, home+"/.config/uv/uv.toml")
	}
	for _, dir := range filepath.SplitList(caller.Get("XDG_CONFIG_DIRS")) {
		if filepath.IsAbs(dir) {
			altFiles = append(altFiles, dir+"/uv/uv.toml")
		}
	}
	ownFile := ""
	if dir := c.rt.config(); dir != "" {
		ownFile = lane.Physical(dir + "/uv.toml")
	}
	for _, file := range altFiles {
		if ownFile != "" && lane.Physical(file) == ownFile {
			continue
		}
		raw, err := os.ReadFile(file)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			unreadable = true
			continue
		}
		doc, err := tomlread.Parse(raw)
		if err != nil {
			unreadable = true
			continue
		}
		found = append(found, indexes(doc)...)
	}
	return found, unreadable
}

func allowCredential(varName string, own, external []index, unreadable bool, isRegistered func(string) bool) (allow bool, foreign string) {
	if unreadable {
		return false, ""
	}
	var ownURLs []string
	for _, i := range own {
		if indexVariable(i.name) != varName {
			continue
		}
		canon := canonicalIndexURL(i.url)
		if canon == "" {
			return false, i.url
		}
		if !slices.Contains(ownURLs, canon) {
			ownURLs = append(ownURLs, canon)
		}
	}
	var ext []index
	for _, i := range external {
		if indexVariable(i.name) == varName {
			ext = append(ext, i)
		}
	}
	if len(ownURLs) > 0 {
		for _, i := range ext {
			canon := canonicalIndexURL(i.url)
			if canon == "" || !slices.Contains(ownURLs, canon) {
				return false, i.url
			}
		}
		return true, ""
	}
	if len(ext) == 0 {
		return false, ""
	}
	chosen := ""
	for _, i := range ext {
		canon := canonicalIndexURL(i.url)
		if canon == "" || !isRegistered(i.url) {
			return false, i.url
		}
		if chosen != "" && chosen != canon {
			return false, i.url
		}
		chosen = canon
	}
	return true, ""
}

// namedIndex reads a NAME=URL index value from an option or variable.
func namedIndex(value string) (index, bool) {
	name, address, ok := strings.Cut(value, "=")
	if !ok || name == "" || strings.ContainsAny(name, ":/") {
		return index{}, false
	}
	return index{name: name, url: address}, true
}

func canonicalIndexURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.Path = strings.TrimRight(u.Path, "/")
	return u.String()
}

// registered reports whether the operator registered an index with safe.
func registered(view *privtrust.View, address string) bool {
	return slices.ContainsFunc(view.Registries(ecosystem), func(registry privtrust.ListEntry) bool { return privtrust.UnderOrigin(address, registry.Origin) })
}

var notWord = regexp.MustCompile(`[^A-Z0-9]`)

// indexVariable is an index name as it stands in a variable.
func indexVariable(name string) string { return notWord.ReplaceAllString(strings.ToUpper(name), "_") }

func hostOf(address string) string {
	if u, err := url.Parse(address); err == nil && u.Host != "" {
		return u.Host
	}
	return "another address"
}
