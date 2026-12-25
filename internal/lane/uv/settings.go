//go:build linux

package uv

import (
	"net/url"
	"os"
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
		c.collect(r, where+" with the uv setting "+strings.Join(names, ", "), same, where)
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
		if raw, err := os.ReadFile(dir + "/uv.toml"); err == nil {
			name = dir + "/uv.toml"
			if settings, err = tomlread.Parse(raw); err != nil {
				return c.beyond(r, "a "+name+" that safe cannot read ("+err.Error()+")")
			}
		} else if raw, err := os.ReadFile(dir + "/pyproject.toml"); err == nil {
			if doc, err := tomlread.Parse(raw); err == nil && doc.Table("tool", "uv") != nil {
				name, settings = dir+"/pyproject.toml", doc.Table("tool", "uv")
			}
		}
		if name != "" {
			if unknown := unknownSettings(settings); len(unknown) > 0 {
				return c.beyond(r, "the uv setting "+strings.Join(unknown, ", ")+" of "+name)
			}
			c.fromFile = settings
			return c.take(r, name)
		}
		if dir == "/" {
			return nil
		}
	}
}

// operatorSettings is the operator's own uv.toml, nil without one.
func (rt *runtime) operatorSettings() tomlread.Table {
	raw, err := os.ReadFile(rt.config() + "/uv.toml")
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
// that uv gets. The project gives a name its address, so the name alone would
// have uv send the operator's password wherever the project says. It goes only
// to an index the operator registered with safe or has in their own uv.toml.
func (c *command) credentials(r *lane.Run) (carried []string, stop *lane.Stop) {
	view, stop := r.Private()
	if stop != nil {
		return nil, stop
	}
	own := indexes(c.rt.operatorSettings())
	defined := slices.Concat(indexes(c.root.uv()), indexes(c.fromFile), own)
	for _, name := range r.Gate.Host.Caller.Names() {
		m := credential.FindStringSubmatch(name)
		if m == nil {
			continue
		}
		var foreign string
		for _, i := range defined {
			if indexVariable(i.name) != m[1] {
				continue
			}
			if !slices.Contains(own, i) && !registered(view, i.url) {
				foreign = i.url
			}
		}
		if foreign != "" {
			r.Say("%s is not given to uv: the project sends that index to %s, which is not a registry the operator registered (safe run private-registry list)", name, laneredact.Text(hostOf(foreign)))
			continue
		}
		carried = append(carried, name)
	}
	return carried, nil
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
