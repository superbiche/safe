package pkgaudit

import (
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/nodetree"
	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/tomlread"
	"github.com/superbiche/safe/internal/yamlsubset"
)

// The names in a lockfile are the operator's business: only those that a
// public registry already has may be sent to anyone. A package counts as public
// when the operator did not register its name as private and the lockfile says
// that it comes from the public registry. Some lockfiles leave that to the
// settings of the manager, which are then read, and hold back what they send
// elsewhere.

// lockedPackages are the public packages with an exact version that a lockfile
// installs. read is false for a lockfile of a kind that is not read.
func (a *Auditor) lockedPackages(view *privtrust.View, file string) (found []cacheIdentity, read bool, err error) {
	ecosystem := "npm"
	keep := func(name, version string) {
		if exactVersion(ecosystem, version) && (view == nil || !isPrivate(view.Match(registeredAs(ecosystem), name))) {
			found = append(found, cacheIdentity{ecosystem, name, version})
		}
	}
	switch kind := filepath.Base(file); kind {
	case "package-lock.json", "npm-shrinkwrap.json":
		graph, err := projectlane.LoadGraphAnyVersion(file, projectlane.Hosts{Private: view})
		if err != nil {
			return nil, true, err
		}
		for _, o := range graph.Occurrences {
			if o.Public && o.Kind == "registry" {
				keep(o.Name, o.Version)
			}
		}
	case "yarn.lock", "pnpm-lock.yaml", "bun.lock":
		lock, err := nodetree.Load(file)
		if err != nil {
			return nil, true, err
		}
		var settings npmSettings
		if slices.ContainsFunc(lock.Entries, func(e nodetree.Entry) bool { return e.Source == "" }) {
			if settings, err = a.npmSettingsOf(filepath.Dir(file)); err != nil {
				return nil, true, err
			}
		}
		for _, e := range lock.Entries {
			if e.Source == "" && settings.public(e.Name) || e.Source != "" && publicNpmAddress(e.Source) {
				keep(e.Name, e.Version)
			}
		}
	case "uv.lock", "poetry.lock":
		ecosystem = "python"
		raw, err := os.ReadFile(file)
		if err != nil {
			return nil, true, err
		}
		lock, err := tomlread.Parse(raw)
		if err != nil {
			return nil, true, err
		}
		packages, whole := lock.Tables("package")
		if !whole {
			return nil, true, errors.New("its list of packages cannot be read")
		}
		for _, one := range packages {
			// Poetry writes no source for what comes from PyPI.
			source, stated := one["source"]
			public := !stated && kind == "poetry.lock"
			if table, ok := source.(tomlread.Table); ok && kind == "uv.lock" {
				public = strings.TrimSuffix(table.Text("registry"), "/") == "https://pypi.org/simple"
			}
			if public {
				keep(privtrust.NormalizeName("python", one.Text("name")), one.Text("version"))
			}
		}
	default:
		return nil, false, nil
	}
	return found, true, nil
}

// publicNpmAddress reports whether an address is of npm's public registry.
func publicNpmAddress(address string) bool {
	parsed, err := url.Parse(address)
	return err == nil && parsed.Scheme == "https" && parsed.User == nil &&
		(parsed.Host == "registry.npmjs.org" || parsed.Host == "registry.yarnpkg.com")
}

// npmSettings say which packages come from elsewhere than npm's registry.
type npmSettings struct {
	elsewhere bool            // the packages without a scope, or whose scope has no registry of its own
	scopes    map[string]bool // whether the registry of a scope is the public one
}

func (s npmSettings) public(name string) bool {
	if scope, _, scoped := strings.Cut(name, "/"); scoped {
		if public, set := s.scopes[scope]; set {
			return public
		}
	}
	return !s.elsewhere
}

// set takes one registry a file names, for a scope or for all packages (""). A
// second file never makes public what a first one sends elsewhere: which one
// a manager obeys is not worked out here.
func (s *npmSettings) set(scope, address string) {
	public := publicNpmAddress(address)
	if scope == "" {
		s.elsewhere = s.elsewhere || !public
		return
	}
	was, set := s.scopes[scope]
	s.scopes[scope] = public && (!set || was)
}

// npmSettingsOf reads the settings files of npm, pnpm, Yarn and Bun that can
// apply in a directory: its own, those above it and those of the home.
func (a *Auditor) npmSettingsOf(dir string) (npmSettings, error) {
	s := npmSettings{scopes: map[string]bool{}}
	home := a.host.Roots.Home
	dirs := []string{home}
	for ; !slices.Contains(dirs, dir); dir = filepath.Dir(dir) {
		dirs = append(dirs, dir)
	}
	files := map[string]func([]byte) error{home + "/.config/pnpm/rc": s.npmrc, home + "/.config/.bunfig.toml": s.bunfig}
	for _, dir := range dirs {
		files[dir+"/.npmrc"], files[dir+"/.yarnrc.yml"], files[dir+"/pnpm-workspace.yaml"] = s.npmrc, s.yarnrc, s.pnpmWorkspace
		files[dir+"/bunfig.toml"], files[dir+"/.bunfig.toml"] = s.bunfig, s.bunfig
	}
	for path, read := range files {
		raw, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err == nil {
			err = read(raw)
		}
		if err != nil {
			return s, fmt.Errorf("%s, which can name a private registry, cannot be read", path)
		}
	}
	return s, nil
}

func (s *npmSettings) npmrc(raw []byte) error {
	for line := range strings.SplitSeq(string(raw), "\n") {
		line = strings.TrimSuffix(line, "\r")
		key, value, _ := strings.Cut(line, "=")
		key, value = strings.Trim(key, " \t\"'"), strings.Trim(value, " \t\"'")
		if scope, ok := strings.CutSuffix(key, ":registry"); ok && strings.HasPrefix(scope, "@") {
			s.set(scope, value)
		} else if key == "registry" {
			s.set("", value)
		}
	}
	return nil
}

func (s *npmSettings) yarnrc(raw []byte) error {
	document, err := oneDocument(raw)
	if err != nil {
		return err
	}
	if server := document.Get("npmRegistryServer"); server != nil {
		s.set("", server.String())
	}
	if scopes := document.Get("npmScopes"); scopes != nil {
		for _, scope := range scopes.Keys {
			if server := scopes.Get(scope, "npmRegistryServer"); server != nil {
				s.set("@"+strings.TrimPrefix(scope, "@"), server.String())
			}
		}
	}
	return nil
}

func (s *npmSettings) pnpmWorkspace(raw []byte) error {
	document, err := oneDocument(raw)
	if err != nil {
		return err
	}
	if registries := document.Get("registries"); registries != nil {
		for _, scope := range registries.Keys {
			s.set(strings.TrimSuffix(scope, "default"), registries.Get(scope).String())
		}
	}
	return nil
}

func oneDocument(raw []byte) (*yamlsubset.Node, error) {
	documents, err := yamlsubset.Parse(raw)
	if err != nil || len(documents) == 0 {
		return nil, err
	}
	if len(documents) > 1 {
		return nil, errors.New("it holds several documents")
	}
	return documents[0], nil
}

func (s *npmSettings) bunfig(raw []byte) error {
	document, err := tomlread.Parse(raw)
	if err != nil {
		return err
	}
	// A registry is an address, or a table with the address under "url".
	address := func(value any) string {
		if table, ok := value.(tomlread.Table); ok {
			return table.Text("url")
		}
		text, _ := value.(string)
		return text
	}
	install := document.Table("install")
	if registry, set := install["registry"]; set {
		s.set("", address(registry))
	}
	for scope, registry := range install.Table("scopes") {
		s.set("@"+strings.TrimPrefix(scope, "@"), address(registry))
	}
	return nil
}
