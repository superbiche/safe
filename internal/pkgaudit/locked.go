package pkgaudit

import (
	"bytes"
	"encoding/json"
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

// publicNpmRegistry reports whether a registry base URL is npm's public
// registry (or Yarn's default alias for it).
func publicNpmRegistry(address string) bool {
	trimmed := strings.TrimRight(strings.TrimSpace(address), "/")
	return trimmed == publicNpm || trimmed == "https://registry.yarnpkg.com"
}

// normalizeScope returns "@scope" for a scope name written with or without a
// leading "@", or empty when no scope name is present.
func normalizeScope(scope string) string {
	scope = strings.TrimSpace(scope)
	scope = strings.TrimPrefix(scope, "@")
	if scope == "" {
		return ""
	}
	return "@" + scope
}

// npmSettings holds the registries that npm, pnpm, Yarn and Bun configuration
// files select, for all packages and for individual scopes.
type npmSettings struct {
	defaultSet bool
	defaultURL string
	scopes     map[string]string // by "@scope"
}

func (s npmSettings) public(name string) bool {
	if scope, _, scoped := strings.Cut(name, "/"); scoped {
		if address, set := s.scopes[scope]; set {
			return publicNpmRegistry(address)
		}
	}
	return !s.defaultSet || publicNpmRegistry(s.defaultURL)
}

func (s npmSettings) registryForScope(scope string) (string, bool) {
	address, set := s.scopes[scope]
	return address, set
}

func (s npmSettings) registryDefault() (string, bool) {
	return s.defaultURL, s.defaultSet
}

// set records one registry a file names, for a scope or for all packages ("").
// Files are applied from closest (project) to farthest (ancestors, then home).
// A non-public registry is never overwritten by a later file, and a public
// entry in one file never hides a non-public registry in another: which file a
// manager obeys is not guessed when it is not known.
func (s *npmSettings) set(scope, address string) {
	address = strings.TrimRight(strings.TrimSpace(address), "/")
	if scope == "" {
		if !s.defaultSet || (publicNpmRegistry(s.defaultURL) && !publicNpmRegistry(address)) {
			s.defaultSet, s.defaultURL = true, address
		}
		return
	}
	if s.scopes == nil {
		s.scopes = map[string]string{}
	}
	existing, exists := s.scopes[scope]
	if !exists || (publicNpmRegistry(existing) && !publicNpmRegistry(address)) {
		s.scopes[scope] = address
	}
}

func (s *npmSettings) mergeNpmrc(file, shadowed npmSettings) {
	if file.defaultSet && !shadowed.defaultSet {
		s.set("", file.defaultURL)
	}
	for scope, addr := range file.scopes {
		if _, found := shadowed.scopes[scope]; !found {
			s.set(scope, addr)
		}
	}
}

type npmConfigFile struct {
	path string
	read func([]byte) error
}

func absOrClean(path string) string {
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return filepath.Clean(path)
}

// ancestorDirs returns dir and every ancestor directory up to the filesystem
// root, ordered from closest to farthest.
func ancestorDirs(dir string) []string {
	if dir == "" {
		dir = "."
	}
	dir = absOrClean(dir)
	var dirs []string
	for {
		dirs = append(dirs, dir)
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return dirs
}

// npmConfigDirs returns directories to search for npm/pnpm/Yarn/Bun settings,
// ordered from closest (dir and its ancestors up to root) to farthest (home,
// when not already an ancestor).
func npmConfigDirs(dir, home string) []string {
	dirs := ancestorDirs(dir)
	if home != "" {
		home = absOrClean(home)
		if !slices.Contains(dirs, home) {
			dirs = append(dirs, home)
		}
	}
	return dirs
}

// npmSettingsOf reads the settings files of npm, pnpm, Yarn and Bun that can
// apply in a directory: its own, those above it and those of the home.
func (a *Auditor) npmSettingsOf(dir string) (npmSettings, error) {
	s := npmSettings{}
	home := a.host.Roots.Home
	var files []npmConfigFile
	for _, d := range npmConfigDirs(dir, home) {
		files = append(files,
			npmConfigFile{filepath.Join(d, ".npmrc"), s.npmrc},
			npmConfigFile{filepath.Join(d, "pnpm-workspace.yaml"), s.pnpmWorkspace},
			npmConfigFile{filepath.Join(d, ".yarnrc.yml"), s.yarnrc},
			npmConfigFile{filepath.Join(d, ".yarnrc"), s.yarnrcClassic},
			npmConfigFile{filepath.Join(d, "bunfig.toml"), s.bunfig},
			npmConfigFile{filepath.Join(d, ".bunfig.toml"), s.bunfig},
		)
	}
	if home != "" {
		files = append(files,
			npmConfigFile{filepath.Join(home, ".config", "pnpm", "rc"), s.npmrc},
			npmConfigFile{filepath.Join(home, ".config", ".bunfig.toml"), s.bunfig},
		)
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
			return s, fmt.Errorf("%s, which can name a private registry, cannot be read", f.path)
		}
	}
	return s, nil
}

func unquoteNpmrc(raw string) (string, error) {
	s := strings.Trim(raw, " \t")
	if s == "" {
		return "", nil
	}
	first, last := s[0], s[len(s)-1]
	if first == '"' || first == '\'' {
		if len(s) < 2 || last != first {
			return "", errors.New("unterminated quote")
		}
		return strings.Trim(s[1:len(s)-1], " \t"), nil
	}
	if last == '"' || last == '\'' {
		return "", errors.New("unmatched quote")
	}
	return s, nil
}

func (s *npmSettings) npmrc(raw []byte) error {
	raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
	if bytes.IndexByte(raw, 0) >= 0 {
		return errors.New("contains NUL byte")
	}
	// Within a single .npmrc file, the last assignment of a key wins.
	var defaultReg string
	var defaultSet bool
	scopes := map[string]string{}
	for line := range strings.SplitSeq(string(raw), "\n") {
		line = strings.TrimSuffix(line, "\r")
		trimmed := strings.TrimLeft(line, " \t")
		if trimmed == "" || trimmed[0] == '#' || trimmed[0] == ';' {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		rawKey := strings.Trim(key, " \t")
		k, keyErr := unquoteNpmrc(rawKey)
		if keyErr != nil {
			if strings.Contains(strings.ToLower(rawKey), "registry") {
				return keyErr
			}
			continue
		}
		if scope, isScoped := strings.CutSuffix(k, ":registry"); isScoped && strings.HasPrefix(scope, "@") {
			v, err := unquoteNpmrc(value)
			if err != nil {
				return err
			}
			if norm := normalizeScope(scope); norm != "" {
				scopes[norm] = v
			}
		} else if k == "registry" {
			v, err := unquoteNpmrc(value)
			if err != nil {
				return err
			}
			defaultReg, defaultSet = v, true
		}
	}
	if defaultSet {
		if defaultReg == "" {
			return errors.New("registry is empty")
		}
		s.set("", defaultReg)
	}
	for _, scope := range sortedKeys(scopes) {
		if scopes[scope] == "" {
			return errors.New("a scope registry is empty")
		}
		s.set(scope, scopes[scope])
	}
	return nil
}

func normalizeYarnRegistry(addr string) string {
	addr = strings.TrimRight(strings.TrimSpace(addr), "/")
	if addr == "https://registry.yarnpkg.com" {
		return publicNpm
	}
	return addr
}

func (s *npmSettings) yarnrc(raw []byte) error {
	document, err := oneDocument(raw)
	if err != nil {
		return err
	}
	if document == nil || document.Kind == yamlsubset.Null {
		return nil
	}
	if document.Kind != yamlsubset.Map {
		return errors.New("it is not a map")
	}
	if server := document.Get("npmRegistryServer"); server != nil && server.Kind != yamlsubset.Null {
		if server.Kind != yamlsubset.Scalar {
			return errors.New("npmRegistryServer is not a string")
		}
		addr := normalizeYarnRegistry(server.String())
		if addr == "" {
			return errors.New("npmRegistryServer is empty")
		}
		s.set("", addr)
	}
	if scopes := document.Get("npmScopes"); scopes != nil && scopes.Kind != yamlsubset.Null {
		if scopes.Kind != yamlsubset.Map {
			return errors.New("npmScopes is not a map")
		}
		for _, scope := range scopes.Keys {
			entry := scopes.Get(scope)
			if entry == nil || entry.Kind == yamlsubset.Null {
				continue
			}
			if entry.Kind != yamlsubset.Map {
				return errors.New("an npmScopes entry is not a map")
			}
			if server := entry.Get("npmRegistryServer"); server != nil && server.Kind != yamlsubset.Null {
				if server.Kind != yamlsubset.Scalar {
					return errors.New("npmScopes.npmRegistryServer is not a string")
				}
				addr := normalizeYarnRegistry(server.String())
				if addr == "" {
					return errors.New("npmScopes.npmRegistryServer is empty")
				}
				if norm := normalizeScope(scope); norm != "" {
					s.set(norm, addr)
				}
			}
		}
	}
	return nil
}

// yarnrcClassic reads a Yarn Classic (v1) .yarnrc file (scalar entries,
// with quoted or unquoted strings and # comments). Within a single file, the
// last assignment of a key wins.
func (s *npmSettings) yarnrcClassic(raw []byte) error {
	raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
	if bytes.IndexByte(raw, 0) >= 0 {
		return errors.New("contains NUL byte")
	}
	var defaultReg string
	var defaultSet bool
	scopes := map[string]string{}
	for line := range strings.SplitSeq(string(raw), "\n") {
		key, value, ok, err := parseYarnrcClassicLine(strings.TrimSuffix(line, "\r"))
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if scope, isScoped := strings.CutSuffix(key, ":registry"); isScoped && strings.HasPrefix(scope, "@") {
			if norm := normalizeScope(scope); norm != "" {
				scopes[norm] = normalizeYarnRegistry(value)
			}
		} else if key == "registry" {
			defaultReg, defaultSet = normalizeYarnRegistry(value), true
		}
	}
	if defaultSet {
		if defaultReg == "" {
			return errors.New("registry is empty")
		}
		s.set("", defaultReg)
	}
	for _, scope := range sortedKeys(scopes) {
		if scopes[scope] == "" {
			return errors.New("a scope registry is empty")
		}
		s.set(scope, scopes[scope])
	}
	return nil
}

func parseYarnrcClassicLine(line string) (key, val string, ok bool, err error) {
	rest := strings.TrimLeft(line, " \t")
	if rest == "" || rest[0] == '#' {
		return "", "", false, nil
	}
	var keyQuoted bool
	key, keyQuoted, rest, err = nextYarnrcToken(rest, true)
	if err != nil {
		return "", "", false, err
	}
	if key == "" {
		return "", "", false, errors.New("empty key")
	}
	if !keyQuoted && strings.Contains(key, "=") {
		return "", "", false, errors.New("unexpected '=' in key")
	}
	rest = strings.TrimLeft(rest, " \t")
	// Classic permits an optional colon before a scalar value. Only a
	// separator outside the key's quotes is punctuation.
	if !keyQuoted && strings.HasSuffix(key, ":") {
		key = strings.TrimSuffix(key, ":")
	} else if after, found := strings.CutPrefix(rest, ":"); found {
		rest = strings.TrimLeft(after, " \t")
	}
	if key == "" || rest == "" || rest[0] == '#' || rest[0] == ':' {
		return "", "", false, errors.New("missing value")
	}
	val, _, rest, err = nextYarnrcToken(rest, false)
	if err != nil {
		return "", "", false, err
	}
	rest = strings.TrimLeft(rest, " \t")
	if rest != "" && rest[0] != '#' {
		return "", "", false, errors.New("unexpected trailing token")
	}
	return key, val, true, nil
}

func nextYarnrcToken(s string, key bool) (tok string, quoted bool, rest string, err error) {
	if s == "" {
		return "", false, "", errors.New("unexpected end of line")
	}
	if key && strings.HasPrefix(s, "registry:") {
		return "registry", false, s[len("registry"):], nil
	}
	switch s[0] {
	case '"':
		escaped := false
		for i := 1; i < len(s); i++ {
			if escaped {
				escaped = false
				continue
			}
			if s[i] == '\\' {
				escaped = true
				continue
			}
			if s[i] == '"' {
				rest = s[i+1:]
				if rest != "" && rest[0] != ' ' && rest[0] != '\t' && rest[0] != '#' && !(key && rest[0] == ':') {
					return "", false, "", errors.New("unexpected character after quoted string")
				}
				if err := json.Unmarshal([]byte(s[:i+1]), &tok); err != nil {
					return "", false, "", err
				}
				return tok, true, rest, nil
			}
		}
		return "", false, "", errors.New("unterminated quoted string")
	case '\'':
		var b strings.Builder
		escaped := false
		for i := 1; i < len(s); i++ {
			if escaped {
				if s[i] != '\'' && s[i] != '\\' {
					b.WriteByte('\\')
				}
				b.WriteByte(s[i])
				escaped = false
				continue
			}
			if s[i] == '\\' {
				escaped = true
				continue
			}
			if s[i] == '\'' {
				rest = s[i+1:]
				if rest != "" && rest[0] != ' ' && rest[0] != '\t' && rest[0] != '#' && !(key && rest[0] == ':') {
					return "", false, "", errors.New("unexpected character after quoted string")
				}
				return b.String(), true, rest, nil
			}
			b.WriteByte(s[i])
		}
		return "", false, "", errors.New("unterminated quoted string")
	default:
		end := strings.IndexAny(s, " \t")
		if end < 0 {
			tok = s
		} else {
			tok, rest = s[:end], s[end:]
		}
		if strings.ContainsAny(tok, "\"'") {
			return "", false, "", errors.New("unexpected quote in unquoted token")
		}
		return tok, false, rest, nil
	}
}

func (s *npmSettings) pnpmWorkspace(raw []byte) error {
	document, err := oneDocument(raw)
	if err != nil {
		return err
	}
	if document == nil || document.Kind == yamlsubset.Null {
		return nil
	}
	if document.Kind != yamlsubset.Map {
		return errors.New("it is not a map")
	}
	if registries := document.Get("registries"); registries != nil && registries.Kind != yamlsubset.Null {
		if registries.Kind != yamlsubset.Map {
			return errors.New("registries is not a map")
		}
		for _, key := range registries.Keys {
			entry := registries.Get(key)
			if entry == nil || entry.Kind == yamlsubset.Null {
				continue
			}
			switch entry.Kind {
			case yamlsubset.Scalar:
				addr := strings.TrimSpace(entry.String())
				switch k := strings.TrimSpace(key); {
				case k == "default" || k == "@":
					if addr == "" {
						return errors.New("registries default is empty")
					}
					s.set("", addr)
				case strings.HasPrefix(k, "@"):
					if addr == "" {
						return errors.New("a registries scope entry is empty")
					}
					if norm := normalizeScope(k); norm != "" {
						s.set(norm, addr)
					}
				}
			case yamlsubset.Map:
				// pnpm v11+ URL-keyed registry entries:
				//   registries:
				//     https://npm.corp.example/:
				//       scopes: ['@inner']
				if eco := strings.TrimSpace(entry.Get("ecosystem").String()); eco != "" && eco != "npm" {
					continue
				}
				scopesNode := entry.Get("scopes")
				if scopesNode == nil || scopesNode.Kind == yamlsubset.Null {
					continue
				}
				scopesList, ok := scopesNode.Strings()
				if !ok {
					return errors.New("registries scopes is not a list of strings")
				}
				addr := strings.TrimSpace(key)
				for _, sc := range scopesList {
					sc = strings.TrimSpace(sc)
					switch {
					case sc == "":
					case sc == "@" || sc == "default":
						s.set("", addr)
					default:
						if norm := normalizeScope(sc); norm != "" {
							s.set(norm, addr)
						}
					}
				}
			default:
				return errors.New("a registries entry has an unexpected shape")
			}
		}
	}
	if named := document.Get("namedRegistries"); named != nil && named.Kind != yamlsubset.Null {
		if named.Kind != yamlsubset.Map {
			return errors.New("namedRegistries is not a map")
		}
		for _, key := range named.Keys {
			entry := named.Get(key)
			if entry == nil || entry.Kind == yamlsubset.Null {
				continue
			}
			if entry.Kind != yamlsubset.Scalar {
				return errors.New("a namedRegistries entry is not a string")
			}
			k := strings.TrimSpace(key)
			if strings.HasPrefix(k, "@") {
				addr := strings.TrimSpace(entry.String())
				if addr == "" {
					return errors.New("a namedRegistries scope entry is empty")
				}
				if norm := normalizeScope(k); norm != "" {
					s.set(norm, addr)
				}
			}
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
	address := func(value any) (string, error) {
		switch v := value.(type) {
		case string:
			addr := strings.TrimSpace(v)
			if addr == "" {
				return "", errors.New("registry url is empty")
			}
			return addr, nil
		case tomlread.Table:
			rawURL, ok := v["url"]
			if !ok {
				return "", errors.New("registry table has no url")
			}
			text, isStr := rawURL.(string)
			if !isStr || strings.TrimSpace(text) == "" {
				return "", errors.New("registry url is not a non-empty string")
			}
			return strings.TrimSpace(text), nil
		default:
			return "", errors.New("registry is neither a string nor a table")
		}
	}
	if rawInstall, hasInstall := document["install"]; hasInstall {
		install, ok := rawInstall.(tomlread.Table)
		if !ok {
			return errors.New("install is not a table")
		}
		if registry, set := install["registry"]; set {
			addr, err := address(registry)
			if err != nil {
				return err
			}
			s.set("", addr)
		}
		if rawScopes, hasScopes := install["scopes"]; hasScopes {
			scopes, ok := rawScopes.(tomlread.Table)
			if !ok {
				return errors.New("install.scopes is not a table")
			}
			for _, scope := range sortedKeys(scopes) {
				addr, err := address(scopes[scope])
				if err != nil {
					return err
				}
				if norm := normalizeScope(scope); norm != "" {
					s.set(norm, addr)
				}
			}
		}
	}
	return nil
}
