package bun

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/tomlread"
)

// Bun reads its settings from bunfig.toml and .npmrc, in the project and in the
// home directory. The project's come from whoever wrote it, and one of them
// loads code (install.security.scanner). So the lane never gives Bun a file of
// theirs: it reads all four, keeps the settings that say what is installed and
// from where, and writes them in a file of its own (config). A setting that safe
// does not know keeps the project from the lane.

// server is a registry with the credentials a bunfig.toml gives for it.
type server struct{ url, token, username, password string }

// settings is what the lane keeps of one file, or of several.
type settings struct {
	registry *server
	scopes   map[string]server // by "@scope"
	// credentials are lines of an .npmrc, by their key.
	credentials map[string]string
	// passed go to Bun as they are.
	passed map[string]any
	window int // seconds, -1 when it is not set
	exempt []string
	// without are the groups left out.
	without    []string
	frozen     bool
	scriptsOff bool
	// carries are the variables that the operator's own files take a credential
	// from.
	carries []string
	// doubts are what keeps the lane from judging the project.
	doubts []string
}

const publicRegistry = "https://registry.npmjs.org"

func noSettings() settings {
	return settings{scopes: map[string]server{}, credentials: map[string]string{}, passed: map[string]any{}, window: -1}
}

func (s *settings) doubt(format string, args ...any) {
	s.doubts = append(s.doubts, fmt.Sprintf(format, args...))
}

// withoutEffect are the settings of [install] that change nothing of what is
// resolved or installed, or that the lane decides.
var withoutEffect = words("auto prefer globalDir globalBinDir cache logLevel concurrentScripts networkConcurrency backend")

// variable is a value that Bun takes from the environment.
var variable = regexp.MustCompile(`\A\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?\z`)

// readBunfig reads a bunfig.toml. own: it is the operator's, from the home
// directory. Only [install] says something about packages.
func readBunfig(raw []byte, own bool) (settings, error) {
	s := noSettings()
	doc, err := tomlread.Parse(raw)
	if err != nil {
		return s, err
	}
	install, ok := doc["install"].(tomlread.Table)
	if !ok {
		if doc["install"] != nil {
			s.doubt("an install of bunfig.toml that is not a table")
		}
		return s, nil
	}
	for _, key := range sortedKeys(install) {
		value := install[key]
		on, isBool := value.(bool)
		odd := false
		switch key {
		case "registry":
			var at server
			if at, ok = s.server(key, value, own); ok {
				s.registry = &at
			}
		case "scopes":
			scopes, isTable := value.(tomlread.Table)
			odd = !isTable
			for _, name := range sortedKeys(scopes) {
				if at, ok := s.server("scopes."+name, scopes[name], own); ok {
					s.scopes["@"+strings.TrimPrefix(name, "@")] = at
				}
			}
		case "dev", "optional", "peer":
			if odd = !isBool; isBool && !on {
				s.without = append(s.without, key)
			}
		case "production":
			if odd = !isBool; on {
				s.without, s.frozen = append(s.without, "dev"), true
			}
		case "frozenLockfile":
			odd, s.frozen = !isBool, s.frozen || on
		case "exact", "linkWorkspacePackages":
			odd, s.passed[key] = !isBool, value
		case "linker":
			odd, s.passed[key] = value != "hoisted" && value != "isolated", value
		case "hoistPattern", "publicHoistPattern":
			_, texts := install.Strings(key)
			_, isText := value.(string)
			odd, s.passed[key] = !texts && !isText, value
		case "ca", "cafile":
			s.authority(key, value, own)
		case "minimumReleaseAge":
			seconds, isNumber := value.(int64)
			odd, s.window = !isNumber || seconds < 0, int(seconds)
		case "minimumReleaseAgeExcludes":
			var texts bool
			s.exempt, texts = install.Strings(key)
			odd = !texts
		case "ignoreScripts":
			odd, s.scriptsOff = !isBool, on
		case "dryRun", "globalStore":
			odd = !isBool || on
		case "saveTextLockfile":
			odd = !isBool || !on
		case "lockfile":
			table, _ := value.(tomlread.Table)
			for name, value := range table {
				odd = odd || name != "save" || value != true
			}
		case "security":
			if table, _ := value.(tomlread.Table); table["scanner"] != nil {
				s.doubt("a security scanner in bunfig.toml, code that Bun loads before anything is judged")
			} else {
				odd = len(table) > 0
			}
		default:
			odd = !slices.Contains(withoutEffect, key)
		}
		if odd {
			s.doubt("the setting install.%s of bunfig.toml", key)
		}
	}
	return s, nil
}

// server reads a registry: its address, or a table with credentials.
func (s *settings) server(key string, value any, own bool) (at server, ok bool) {
	switch value := value.(type) {
	case string:
		at.url = value
	case tomlread.Table:
		for name, to := range map[string]*string{"url": &at.url, "token": &at.token, "username": &at.username, "password": &at.password} {
			*to = value.Text(name)
		}
	}
	if at.url == "" {
		s.doubt("the setting install.%s of bunfig.toml", key)
		return at, false
	}
	if strings.HasPrefix(at.url, "$") {
		s.doubt("the setting install.%s of bunfig.toml, whose address comes from the environment", key)
		return at, false
	}
	for _, secret := range []string{at.token, at.username, at.password} {
		if found := variable.FindStringSubmatch(secret); found != nil {
			s.carry("install."+key+" of bunfig.toml", found[1], own)
		}
	}
	return at, true
}

// carry notes a variable that a credential comes from. Only the operator's own
// files make one carried.
func (s *settings) carry(where, name string, own bool) {
	switch {
	case !own:
		s.doubt("%s, which takes a credential from the variable %s: only a file of the home directory can have a variable carried (put the credential in ~/.npmrc)", where, name)
	case lane.Steers(name):
		s.doubt("%s, which takes a credential from the variable %s (use another variable name)", where, name)
	default:
		s.carries = append(s.carries, name)
	}
}

// authority is a certificate that Bun trusts for its registries: the
// operator's to say, and never a project's.
func (s *settings) authority(key string, value any, own bool) {
	text, isText := value.(string)
	if !own || !isText || key == "cafile" && !filepath.IsAbs(text) {
		s.doubt("the setting %s, a certificate authority that is no absolute path of the home directory's own file", key)
		return
	}
	s.passed[key] = value
}

var (
	reference  = regexp.MustCompile(`\$\{([^}]*)\}`)
	plainName  = regexp.MustCompile(`\A[A-Za-z_][A-Za-z0-9_]*\z`)
	credential = regexp.MustCompile(`\A//[^=\s]+:(?:_authToken|_auth|_password|username|email)\z`)
)

// readNpmrc reads what Bun takes from an .npmrc. Bun leaves the other settings
// of that file to npm.
func readNpmrc(raw []byte, own bool) settings {
	s := noSettings()
	for line := range strings.Lines(string(raw)) {
		line = strings.TrimSpace(line)
		if line == "" || strings.ContainsRune("#;[", rune(line[0])) {
			continue
		}
		key, value, _ := strings.Cut(line, "=")
		key, value = strings.TrimSpace(key), strings.Trim(strings.TrimSpace(value), `"'`)
		on := value == "" || value == "true"
		odd := false
		switch scope, isScope := strings.CutSuffix(key, ":registry"); {
		case strings.Contains(key, "$"):
			odd = true
		case strings.HasPrefix(key, "//"):
			if !credential.MatchString(key) {
				odd = strings.HasSuffix(key, ":certfile") || strings.HasSuffix(key, ":keyfile")
				break
			}
			for _, found := range reference.FindAllStringSubmatch(value, -1) {
				if name := found[1]; plainName.MatchString(name) {
					s.carry(key+" of .npmrc", name, own)
				} else {
					odd = true
				}
			}
			s.credentials[key] = value
		case key == "registry" || isScope && strings.HasPrefix(scope, "@"):
			if odd = value == "" || strings.Contains(value, "$"); odd {
				break
			}
			if isScope {
				s.scopes[scope] = server{url: value}
			} else {
				s.registry = &server{url: value}
			}
		case key == "omit" || key == "omit[]":
			s.without = append(s.without, strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' })...)
		case key == "ca" || key == "cafile":
			s.authority(key, value, own)
		case key == "save-exact":
			s.passed["exact"] = on
		case key == "link-workspace-packages":
			s.passed["linkWorkspacePackages"] = on
		case key == "node-linker":
			odd, s.passed["linker"] = value != "hoisted" && value != "isolated", value
		case key == "install-strategy":
			odd = value != "hoisted"
		case key == "ignore-scripts":
			s.scriptsOff = on
		case key == "dry-run":
			odd = on
		case strings.HasPrefix(key, "hoist-pattern"), strings.HasPrefix(key, "public-hoist-pattern"):
			odd = true
		}
		if odd {
			s.doubt("the setting %s of .npmrc", key)
		}
	}
	return s
}

// over puts the settings of a nearer file on those of a farther one.
func (near settings) over(far settings) settings {
	all := far
	all.scopes, all.credentials, all.passed = merged(near.scopes, far.scopes), merged(near.credentials, far.credentials), merged(near.passed, far.passed)
	if near.registry != nil {
		all.registry = near.registry
	}
	if near.window >= 0 {
		all.window = near.window
	}
	if near.exempt != nil {
		all.exempt = near.exempt
	}
	all.without = slices.Concat(far.without, near.without)
	all.frozen, all.scriptsOff = near.frozen || far.frozen, near.scriptsOff || far.scriptsOff
	all.carries, all.doubts = slices.Concat(far.carries, near.carries), slices.Concat(far.doubts, near.doubts)
	return all
}

func merged[V any](near, far map[string]V) map[string]V {
	all := map[string]V{}
	for _, m := range []map[string]V{far, near} {
		for key, value := range m {
			all[key] = value
		}
	}
	return all
}

// config is the bunfig.toml the lane gives Bun, with its own release-age window
// when there is one.
func (s settings) config(window int, exempt []string) []byte {
	var out bytes.Buffer
	write := func(key string, value any) { fmt.Fprintf(&out, "%s = %s\n", key, tomlText(value)) }
	out.WriteString("[install]\n")
	for _, key := range sortedKeys(s.passed) {
		write(key, s.passed[key])
	}
	if window > 0 {
		write("minimumReleaseAge", window)
		if len(exempt) > 0 {
			write("minimumReleaseAgeExcludes", exempt)
		}
	}
	write("registry", s.registry.table())
	out.WriteString("[install.scopes]\n")
	for _, scope := range sortedKeys(s.scopes) {
		at := s.scopes[scope]
		write(tomlText(scope), at.table())
	}
	return out.Bytes()
}

// inline is a TOML table on one line.
type inline [][2]string

func (at *server) table() any {
	if at.token+at.username+at.password == "" {
		return at.url
	}
	fields := inline{{"url", at.url}}
	for _, field := range [][2]string{{"token", at.token}, {"username", at.username}, {"password", at.password}} {
		if field[1] != "" {
			fields = append(fields, field)
		}
	}
	return fields
}

// tomlText writes a value. A text, a number, a boolean and a list of them read
// the same in JSON and in TOML.
func tomlText(value any) string {
	if fields, ok := value.(inline); ok {
		var parts []string
		for _, field := range fields {
			parts = append(parts, field[0]+" = "+tomlText(field[1]))
		}
		return "{ " + strings.Join(parts, ", ") + " }"
	}
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	encoder.Encode(value)
	return strings.ReplaceAll(strings.TrimSpace(out.String()), "\x7f", `\u007f`)
}

// npmrc is the .npmrc of the home directory the lane gives Bun: credentials
// alone. A variable stays a reference, so its value is in no file.
func (s settings) npmrc() []byte {
	var out bytes.Buffer
	for _, key := range sortedKeys(s.credentials) {
		fmt.Fprintf(&out, "%s=%s\n", key, s.credentials[key])
	}
	return out.Bytes()
}

// public gives every name of the public registry the one Bun has for it, so
// that a lockfile does not change with the way a file writes it.
func (s *settings) public() {
	if s.registry == nil {
		s.registry = &server{url: publicRegistry}
	}
	if strings.TrimSuffix(s.registry.url, "/") == publicRegistry {
		s.registry.url = publicRegistry
	}
}
