package misegate

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/strictjson"
)

var errSchema = errors.New("unexpected shape")

// member is one member of a JSON object, in document order: the order of
// mise's answer is the order the audits and notices follow.
type member struct {
	key   string
	value json.RawMessage
}

// object reads exactly one JSON object whose members are named once each.
func object(raw []byte) ([]member, error) {
	if err := strictjson.ExactDocument(raw); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errSchema
	}
	var out []member
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, _ := tok.(string)
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
		out = append(out, member{key, value})
	}
	return out, nil
}

// kind is the JSON type of a value by its first byte.
func kind(value json.RawMessage) byte {
	value = bytes.TrimLeft(value, " \t\r\n")
	if len(value) == 0 {
		return 0
	}
	return value[0]
}

// mise runs one query under the context of the command.
func (r *run) mise(args ...string) ([]byte, error) {
	return r.g.Mise(append(append([]string{}, r.ctx...), args...)...)
}

// row is one configured request: `mise ls --current --json`.
type row struct {
	key, requested string
	installed      bool
}

// loadRows reads the configured requests once per command. Every field a
// decision depends on must be present and typed: a missing "installed" read
// as false would make a malformed entry installable and give it a verdict.
func (r *run) loadRows() error {
	if r.rowsRead {
		return nil
	}
	out, err := r.mise("ls", "--current", "--json")
	if err != nil {
		return err
	}
	rows, err := parseRows(out)
	if err != nil {
		return err
	}
	r.rows, r.rowsRead = rows, true
	return nil
}

func parseRows(raw []byte) ([]row, error) {
	tools, err := object(raw)
	if err != nil {
		return nil, err
	}
	var rows []row
	for _, tool := range tools {
		if tool.key == "" {
			return nil, errSchema
		}
		var entries []json.RawMessage
		if kind(tool.value) != '[' || json.Unmarshal(tool.value, &entries) != nil {
			return nil, errSchema
		}
		for _, entry := range entries {
			var fields map[string]json.RawMessage
			if kind(entry) != '{' || json.Unmarshal(entry, &fields) != nil {
				return nil, errSchema
			}
			installed, requested := fields["installed"], fields["requested_version"]
			var r row
			r.key = tool.key
			if kind(installed) != 't' && kind(installed) != 'f' || json.Unmarshal(installed, &r.installed) != nil {
				return nil, errSchema
			}
			if kind(requested) != '"' || json.Unmarshal(requested, &r.requested) != nil {
				return nil, errSchema
			}
			rows = append(rows, r)
		}
	}
	return rows, nil
}

// overlay holds the variables of mise's computed environment that select a
// package source: a project's [env] can set NPM_CONFIG_REGISTRY or
// PIP_INDEX_URL, and the audit must see the sources mise installs under.
type overlay struct {
	names  []string
	values map[string]string
}

// relevantFixed are the source selectors besides npm_config_* and
// CARGO_REGISTRIES_*. npm reads npm_config_* case-insensitively, so that
// prefix is matched without case.
var relevantFixed = words(`PIP_INDEX_URL PIP_EXTRA_INDEX_URL PIP_FIND_LINKS PIP_NO_INDEX PIP_CONFIG_FILE
	UV_INDEX_URL UV_DEFAULT_INDEX UV_INDEX UV_EXTRA_INDEX_URL UV_FIND_LINKS UV_NO_INDEX
	GOPROXY GOPRIVATE GONOSUMDB GONOSUMCHECK GOFLAGS GONOSUMVERIFY
	CARGO_REGISTRY_DEFAULT CARGO_REGISTRIES_CRATES_IO_PROTOCOL CARGO_HOME
	COMPOSER_HOME COMPOSER_AUTH MISE_PIPX_REGISTRY_URL MISE_CARGO_REGISTRY_NAME MISE_GO_PROXY
	BUN_CONFIG_REGISTRY XDG_CONFIG_HOME MISE_NPM_PACKAGE_MANAGER`)

var (
	cargoRegistry = regexp.MustCompile(`\ACARGO_REGISTRIES_[A-Za-z0-9_]+\z`)
	envName       = regexp.MustCompile(`\A[A-Za-z_][A-Za-z0-9_]*\z`)
)

func relevant(name string) bool {
	return len(name) >= 11 && strings.EqualFold(name[:11], "npm_config_") || relevantFixed[name] || cargoRegistry.MatchString(name)
}

// parseOverlay reads `mise env --json`. A relevant variable whose value is
// not a string, whose name is not a variable name (a final newline
// included), or whose value holds a NUL is malformed: the whole answer is,
// so that no default source is audited in its place.
func parseOverlay(raw []byte) (*overlay, error) {
	vars, err := object(raw)
	if err != nil {
		return nil, err
	}
	o := &overlay{values: map[string]string{}}
	for _, v := range vars {
		if !relevant(v.key) {
			continue
		}
		var value string
		if kind(v.value) != '"' || json.Unmarshal(v.value, &value) != nil {
			return nil, errSchema
		}
		if !envName.MatchString(v.key) || strings.ContainsRune(value, 0) {
			return nil, errSchema
		}
		o.names = append(o.names, v.key)
		o.values[v.key] = value
	}
	return o, nil
}

// loadOverlay derives the environment once, when something is audited.
func (r *run) loadOverlay() int {
	if r.overlay != nil {
		return 0
	}
	out, err := r.mise("env", "--json")
	if err == nil {
		r.overlay, err = parseOverlay(out)
	}
	if err != nil {
		return r.infra("cannot derive the mise environment (mise env failed or returned malformed output) — audits would not see project [env] package sources")
	}
	return 0
}

// effective is a variable as the delegate sees it: mise's value over the
// caller's. mise env --json leaves out what it inherits, so both count.
func (r *run) effective(name string) string {
	if r.overlay != nil {
		if value, ok := r.overlay.values[name]; ok {
			return value
		}
	}
	return r.g.Caller().Get(name)
}

// env is the caller's environment with mise's sources over it.
func (r *run) env() *callerenv.Env {
	env := r.g.Caller().Clone()
	if r.overlay != nil {
		for _, name := range r.overlay.names {
			env.Set(name, r.overlay.values[name])
		}
	}
	return env
}

// scriptPolicy is the first overlay variable that sets npm's script policy,
// under any spelling npm accepts.
func (o *overlay) scriptPolicy() string {
	if o == nil {
		return ""
	}
	for _, name := range o.names {
		switch strings.ReplaceAll(strings.ToLower(name), "-", "_") {
		case "npm_config_ignore_scripts", "npm_config_allow_scripts", "npm_config_strict_allow_scripts", "npm_config_dangerously_allow_all_scripts":
			return name
		}
	}
	return ""
}

// optionOffender reads the configured options of one key (`mise tool
// --json`): `mise ls` does not show them, and an option such as npm_args
// changes the source. A missing tool_options is malformed, not "none".
func (r *run) optionOffender(key string) (string, error) {
	out, err := r.mise("tool", "--json", "--", key)
	if err != nil {
		return "", err
	}
	members, err := object(out)
	if err != nil {
		return "", err
	}
	for _, m := range members {
		if m.key != "tool_options" {
			continue
		}
		if kind(m.value) != '{' {
			return "", errSchema
		}
		options, err := object(m.value)
		if err != nil {
			return "", err
		}
		for _, o := range options {
			if neutral[o.key] || empty(o.value) {
				continue
			}
			return o.key, nil
		}
		return "", nil
	}
	return "", errSchema
}

// empty is true for null and an empty object, array or string: an option
// that is not set.
func empty(value json.RawMessage) bool {
	var v any
	if json.Unmarshal(value, &v) != nil {
		return false
	}
	switch v := v.(type) {
	case nil:
		return true
	case string:
		return v == ""
	case []any:
		return len(v) == 0
	case map[string]any:
		return len(v) == 0
	}
	return false
}

// resolveBare is the backend mise uses for a name without one: `mise
// registry` prints core:node for a runtime, npm:prettier for a registry
// shorthand, and follows MISE_BACKENDS_* overrides and the project's
// disable_backends, so it is asked under the command's context. The first
// backend listed is mise's default pick.
//
// A plugin replaces the registry for the name it has, and the registry does
// not know a name that only a plugin serves. For both, mise says what serves
// the tool.
func (r *run) resolveBare(name string) (string, bool) {
	full, known := r.bare[name]
	if !known {
		if !r.servedByPlugin(name) {
			full, known = r.registry(name)
		}
		if !known {
			full = r.backend(name)
		}
		if r.bare == nil {
			r.bare = map[string]string{}
		}
		r.bare[name] = full
	}
	return full, full != ""
}

// servedByPlugin is true when a plugin of that name is installed or in the
// configuration. An answer that cannot be read is refused where the plugins
// are gated.
func (r *run) servedByPlugin(name string) bool {
	if has, err := r.hasPlugin(name); err == nil && has {
		return true
	}
	plugins, _ := r.declared("plugins")
	return slices.ContainsFunc(plugins, func(p plugin) bool { return pluginName(p.name) == name })
}

// backend is what mise says serves a tool, "" when it does not say.
func (r *run) backend(name string) string {
	out, err := r.mise("tool", "--json", "--", name)
	if err != nil {
		return ""
	}
	members, err := object(out)
	if err != nil {
		return ""
	}
	full := ""
	for _, m := range members {
		if m.key == "backend" && json.Unmarshal(m.value, &full) != nil {
			return ""
		}
	}
	if !strings.Contains(full, ":") {
		return ""
	}
	return full
}

func (r *run) registry(name string) (string, bool) {
	out, err := r.mise("registry", "--", name)
	if err != nil {
		return "", false
	}
	first := string(out)
	if at := strings.IndexAny(first, " \t\n\v\f\r"); at >= 0 {
		first = first[:at]
	}
	if first == "" || !strings.Contains(first, ":") {
		return "", false
	}
	return first, true
}

// setting is `mise settings get <name>`. The answer is one line: a value
// that holds another line is not a value.
func (r *run) setting(name string) (string, error) {
	out, err := r.mise("settings", "get", name)
	if err != nil {
		return "", err
	}
	value := strings.TrimRight(string(out), "\n")
	if strings.Contains(value, "\n") {
		return "", errSchema
	}
	return value, nil
}

// autoInstall is false only when mise says the setting is false: an
// unreadable or unset one means mise may install.
func (r *run) autoInstall(name string) bool {
	value, err := r.setting(name)
	return err != nil || value != "false"
}
