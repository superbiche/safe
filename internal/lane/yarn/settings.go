package yarn

import (
	"bytes"
	"encoding/json"
	"maps"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/yamlsubset"
)

// The project's .yarnrc.yml comes from whoever wrote the project, and Yarn
// loads code, replaces its own cache and picks its registries by it. The lane
// never gives Yarn that file. It reads it once, keeps the settings that say
// what the project installs, and writes them in a file of its own:
//
//   - kept settings are part of the plan (a registry, a linker, a hoisting
//     limit, a package extension);
//   - owned ones are the lane's to decide (scripts, the cache, checksums), or
//     change nothing of what is resolved and installed;
//   - every other one puts the project outside the lane, a setting that safe
//     does not know included.
//
// The operator's own file, in the home directory, is taken as it is, but for
// what loads code.

var kept = words(`nodeLinker nmHoistingLimits nmSelfReferences packageExtensions supportedArchitectures compressionLevel
	defaultProtocol defaultLanguageName defaultSemverRangePrefix enableTransparentWorkspaces preferReuse tsEnableAutoTypes catalog catalogs
	npmRegistryServer npmScopes npmRegistries npmAlwaysAuth npmAuthToken npmAuthIdent npmMinimalAgeGate npmPreapprovedPackages
	enableImmutableInstalls`)

var owned = words(`enableScripts enableConstraintsChecks constraintsPath enableTelemetry telemetryInterval telemetryUserId lastUpdateCheck
	enableProgressBars progressBarStyle enableColors enableHyperlinks enableTips enableMessageNames enableTimers enableInlineBuilds
	enableInlineHunks preferAggregateCacheInfo preferInteractive preferTruncatedLines logFilters
	cacheFolder globalFolder enableGlobalCache enableMirror enableCacheClean enableImmutableCache cacheMigrationMode checksumBehavior
	installStatePath virtualFolder deferredVersionFolder preferDeferredVersions immutablePatterns enableHardenedMode enableStrictSettings
	nmMode winLinkType patchFolder minizip approvedGitRepositories cloneConcurrency networkConcurrency httpRetry httpTimeout
	taskPoolConcurrency taskPoolMode workerPoolConcurrency workerPoolMode pnpmInstallConcurrency
	pnpMode pnpFallbackMode pnpIgnorePatterns pnpEnableEsmLoader pnpEnableInlining pnpShebang pnpUnpluggedFolder pnpDataPath pnpZipBackend
	pnpmStoreFolder changesetBaseRefs changesetIgnorePatterns initScope initFields initEditorConfig
	npmAuditRegistry npmAuditExcludePackages npmAuditIgnoreAdvisories npmPublishAccess npmPublishRegistry npmPublishProvenance`)

func words(text string) []string { return strings.Fields(text) }

// settings is what the lane took from one .yarnrc.yml.
type settings struct {
	// doc is what Yarn reads in the file's place: texts, lists and maps.
	doc map[string]any
	// keys are all the settings the file has.
	keys []string
	// release is the Yarn the file selects, by yarnPath, as it is written.
	release string
	plugins []plugin
	// outside are the reasons for which the lane cannot judge by this file.
	outside []string
	// carries are the variables the operator's own file takes a value from.
	carries []string
	// scripts is the file's enableScripts. The lane imposes its own value, and
	// says with this one what Yarn does afterwards.
	scripts string
}

type plugin struct{ path, spec string }

// inert are the plugins of Yarn's own that change nothing of what Yarn resolves
// or installs, or that Yarn 4 has built in: the lane leaves them out. The code
// of a plugin is the project's, and none of it runs before the judgement.
var inert = words(`constraints exec interactive-tools stage typescript version workspace-tools`)

func (p plugin) name() string {
	name, _ := strings.CutPrefix(p.spec, "@yarnpkg/plugin-")
	if name == p.spec {
		return ""
	}
	return name
}

// projectSettings reads the project's file. lookup is the caller's environment:
// a project never takes a value from it.
func projectSettings(raw []byte, lookup func(string) (string, bool)) (settings, error) {
	doc, err := oneDocument(raw)
	if err != nil {
		return settings{}, err
	}
	s := settings{doc: map[string]any{}, keys: doc.Keys}
	for _, key := range doc.Keys {
		value := doc.Get(key)
		if key == "enableScripts" {
			s.scripts = value.String()
		}
		switch {
		case slices.Contains(owned, key):
		case slices.Contains(kept, key):
			expanded, why := expand(value, lookup)
			if why != "" {
				s.outside = append(s.outside, "the project's setting "+key+", which "+why)
				continue
			}
			s.doc[key] = expanded
		case key == "yarnPath":
			if s.release = value.String(); s.release == "" || strings.Contains(s.release, "$") {
				s.outside = append(s.outside, "a yarnPath that is not a plain path")
			}
		case key == "plugins":
			s.readPlugins(value)
		default:
			s.outside = append(s.outside, "the project's setting "+key)
		}
	}
	return s, nil
}

func (s *settings) readPlugins(value *yamlsubset.Node) {
	for _, item := range value.Items {
		found := plugin{path: item.String()}
		if item.Kind == yamlsubset.Map {
			found = plugin{path: item.Get("path").String(), spec: item.Get("spec").String()}
		}
		s.plugins = append(s.plugins, found)
		if !slices.Contains(inert, found.name()) {
			s.outside = append(s.outside, "a plugin that can change what Yarn resolves or installs ("+path.Base(found.path)+")")
		}
	}
	if value.Kind != yamlsubset.List {
		s.outside = append(s.outside, "a list of plugins safe does not read")
	}
}

// expand turns a value into what the lane writes, with every reference
// replaced. The first reason it cannot be wins.
func expand(value *yamlsubset.Node, lookup func(string) (string, bool)) (any, string) {
	switch value.Kind {
	case yamlsubset.Scalar:
		return literal(value.Text, lookup)
	case yamlsubset.Map:
		fields := map[string]any{}
		for _, key := range value.Keys {
			field, why := expand(value.Get(key), lookup)
			if why != "" {
				return nil, why
			}
			fields[key] = field
		}
		return fields, ""
	case yamlsubset.List:
		items := []any{}
		for _, item := range value.Items {
			one, why := expand(item, lookup)
			if why != "" {
				return nil, why
			}
			items = append(items, one)
		}
		return items, ""
	}
	// Yarn gives an empty value a meaning of its own for each setting.
	return nil, "has a key without a value"
}

// file is a settings file as Yarn reads it: JSON is YAML too.
func (s settings) file() []byte {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	encoder.Encode(s.doc)
	return out.Bytes()
}

// reference is ${NAME}, ${NAME-text} or ${NAME:-text}.
var reference = regexp.MustCompile(`\$\{([A-Za-z0-9_]+)(?:(:?-)([^{}$\\]*))?\}`)

// literal replaces the references of a project's text by their own defaults. A
// variable the caller has set would decide in place of the project's files, and
// one that is not set and has no default stops Yarn.
func literal(text string, lookup func(string) (string, bool)) (value, why string) {
	value = reference.ReplaceAllStringFunc(text, func(found string) string {
		parts := reference.FindStringSubmatch(found)
		if set, there := lookup(parts[1]); parts[2] == "" || there && (set != "" || parts[2] == "-") {
			why = "takes its value from the environment variable " + parts[1]
		}
		return parts[3]
	})
	if why == "" && strings.Contains(value, "${") {
		why = "takes its value from the environment in a form safe does not read"
	}
	if why != "" {
		return "", why
	}
	return value, ""
}

// steering are the names of variables that change what a program does. The
// operator's file cannot have their values carried.
var (
	steeringName = words(`PWD OLDPWD PATH HOME USER LOGNAME TMPDIR TMP TEMP SHELL IFS ENV SHELLOPTS CDPATH GLOBIGNORE FUNCNEST EXECIGNORE
		POSIXLY_CORRECT SHLVL _ ZDOTDIR FPATH GLIBC_TUNABLES GCONV_PATH LIBPATH SHLIB_PATH NODE NODEBUG INIT_CWD PROJECT_CWD PREFIX DESTDIR
		PROXY LANG LANGUAGE TZ TZDIR COMSPEC SYSTEMROOT EDITOR VISUAL TERM NO_COLOR FORCE_COLOR GODEBUG GOROOT CI CONTINUOUS_INTEGRATION
		BUILD_NUMBER RUN_ID CLAUDECODE OPENCODE`)
	steeringForm = regexp.MustCompile(`\A(?:(?:BASH|ZSH_|KSH_|LD_|DYLD_|MALLOC_|NODE_|UV_|V8_|OPENSSL_|SSL_|CURL_|GIT_|SSH_|NPM_|YARN_|BERRY_|SAFE_|MISE_|ASDF_|COREPACK_|NVM_|VOLTA_|FNM_|NODENV_|LC_|CI_|CODEX_|GITHUB_).*|.*_(?:PROXY|CI))\z`)
)

func steers(name string) bool {
	switch name {
	case "NPM_TOKEN", "NODE_AUTH_TOKEN", "YARN_AUTH_TOKEN", "GITHUB_TOKEN":
		return false
	}
	upper := strings.ToUpper(name)
	return slices.Contains(steeringName, upper) || steeringForm.MatchString(upper)
}

// secret are the settings whose value may come from the environment: a
// credential, or how Yarn reaches a registry. The value of any other one can
// end up in a lockfile.
var secret = regexp.MustCompile(`\A(?:npmAuthToken|npmAuthIdent|https?Proxy|\w+FilePath)\z`)

// homeSettings reads the operator's own file. Its references stay as they are:
// Yarn replaces them itself, so that a value is in Yarn's environment only and
// in no file.
func homeSettings(raw []byte, home string, lookup func(string) (string, bool)) (settings, error) {
	doc, err := oneDocument(raw)
	if err != nil {
		return settings{}, err
	}
	s := settings{doc: map[string]any{}, keys: doc.Keys}
	for _, key := range doc.Keys {
		value := doc.Get(key)
		switch key {
		case "yarnPath":
			if s.release = value.String(); s.release != "" && !filepath.IsAbs(s.release) {
				s.release = filepath.Join(home, s.release)
			}
			continue
		case "plugins":
			if !value.Empty() {
				s.outside = append(s.outside, "a plugin in the .yarnrc.yml of the home directory")
			}
			continue
		}
		if key == "enableScripts" {
			s.scripts = value.String()
		}
		if slices.Contains(owned, key) {
			continue
		}
		s.doc[key] = s.own(key, value, home, lookup)
	}
	slices.Sort(s.carries)
	s.carries = slices.Compact(s.carries)
	return s, nil
}

// own takes one setting of the operator. A certificate file gets its whole
// path: the lane's copy of the file stands in another directory.
func (s *settings) own(key string, value *yamlsubset.Node, home string, lookup func(string) (string, bool)) any {
	const file = "the .yarnrc.yml of the home directory, whose setting "
	switch {
	case value.Kind == yamlsubset.Map:
		fields := map[string]any{}
		for _, name := range value.Keys {
			fields[name] = s.own(name, value.Get(name), home, lookup)
		}
		return fields
	case !secret.MatchString(key):
		expanded, why := expand(value, lookup)
		if why != "" {
			s.outside = append(s.outside, file+key+" "+why)
		}
		return expanded
	}
	text := value.String()
	for _, found := range reference.FindAllStringSubmatch(text, -1) {
		if steers(found[1]) {
			s.outside = append(s.outside, file+key+" takes its value from the variable "+found[1]+" (use another variable name)")
		} else {
			s.carries = append(s.carries, found[1])
		}
	}
	if strings.Contains(reference.ReplaceAllString(text, ""), "${") {
		s.outside = append(s.outside, file+key+" takes its value from the environment in a form safe does not read")
	}
	if strings.HasSuffix(key, "FilePath") && text != "" && !filepath.IsAbs(text) && !strings.HasPrefix(text, "$") {
		return filepath.Join(home, strings.TrimPrefix(text, "~/"))
	}
	return text
}

// --- several files ------------------------------------------------------------------

// publicServer is the public registry. Yarn's own default is another name for
// it, and the lane has one name for one registry.
const publicServer = "https://registry.npmjs.org"

func server(text string) string {
	switch strings.TrimSuffix(text, "/") {
	case "", publicServer, "https://registry.yarnpkg.com":
		return publicServer
	}
	return text
}

// shared are the settings that say where packages come from and who asks for
// them. Two files can each hold a part of one registry's.
var shared = []string{"npmScopes", "npmRegistries"}

// over is the operator's file with the registries of the project's: a setting
// of the project comes first. Yarn versions do not agree on how two files that
// name one scope go together, so one file has them all.
func (home settings) over(project settings) settings {
	merged := settings{doc: maps.Clone(home.doc)}
	if merged.doc == nil {
		merged.doc = map[string]any{}
	}
	for _, key := range shared {
		if list := merge(project.doc[key], home.doc[key]); len(list) > 0 {
			merged.doc[key] = list
		}
	}
	scopes, _ := merged.doc["npmScopes"].(map[string]any)
	for _, fields := range scopes {
		if fields, ok := fields.(map[string]any); ok && fields["npmRegistryServer"] != nil {
			text, _ := fields["npmRegistryServer"].(string)
			fields["npmRegistryServer"] = server(text)
		}
	}
	text, _ := project.doc["npmRegistryServer"].(string)
	if text == "" {
		text, _ = home.doc["npmRegistryServer"].(string)
	}
	merged.doc["npmRegistryServer"] = server(text)
	return merged
}

func merge(near, far any) map[string]any {
	out := map[string]any{}
	for _, from := range []any{far, near} {
		list, _ := from.(map[string]any)
		for name, value := range list {
			fields, ok := value.(map[string]any)
			if !ok {
				out[name] = value
				continue
			}
			into, _ := out[name].(map[string]any)
			if into = maps.Clone(into); into == nil {
				into = map[string]any{}
			}
			maps.Copy(into, fields)
			out[name] = into
		}
	}
	return out
}

// alone is the project's file without what over put in the operator's.
func (project settings) alone() settings {
	rest := settings{doc: map[string]any{}}
	maps.Copy(rest.doc, project.doc)
	for _, key := range append([]string{"npmRegistryServer"}, shared...) {
		delete(rest.doc, key)
	}
	return rest
}

// scopes are the registries of the scopes that have one, by "@scope".
func (s settings) scopes() map[string]string {
	found := map[string]string{}
	list, _ := s.doc["npmScopes"].(map[string]any)
	for name, fields := range list {
		fields, _ := fields.(map[string]any)
		if text, _ := fields["npmRegistryServer"].(string); text != "" {
			found["@"+strings.TrimPrefix(name, "@")] = text
		}
	}
	return found
}

// differs is a scope for which two files name two registries.
func (s settings) differs(other settings) string {
	ours, theirs := s.scopes(), other.scopes()
	for _, scope := range slices.Sorted(maps.Keys(ours)) {
		if theirs[scope] != "" && server(theirs[scope]) != server(ours[scope]) {
			return scope
		}
	}
	return ""
}

// under adds the settings of a file further up: the nearer file comes first.
// what says why the lane cannot judge by the two.
func (s *settings) under(far settings) (what string) {
	if len(far.outside) > 0 {
		return far.outside[0]
	}
	if far.release != "" && s.release == "" {
		return "a yarnPath"
	}
	if s.doc == nil {
		s.doc = map[string]any{}
	}
	for key, value := range far.doc {
		_, isMap := value.(map[string]any)
		switch {
		case slices.Contains(shared, key):
			s.doc[key] = merge(s.doc[key], value)
		case s.doc[key] == nil:
			s.doc[key] = value
		case isMap:
			return "a setting (" + key + ") that the project's own file has as well"
		}
	}
	s.keys = slices.Concat(s.keys, far.keys)
	if s.scripts == "" {
		s.scripts = far.scripts
	}
	return ""
}
