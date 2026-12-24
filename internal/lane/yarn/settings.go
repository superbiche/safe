package yarn

import (
	"bytes"
	"encoding/json"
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
	// release is the Yarn the file selects, by yarnPath, as it is written.
	release string
	plugins []plugin
	// outside are the reasons for which the lane cannot judge by this file.
	outside []string
	// carries are the variables the operator's own file takes a value from.
	carries []string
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
	s := settings{doc: map[string]any{}}
	for _, key := range doc.Keys {
		value := doc.Get(key)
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
	s := settings{doc: map[string]any{}}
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
