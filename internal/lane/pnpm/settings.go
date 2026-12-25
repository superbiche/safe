package pnpm

import (
	"encoding/json"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/strictjson"
	"github.com/superbiche/safe/internal/yamlsubset"
)

// known are the settings of pnpm-workspace.yaml that the lane follows, or that
// say nothing about what is installed. Any other one, a setting pnpm adds
// tomorrow included, keeps the lane from judging the project.
var known = []string{
	"packages", "catalog", "catalogs", "overrides", "packageExtensions", "peerDependencyRules", "allowedDeprecatedVersions", "ignoredOptionalDependencies",
	"patchedDependencies", "allowUnusedPatches", "allowNonAppliedPatches", "supportedArchitectures",
	"minimumReleaseAge", "minimumReleaseAgeExclude", "minimumReleaseAgeStrict", "minimumReleaseAgeIgnoreMissingTime", "trustPolicy", "trustPolicyExclude", "trustPolicyIgnoreAfter",
	"allowBuilds", "onlyBuiltDependencies", "neverBuiltDependencies", "ignoredBuiltDependencies", "strictDepBuilds", "ignoreScripts", "sideEffectsCache", "sideEffectsCacheReadonly",
	"verifyDepsBeforeRun", "pmOnFail", "managePackageManagerVersions", "packageManagerStrict", "packageManagerStrictVersion", "engineStrict", "runtimeOnFail",
	"hoist", "hoistPattern", "publicHoistPattern", "shamefullyHoist", "hoistWorkspacePackages", "nodeLinker", "virtualStoreDirMaxLength", "symlink", "extendNodePath", "preferSymlinkedExecutables",
	"autoInstallPeers", "strictPeerDependencies", "dedupePeerDependents", "dedupeDirectDeps", "dedupePeers", "dedupeInjectedDeps", "resolvePeersFromWorkspaceRoot", "peersSuffixMaxLength", "autoDedupe",
	"linkWorkspacePackages", "preferWorkspacePackages", "saveWorkspaceProtocol", "includeWorkspaceRoot", "ignoreWorkspaceCycles", "disallowWorkspaceCycles", "ignoreWorkspaceRootCheck", "sharedWorkspaceLockfile",
	"saveExact", "savePrefix", "resolutionMode", "catalogMode", "cleanupUnusedCatalogs", "registrySupportsTimeField", "excludeLinksFromLockfile", "blockExoticSubdeps", "preferFrozenLockfile",
	"enableGlobalVirtualStore", "injectWorkspacePackages", "syncInjectedDepsAfterScripts", "lockfile",
	"auditConfig", "auditLevel", "updateConfig", "tag", "gitChecks", "publishBranch", "access", "provenance", "embedReadme", "deployAllFiles", "forceLegacyDeploy", "requiredScripts",
	"enablePrePostScripts", "scriptShell", "shellEmulator", "nodeOptions", "color", "loglevel", "reporter", "updateNotifier", "recursiveInstall", "npmPath", "unsafePerm",
	"networkConcurrency", "childConcurrency", "workspaceConcurrency", "fetchRetries", "fetchRetryFactor", "fetchRetryMintimeout", "fetchRetryMaxtimeout", "fetchTimeout", "registries",
	"storeDir", "cacheDir", "stateDir", "packageImportMethod", "verifyStoreIntegrity", "strictStorePkgContentCheck", "useStderr", "optimisticRepeatInstall", "dangerouslyAllowAllBuilds",
	// Since pnpm 12. An agent skill is a link pnpm makes outside node_modules,
	// so an approved one is in doubt below; tasks and pipelines are for run.
	"permissions", "skills", "tasks", "pipelines", "catalogPrune", "trustLockfile", "trustPolicyExcludePrune", "warnUnusedOverrides", "strictSsl", "localAddress",
}

// personal are settings of the user's files and of the environment that have
// no place in pnpm-workspace.yaml: how to reach a registry, how pnpm answers,
// and where global packages are.
var personal = []string{
	"registry", "ca", "cafile", "cert", "key", "proxy", "httpProxy", "httpsProxy", "noProxy", "maxSockets", "networkConcurrency", "userAgent", "preferOffline", "preferOnline",
	"json", "ci", "yes", "globalBinDir", "globalDir", "globalPackagesConfig", "initAuthorName", "initAuthorEmail", "initAuthorUrl", "initLicense", "initVersion", "initType", "initPackageManager",
	"savePeer", "pager", "editor", "browser", "otp", "scope", "dlxCacheMaxAge", "modulesCacheMaxAge", "virtualStoreCacheMaxAge", "agent", "logLevel", "prefix",
}

// values are the settings the lane follows for these values alone.
var values = map[string][]string{
	"nodeLinker": {"isolated", "hoisted"}, "enableGlobalVirtualStore": {"false"}, "injectWorkspacePackages": {"false"}, "sharedWorkspaceLockfile": {"true"},
	"lockfile": {"true"}, "blockExoticSubdeps": {"true"}, "symlink": {"true"}, "runtimeOnFail": {"ignore", "warn", "error"}, "strictSsl": {"true"},
}

// placing reports whether a setting says only where packages are put down, or
// which of the lockfile's. With one the lane judges, and pnpm itself installs.
func placing(key string) bool {
	return slices.Contains([]string{"virtualStoreDir", "modulesDir", "globalVirtualStoreDir", "virtualStoreType", "frozenStore", "offline", "cpu", "os", "libc"}, key)
}

// layouts are the values of a setting that choose a layout of the tree the
// lane does not check: the same, then.
var layouts = map[string]string{"nodeLinker": "pnp", "enableGlobalVirtualStore": "true", "symlink": "false"}

// isTokenHelper reports whether a setting key names a credential helper
// program, in any spelling or case.
func isTokenHelper(key string) bool {
	norm := strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(key))
	return strings.Contains(norm, "tokenhelper")
}

// registrySetting reports whether a //host/:<field> key is a non-executing
// registry setting the lane follows on the command line or in the environment.
func registrySetting(key string) bool {
	if !strings.HasPrefix(key, "//") {
		return false
	}
	at := strings.LastIndexByte(key, ':')
	if at < 0 {
		return false
	}
	switch strings.ToLower(key[at+1:]) {
	case "_authtoken", "_auth", "_password", "username", "email", "always-auth", "alwaysauth", "always_auth", "certfile", "keyfile", "cafile":
		return true
	}
	return false
}

// follows reports whether the lane knows a setting in effect, from wherever.
func follows(key string) bool {
	return slices.Contains(known, key) || slices.Contains(personal, key) ||
		registrySetting(key) || strings.HasPrefix(key, "@") && strings.HasSuffix(key, ":registry")
}

// camel is the name in a file of a setting of the environment.
func camel(name string) string {
	first, rest, _ := strings.Cut(name, "_")
	for word := range strings.SplitSeq(rest, "_") {
		if word != "" {
			first += strings.ToUpper(word[:1]) + word[1:]
		}
	}
	return first
}

// workspaceFile is what the lane reads of pnpm-workspace.yaml.
type workspaceFile struct {
	patterns []string
	patches  []string
	// specs are the dependencies it names, by where they are.
	specs []spec
	// allowed are the packages whose scripts pnpm may run.
	allowed []string
	// foreign: supportedArchitectures asks for other machines' packages.
	foreign bool
	// scriptsOff: pnpm-workspace.yaml sets ignoreScripts: true.
	scriptsOff bool
	// placed are the settings that leave the installation to pnpm.
	placed []string
	// doubts are what keeps the lane from judging the project.
	doubts []string
}

// spec is a dependency as a file writes it.
type spec struct{ where, name, value string }

func readWorkspace(raw []byte) (w workspaceFile, err error) {
	documents, err := yamlsubset.Parse(raw)
	if err != nil {
		return w, err
	}
	doubt := func(text string) { w.doubts = append(w.doubts, text) }
	if len(documents) > 1 {
		doubt("a pnpm-workspace.yaml of several documents")
	}
	if len(documents) == 0 || documents[0].Empty() {
		return w, nil
	}
	doc := documents[0]
	if doc.Kind != yamlsubset.Map {
		doubt("a pnpm-workspace.yaml that is not a map")
		return w, nil
	}
	for _, key := range doc.Keys {
		value := doc.Get(key)
		allowed, limited := values[key]
		switch {
		case placing(key) && !value.Empty():
			w.placed = append(w.placed, "the setting "+key+" of pnpm-workspace.yaml")
		case placing(key):
		case layouts[key] != "" && layouts[key] == value.String():
			w.placed = append(w.placed, "the setting "+key+": "+value.String()+" of pnpm-workspace.yaml")
		case !slices.Contains(known, key):
			doubt("the setting " + key + " of pnpm-workspace.yaml")
		case limited && !value.Empty() && !slices.Contains(allowed, value.String()):
			doubt("the setting " + key + ": " + value.String() + " of pnpm-workspace.yaml")
		}
	}
	texts := func(key string) []string {
		list, ok := doc.Get(key).Strings()
		if !ok && !doc.Get(key).Empty() {
			doubt("the setting " + key + " of pnpm-workspace.yaml, which is not a list of texts")
		}
		return list
	}
	w.patterns = texts("packages")
	dependencies := func(where string, n *yamlsubset.Node) {
		if n.Empty() {
			return
		}
		if n.Kind != yamlsubset.Map {
			doubt("a " + where + " of pnpm-workspace.yaml that is not a map")
			return
		}
		for _, name := range n.Keys {
			value := n.Get(name)
			if value.Kind != yamlsubset.Scalar {
				doubt("a " + where + " of pnpm-workspace.yaml that is not a map of texts")
				return
			}
			w.specs = append(w.specs, spec{where, name, value.String()})
		}
	}
	// pnpm 12 also takes a list with its options beside it.
	grouped := func(key, list string) *yamlsubset.Node {
		n := doc.Get(key)
		if inner := n.Get(list); inner != nil && inner.Kind == yamlsubset.Map {
			return inner
		}
		return n
	}
	dependencies("catalog", grouped("catalog", "entries"))
	if catalogs := doc.Get("catalogs"); !catalogs.Empty() {
		for _, name := range catalogs.Keys {
			dependencies("catalog", catalogs.Get(name))
		}
	}
	if overrides := grouped("overrides", "rules"); !overrides.Empty() {
		for _, selector := range overrides.Keys {
			if overrides.Get(selector).Kind != yamlsubset.Scalar {
				doubt("the override " + selector + " of pnpm-workspace.yaml, which is not a text")
				continue
			}
			// "a>b@1" overrides b.
			name := selector[strings.LastIndexByte(selector, '>')+1:]
			if cut, _, ok := cutKey(name); ok {
				name = cut
			}
			w.specs = append(w.specs, spec{"override", name, overrides.Get(selector).String()})
		}
	}
	if extensions := doc.Get("packageExtensions"); !extensions.Empty() {
		for _, selector := range extensions.Keys {
			for _, field := range []string{"dependencies", "optionalDependencies", "peerDependencies"} {
				dependencies("package extension", extensions.Get(selector, field))
			}
		}
	}
	if patches := doc.Get("patchedDependencies"); !patches.Empty() {
		for _, name := range patches.Keys {
			patch := patches.Get(name)
			if name == "unused" && slices.Contains([]string{"error", "warn", "ignore"}, patch.String()) {
				continue
			}
			if patch.Kind == yamlsubset.Map {
				patch = patch.Get("path")
			}
			file := patch.String()
			if file == "" || path.IsAbs(file) || !insideProject(file) {
				doubt("a patch that is no file of the project")
				continue
			}
			w.patches = append(w.patches, path.Clean(file))
		}
	}
	if builds := doc.Get("allowBuilds"); !builds.Empty() {
		for _, name := range builds.Keys {
			if yes, _ := builds.Get(name).Bool(); yes {
				w.allowed = append(w.allowed, name)
			}
		}
	}
	permissions := grouped("permissions", "rules")
	if !permissions.Empty() {
		for _, name := range permissions.Keys {
			rule := permissions.Get(name)
			if yes, _ := rule.Get("build").Bool(); yes {
				w.allowed = append(w.allowed, name)
			}
			if skills := rule.Get("skills"); !skills.Empty() && skills.String() != "false" {
				doubt("the agent skills of " + name + ", which pnpm links outside node_modules")
			}
		}
	}
	if dirs, ok := doc.Get("skills", "dirs").Strings(); doc.Get("skills") != nil && (!ok || len(dirs) > 0 || len(doc.Get("skills").Keys) > 1) {
		doubt("agent skills in pnpm-workspace.yaml")
	}
	if registries := doc.Get("registries"); !registries.Empty() {
		for _, key := range registries.Keys {
			if registries.Get(key).Kind != yamlsubset.Scalar || key != "default" && key[0] != '@' {
				doubt("the registry " + key + " of pnpm-workspace.yaml")
			}
		}
		if normal := registries.Get("default").String(); normal != "" && strings.TrimSuffix(normal, "/") != strings.TrimSuffix(projectlane.CanonicalRegistry, "/") {
			doubt("a default registry of its own in pnpm-workspace.yaml")
		}
	}
	w.foreign = !doc.Get("supportedArchitectures").Empty()
	w.scriptsOff, _ = doc.Get("ignoreScripts").Bool()
	return w, nil
}

// configKeepsScriptsOff reports whether a pnpm config.yaml keeps scripts off.
func configKeepsScriptsOff(raw []byte) bool {
	docs, err := yamlsubset.Parse(raw)
	if err != nil || len(docs) == 0 {
		return false
	}
	for _, key := range []string{"ignoreScripts", "ignore-scripts"} {
		if yes, _ := docs[0].Get(key).Bool(); yes {
			return true
		}
	}
	return false
}

func insideProject(file string) bool {
	clean := path.Clean(file)
	return clean != ".." && !strings.HasPrefix(clean, "../")
}

// manifest is what the lane reads of a package.json.
type manifest struct {
	specs  []spec
	bins   []string
	doubts []string
	// manager and pin are the package manager it names, and its version.
	manager, pin string
}

func readManifest(raw []byte) (m manifest, err error) {
	if err := strictjson.RejectRepeatedMembersBy(raw, func(name string) string { return name }); err != nil {
		return m, err
	}
	var doc struct {
		Name           string                     `json:"name"`
		Bin            json.RawMessage            `json:"bin"`
		Meta           map[string]json.RawMessage `json:"dependenciesMeta"`
		PackageManager string                     `json:"packageManager"`
		DevEngines     struct {
			PackageManager struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"packageManager"`
		} `json:"devEngines"`
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return m, err
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return m, err
	}
	for _, field := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "resolutions"} {
		if fields[field] == nil {
			continue
		}
		var specs map[string]string
		if err := json.Unmarshal(fields[field], &specs); err != nil {
			return m, err
		}
		for name, value := range specs {
			if field == "resolutions" {
				name = path.Base(name)
			}
			m.specs = append(m.specs, spec{field, name, value})
		}
	}
	slices.SortFunc(m.specs, func(a, b spec) int { return strings.Compare(a.where+"\x00"+a.name, b.where+"\x00"+b.name) })
	for _, meta := range doc.Meta {
		var one struct {
			Injected bool `json:"injected"`
			Tool     bool `json:"tool"`
		}
		json.Unmarshal(meta, &one)
		if one.Injected {
			m.doubts = append(m.doubts, "an injected workspace dependency")
		}
		if one.Tool {
			m.doubts = append(m.doubts, "a dependency installed as a tool, in pnpm's global store")
		}
	}
	for _, engines := range []json.RawMessage{fields["devEngines"], fields["engines"]} {
		var one struct {
			Runtime json.RawMessage `json:"runtime"`
		}
		if json.Unmarshal(engines, &one); regexp.MustCompile(`"onFail"\s*:\s*"download"`).Match(one.Runtime) {
			m.doubts = append(m.doubts, "a runtime that pnpm installs")
		}
	}
	m.manager, m.pin, _ = strings.Cut(doc.PackageManager, "@")
	m.pin, _, _ = strings.Cut(m.pin, "+")
	if m.manager == "" {
		m.manager, m.pin = doc.DevEngines.PackageManager.Name, doc.DevEngines.PackageManager.Version
	}
	var one string
	var many map[string]string
	if json.Unmarshal(doc.Bin, &one) == nil && one != "" {
		m.bins = []string{one}
	} else if json.Unmarshal(doc.Bin, &many) == nil {
		for _, file := range many {
			m.bins = append(m.bins, file)
		}
		slices.Sort(m.bins)
	}
	return m, nil
}

// registry reports which registry packages a spec can bring. ok is false for a
// source that is no registry package or workspace: a git repository, an
// archive, a directory.
func (s spec) registry() (names []string, ok bool) {
	value := strings.TrimSpace(s.value)
	switch {
	case strings.HasPrefix(value, "workspace:"):
		return nil, true
	case s.where == "override" && (value == "-" || strings.HasPrefix(value, "$")):
		return []string{s.name}, true
	case strings.HasPrefix(value, "catalog:"):
		return []string{s.name}, true
	}
	switch class := projectlane.ClassifySpec(value); {
	case class == projectlane.ClassAlias:
		target, ok := projectlane.AliasTargetOf(value)
		return []string{s.name, target.Name}, ok
	case projectlane.IsRegistry(class):
		return []string{s.name}, true
	}
	return nil, false
}

// --- the workspaces -----------------------------------------------------------------

var plainPattern = regexp.MustCompile(`\A!?[A-Za-z0-9@._+~*/-]+\z`)

// pattern is one entry of packages:, split at its slashes.
type pattern struct {
	negative bool
	parts    []string
}

// patterns reads the globs. bad is the first one with a form that is not a
// name, * or **.
func patterns(texts []string) (list []pattern, bad string) {
	for _, text := range texts {
		rest, negative := strings.CutPrefix(text, "!")
		clean := path.Clean(rest)
		if !plainPattern.MatchString(text) || path.IsAbs(rest) || !insideProject(rest) || strings.Contains(strings.ReplaceAll("/"+clean+"/", "/**/", "/"), "**") {
			return nil, text
		}
		p := pattern{negative: negative}
		if clean != "." {
			p.parts = strings.Split(clean, "/")
		}
		list = append(list, p)
	}
	return list, ""
}

// matches holds a directory to a glob. A star never takes a name that starts
// with a dot. prefix: the directory can hold one that matches.
func matches(parts, dir []string, prefix bool) bool {
	switch {
	case len(dir) == 0:
		return prefix || !slices.ContainsFunc(parts, func(part string) bool { return part != "**" })
	case len(parts) == 0:
		return false
	case parts[0] == "**":
		return matches(parts[1:], dir, prefix) || dir[0][0] != '.' && matches(parts, dir[1:], prefix)
	}
	if dir[0][0] == '.' && parts[0][0] != '.' {
		return false
	}
	ok, err := path.Match(parts[0], dir[0])
	return ok && err == nil && matches(parts[1:], dir[1:], prefix)
}

func member(list []pattern, dir string, prefix bool) bool {
	parts := strings.Split(dir, "/")
	in := func(negative bool) bool {
		return slices.ContainsFunc(list, func(p pattern) bool {
			return p.negative == negative && matches(p.parts, parts, prefix && !negative)
		})
	}
	return in(false) && (prefix || !in(true))
}

// decided are the settings of the caller's environment that own or the
// resolution replaces.
var decided = []string{"ignore_scripts", "ignore_pnpmfile", "pm_on_fail", "verify_deps_before_run", "update_notifier", "side_effects_cache",
	"package_import_method", "store_dir", "cache_dir", "state_dir", "frozen_lockfile", "prefer_frozen_lockfile", "reporter", "loglevel"}

// laneDecides reports whether a setting in effect, by its name in a file, is
// one of those.
func laneDecides(key string) bool {
	return slices.ContainsFunc(decided, func(name string) bool { return camel(name) == key })
}
