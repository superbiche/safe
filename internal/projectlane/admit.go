package projectlane

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/strictjson"
)

// Admission: before npm runs anything, every source the command, the manifest,
// its overrides and the committed lockfile's dependency edges name must be a
// registry package, classified the way npm classifies it (npm-package-arg's
// decision: file, alias, URL, git shorthand, then registry version, range or
// tag). The port is deliberately conservative: it never admits a spelling npm
// would not take for the registry, and refuses some spellings npm would (any
// non-ASCII text, loose semver forms). tests/live/npm_spec_oracle.sh checks it
// against the npm that is installed.

// AdmitSchema is the version of the admission document.
const AdmitSchema = 1

// Spec classes. The registry ones are Version, Range and Tag.
const (
	ClassVersion   = "version"
	ClassRange     = "range"
	ClassTag       = "tag"
	ClassFile      = "file"
	ClassAlias     = "alias"
	ClassGit       = "git"
	ClassRemote    = "remote"
	ClassInvalid   = "invalid"
	maxSafeInteger = uint64(9007199254740991)
)

var (
	reURL      = regexp.MustCompile(`(?i)^(?:git[+])?[a-z]+:`)
	reGit      = regexp.MustCompile(`(?i)^[^@]+@[^:.]+\.[^:]+:.+$`)
	reFileType = regexp.MustCompile(`(?i)[.](?:tgz|tar\.gz|tar)$`)
	reFileSpec = regexp.MustCompile(`^(?:[.]|~[/]|[/]|[a-zA-Z]:)`)

	numeric   = `(?:0|[1-9][0-9]*)`
	xIdent    = `(?:` + numeric + `|x|X|\*)`
	preIdent  = `(?:[0-9]*[a-zA-Z-][a-zA-Z0-9-]*|` + numeric + `)`
	preRel    = `(?:-(` + preIdent + `(?:\.` + preIdent + `)*))`
	buildPart = `(?:\+([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*))`
	fullPlain = `v?(` + numeric + `)\.(` + numeric + `)\.(` + numeric + `)` + preRel + `?` + buildPart + `?`
	xPlain    = `(?:v|=)*(` + xIdent + `)(?:\.(` + xIdent + `)(?:\.(` + xIdent + `)(?:` + preRel + `)?` + buildPart + `?)?)?`

	reFull       = regexp.MustCompile(`^` + fullPlain + `$`)
	reComparator = regexp.MustCompile(`^((?:<|>)?=?) ?` + xPlain + `$`)
	reTilde      = regexp.MustCompile(`^(?:~>?)` + xPlain + `$`)
	reCaret      = regexp.MustCompile(`^(?:\^)` + xPlain + `$`)
	reHyphen     = regexp.MustCompile(`^` + xPlain + ` - ` + xPlain + `$`)
	reSpaces     = regexp.MustCompile(`[ \t\n\v\f\r]+`)
	reTrimOp     = regexp.MustCompile(`((?:<|>)=?|=) +`)
	reTrimTilde  = regexp.MustCompile(`(~>?) +`)
	reTrimCaret  = regexp.MustCompile(`(\^) +`)
)

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func trimASCII(s string) string { return strings.Trim(s, " \t\n\v\f\r") }

// withinSafeInteger reports whether every digit run in the text is a number
// semver would accept (at most MAX_SAFE_INTEGER): an oversized component makes
// npm read the spelling as a tag, never as a version or a range.
func withinSafeInteger(s string) bool { return withinLimit(s, maxSafeInteger) }

// withinLimit reports whether every digit run is at most limit.
func withinLimit(s string, limit uint64) bool {
	max := fmt.Sprint(limit)
	for _, run := range regexp.MustCompile(`[0-9]+`).FindAllString(s, -1) {
		trimmed := strings.TrimLeft(run, "0")
		if len(trimmed) > len(max) || (len(trimmed) == len(max) && trimmed > max) {
			return false
		}
	}
	return true
}

// StrictVersion reports whether the text is a strict semantic version
// (x.y.z[-pre][+build], no prefix, no loose form) within semver's limits.
func StrictVersion(s string) bool {
	return len(s) <= 256 && !strings.HasPrefix(s, "v") && reFull.MatchString(s) && withinSafeInteger(strictComponents(s))
}

// strictComponents is the part of a version whose digit runs are components
// (the prerelease and build identifiers are text).
func strictComponents(s string) string {
	if i := strings.IndexAny(s, "-+"); i >= 0 {
		return s[:i]
	}
	return s
}

// strictRange reports whether the text is a semver range every comparator of
// which parses in the strict grammar (a subset of what npm's loose reader takes).
func strictRange(raw string) bool {
	if len(raw) > 256 || !isASCII(raw) {
		return false
	}
	norm := reSpaces.ReplaceAllString(trimASCII(raw), " ")
	for _, set := range strings.Split(norm, "||") {
		set = trimASCII(set)
		if set == "" {
			continue // the empty set is "any version"
		}
		if reHyphen.MatchString(set) {
			if !withinLimit(set, maxSafeInteger-1) {
				return false
			}
			continue
		}
		set = reTrimOp.ReplaceAllString(set, "$1")
		set = reTrimTilde.ReplaceAllString(set, "$1")
		set = reTrimCaret.ReplaceAllString(set, "$1")
		for _, comparator := range strings.Split(set, " ") {
			if comparator == "" {
				return false
			}
			if !(reComparator.MatchString(comparator) || reTilde.MatchString(comparator) || reCaret.MatchString(comparator)) {
				return false
			}
			// a caret, tilde or x-range computes an upper bound one above its
			// largest component, which semver rejects past MAX_SAFE_INTEGER
			if !withinLimit(comparator, maxSafeInteger-1) {
				return false
			}
		}
	}
	return true
}

// tagSafe is encodeURIComponent(spec) === spec.
func tagSafe(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("-_.!~*'()", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// ValidPackageName is validate-npm-package-name's validForOldPackages, narrowed
// to ASCII: the whole name, or both halves of a scoped one, must survive
// encodeURIComponent unchanged.
func ValidPackageName(name string) bool {
	if name == "" || len(name) > 214 || !isASCII(name) || name != trimASCII(name) {
		return false
	}
	if name[0] == '.' || name[0] == '_' || name[0] == '-' {
		return false
	}
	switch strings.ToLower(name) {
	case "node_modules", "favicon.ico":
		return false
	}
	if tagSafe(name) {
		return true
	}
	if name[0] == '@' {
		scope, pkg, ok := strings.Cut(name[1:], "/")
		// the package half of a scoped name follows the same leading rules
		return ok && scope != "" && pkg != "" && !strings.Contains(pkg, "/") && tagSafe(scope) && tagSafe(pkg) &&
			pkg[0] != '.' && pkg[0] != '_' && pkg[0] != '-'
	}
	return false
}

// ClassifySpec classifies the spec part of a dependency (npa.resolve with the
// name already known): file, alias, url or git, or a registry version, range or
// tag. Text npm would reject reads as invalid.
func ClassifySpec(spec string) string {
	if !isASCII(spec) {
		return ClassInvalid
	}
	lower := strings.ToLower(spec)
	if strings.HasPrefix(lower, "file:") || reFileSpec.MatchString(spec) {
		return ClassFile
	}
	if strings.HasPrefix(lower, "npm:") {
		return ClassAlias
	}
	// Hosted-git shorthands, URLs and scp-like git all carry a colon or a slash.
	if reURL.MatchString(spec) {
		if strings.HasPrefix(lower, "http:") || strings.HasPrefix(lower, "https:") {
			return ClassRemote
		}
		return ClassGit
	}
	if strings.Contains(spec, ":") || strings.Contains(spec, "/") {
		return ClassGit
	}
	if reFileType.MatchString(spec) {
		return ClassFile
	}
	trimmed := trimASCII(spec)
	if trimmed == "" {
		return ClassRange
	}
	switch {
	case StrictVersion(trimmed):
		return ClassVersion
	case strictRange(trimmed):
		return ClassRange
	case tagSafe(trimmed):
		return ClassTag
	}
	return ClassInvalid
}

// IsRegistry reports whether a class is one the registry resolves.
func IsRegistry(class string) bool {
	return class == ClassVersion || class == ClassRange || class == ClassTag
}

// ClassifyArg classifies a command-line package argument the way npa(arg)
// reads it. It returns the class, and the name and spec it split into ("" when
// the argument names no package).
func ClassifyArg(arg string) (class, name, spec string) {
	if !isASCII(arg) {
		return ClassInvalid, "", ""
	}
	nameEnds := -1
	if len(arg) > 1 {
		if i := strings.Index(arg[1:], "@"); i >= 0 {
			nameEnds = i + 1
		}
	}
	namePart := arg
	if nameEnds > 0 {
		namePart = arg[:nameEnds]
	}
	switch {
	case reURL.MatchString(arg):
		return ClassifySpec(arg), "", arg
	case reGit.MatchString(arg):
		return ClassGit, "", arg
	case !strings.HasPrefix(namePart, "@") && (strings.Contains(namePart, "/") || reFileType.MatchString(namePart)):
		return ClassifySpec(arg), "", arg
	case nameEnds > 0:
		name, spec = namePart, arg[nameEnds+1:]
		if spec == "" {
			spec = "*"
		}
	default:
		if ValidPackageName(arg) {
			name, spec = arg, "*"
		} else {
			return ClassifySpec(arg), "", arg
		}
	}
	if !ValidPackageName(name) {
		return ClassInvalid, name, spec
	}
	return ClassifySpec(spec), name, spec
}

// ExactArg reports whether a command-line argument is `name@x.y.z` and nothing
// else: a package, a strict exact version.
func ExactArg(arg string) bool {
	class, name, spec := ClassifyArg(arg)
	return class == ClassVersion && name != "" && StrictVersion(spec) && strings.HasSuffix(arg, "@"+spec)
}

// LatestArg reports whether a command-line argument is `<name>@latest`: a valid
// registry package name pinned to the explicit `latest` dist-tag.
func LatestArg(arg string) (string, bool) {
	class, name, spec := ClassifyArg(arg)
	if class == ClassTag && name != "" && spec == "latest" && strings.HasSuffix(arg, "@latest") {
		return name, true
	}
	return "", false
}

// IsCanonicalPublicRegistry reports whether npm's effective registry mapping
// resolves name through the canonical public npm registry over HTTPS.
func IsCanonicalPublicRegistry(rc RegistriesConfig, name string) (bool, string) {
	config := make(map[string]any, len(rc.Scoped)+2)
	config["registry"] = rc.Registry
	config["scope"] = rc.Scope
	for k, v := range rc.Scoped {
		config[k] = v
	}
	picked, _ := pickRegistry(config, name)
	if picked == "" || canonicalRegistry(picked) {
		return true, stripCredentials(picked)
	}
	return false, stripCredentials(picked)
}

// Refusal route classes emitted by project-admit so the gate routes on
// structured fields rather than pattern-matching the human-readable Where text.
const (
	RouteRefuse      = "refuse"
	RouteFixMember   = "fix_member"
	RouteEstablished = "established"
)

// Refusal is one thing admission does not take.
type Refusal struct {
	Where  string `json:"where"`
	Text   string `json:"text"`
	Reason string `json:"reason"`
	File   string `json:"file"`
	Route  string `json:"route"`
	Exit   int    `json:"exit,omitempty"`
}

// Admission is the document of project-admit.
type Admission struct {
	SchemaVersion int       `json:"schema_version"`
	Ok            bool      `json:"ok"`
	Refusals      []Refusal `json:"refusals"`
	// Names are the distinct package names the checked inputs carry, which the
	// registry rules were applied to.
	Names []string `json:"names"`
	// Checked are the strings admission took for registry requests, exactly as
	// it read them, so that the selected npm's own parser can be asked about the
	// same ones (kind: arg, dep, override-key, override-value, name).
	Checked []Checked `json:"checked"`
	// PrivateNamespaces lists the registered npm private namespaces when private
	// origins are active (used by the gate for npm's release-age exclusions).
	PrivateNamespaces []string `json:"private_namespaces,omitempty"`
}

// Checked is one string admission admitted.
type Checked struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	Spec string `json:"spec"`
}

// MemberManifest is one workspace member's package.json handed to Admit.
type MemberManifest struct {
	Rel  string
	File string
}

// RegistriesSchema is the schema version of the @npmcli/config registry probe document.
const RegistriesSchema = 1

// RegistriesConfig is the effective registry configuration read from npm's own
// @npmcli/config loader (with credentials stripped before leaving Node).
type RegistriesConfig struct {
	SchemaVersion int               `json:"schema_version"`
	Registry      string            `json:"registry"`
	Scope         string            `json:"scope"`
	Scoped        map[string]string `json:"scoped"`
}

// ReadRegistriesConfig decodes the registry probe document strictly: one JSON
// document, no repeated or unknown member, required keys present, valid scoped
// registry keys.
func ReadRegistriesConfig(raw []byte) (RegistriesConfig, error) {
	if err := strictjson.RejectRepeatedMembers(raw); err != nil {
		return RegistriesConfig{}, fmt.Errorf("registries: %w", err)
	}
	var shape map[string]any
	if err := json.Unmarshal(raw, &shape); err != nil || shape == nil {
		return RegistriesConfig{}, fmt.Errorf("registries: not a JSON object")
	}
	if err := requireKeys(shape, "", "schema_version", "registry", "scope", "scoped"); err != nil {
		return RegistriesConfig{}, fmt.Errorf("registries: %w", err)
	}
	if _, ok := shape["scoped"].(map[string]any); !ok {
		return RegistriesConfig{}, fmt.Errorf("registries: scoped must be an object")
	}
	var doc RegistriesConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return RegistriesConfig{}, fmt.Errorf("registries: %w", err)
	}
	if dec.More() {
		return RegistriesConfig{}, fmt.Errorf("registries: more than one JSON document")
	}
	if doc.SchemaVersion != RegistriesSchema {
		return RegistriesConfig{}, fmt.Errorf("registries: unsupported schema_version %d (this reader knows %d)", doc.SchemaVersion, RegistriesSchema)
	}
	for key := range doc.Scoped {
		if !strings.HasPrefix(key, "@") || !strings.HasSuffix(key, ":registry") || len(key) <= len("@:registry") {
			return RegistriesConfig{}, fmt.Errorf("registries: invalid scoped key %q", key)
		}
	}
	return doc, nil
}

// AdmitInput is what one admission reads. Every part is optional.
type AdmitInput struct {
	Args           []string
	ManifestFile   string
	LockfileFile   string
	RegistriesFile string
	NpmrcFile      string
	// AllowWorkspaces permits a root manifest `workspaces` field (validated
	// against the lane's pattern rules) and admits MemberManifests.
	AllowWorkspaces bool
	MemberManifests []MemberManifest
	// Private is the operator's effective private-registry view when private
	// origins are active; nil keeps strict public-only rules.
	Private *privtrust.View
	// RegistriesOnly skips the classification of dependency specs and applies
	// only the registry rules to the names found (the projected lockfile, before
	// public evidence is asked for anything).
	RegistriesOnly bool
	// AllowRegistryAliases extends the admission of an alias (a dependency spec
	// `npm:<name>@<spec>`) to the places the lane keeps outside it: the root
	// manifest, a workspace member's manifest, and the lockfile's root and member
	// entries, which mirror them. An alias dependency of an INSTALLED lockfile
	// entry needs no option: the lane's rule admits it, with or without this
	// (checkAliasDep and checkAliasEdges, ticket 2327). There is one reading of an
	// alias target for both (parseAliasTarget): one valid package name with a
	// registry version, range or tag, or none, and both names are the registry
	// rules' to check. Overrides stay strict. The lane never sets it; the gate's
	// lockfile-only route (ticket 2479) does, whose lockdiff audits an alias under
	// the registry name it points at.
	AllowRegistryAliases bool
}

// LockfileError is a lockfile that cannot be read or decoded (wrong shape,
// repeated members, not JSON): evidence about the baseline that is missing, as
// opposed to a source that is readable and not supported.
type LockfileError struct{ Err error }

func (e *LockfileError) Error() string { return "lockfile: " + e.Err.Error() }
func (e *LockfileError) Unwrap() error { return e.Err }

// CanonicalRegistry is the one registry the lane supports.
const CanonicalRegistry = "https://registry.npmjs.org/"

// canonicalRegistryBare is the same registry written without its trailing
// slash: npm appends the slash before it builds a request, so the two
// spellings name one registry (ticket 2830). No other variant is that registry
// here: not another host, scheme, port or path, not credentials.
const canonicalRegistryBare = "https://registry.npmjs.org"

// isCanonicalRegistryText reports whether a configuration value, as written,
// is the canonical public registry, with or without its trailing slash.
func isCanonicalRegistryText(v string) bool {
	return v == CanonicalRegistry || v == canonicalRegistryBare
}

// Admit checks the command arguments, the manifest (dependency sections and
// typed overrides), the lockfile's dependency edges and the registry rules on
// every package name found.
func Admit(in AdmitInput) (Admission, error) {
	result := Admission{SchemaVersion: AdmitSchema, Refusals: []Refusal{}, Names: []string{}, Checked: []Checked{}}
	seenChecked := map[Checked]bool{}
	note := func(kind, name, spec string) {
		c := Checked{kind, name, spec}
		if !seenChecked[c] {
			seenChecked[c] = true
			result.Checked = append(result.Checked, c)
		}
	}
	names := map[string]struct{}{}
	refuseAt := func(file, route string) func(where, text, reason string) {
		return func(where, text, reason string) {
			result.Refusals = append(result.Refusals, Refusal{
				Where:  where,
				Text:   text,
				Reason: reason,
				File:   file,
				Route:  route,
			})
		}
	}
	refuseArg := refuseAt("", RouteRefuse)
	refuseWS := refuseAt("package.json", RouteRefuse)
	refuseManifest := refuseAt("package.json", RouteEstablished)
	refuseLock := refuseAt("package-lock.json", RouteEstablished)
	refuseNpmrc := refuseAt(".npmrc", RouteEstablished)
	// A registry refusal that carries its own exit (a private-origin block is 104): the configuration is
	// no file of the snapshot, so it is never an established shape.
	refuseConfigExit := func(where, text, reason string, exit int) {
		result.Refusals = append(result.Refusals, Refusal{Where: where, Text: text, Reason: reason, File: "", Route: RouteRefuse, Exit: exit})
	}
	addName := func(name string) {
		if name != "" {
			names[name] = struct{}{}
		}
	}

	for i, arg := range in.Args {
		if !ExactArg(arg) {
			refuseArg(fmt.Sprintf("argument %d", i+1), arg, "not an exact name@version registry spec")
			continue
		}
		_, name, _ := ClassifyArg(arg)
		addName(name)
		note("arg", "", arg)
	}

	if in.ManifestFile != "" {
		raw, err := os.ReadFile(in.ManifestFile)
		if err != nil {
			return result, err
		}
		if err := strictjson.RejectRepeatedMembers(raw); err != nil {
			return result, fmt.Errorf("manifest: %w", err)
		}
		var manifest map[string]json.RawMessage
		if err := json.Unmarshal(raw, &manifest); err != nil || manifest == nil {
			return result, fmt.Errorf("manifest: not a JSON object")
		}
		if value, ok := manifest["workspaces"]; ok && !falsyWorkspaces(value) {
			if !in.AllowWorkspaces {
				refuseWS("manifest.workspaces", "", "a project with workspaces")
			} else if _, _, reason, detail := ParseWorkspacePatterns(raw); reason != "" {
				refuseWS("manifest.workspaces", "", detail)
			}
		}
		for _, section := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"} {
			value, ok := manifest[section]
			if !ok || string(value) == "null" {
				continue
			}
			var deps map[string]any
			if err := json.Unmarshal(value, &deps); err != nil || deps == nil {
				refuseManifest("manifest."+section, "", "not a map")
				continue
			}
			for _, name := range sortedStringKeys(deps) {
				where := "manifest." + section + "." + name
				text, isString := deps[name].(string)
				if !isString {
					refuseManifest(where, "", "a dependency spec that is not a string")
					continue
				}
				checkDep(where, name, text, in.AllowRegistryAliases, refuseManifest, addName, note)
			}
		}
		// A `$name` reference denotes the spec npm itself reads for it: the first non-empty one in the root's
		// devDependencies, optionalDependencies, dependencies, then peerDependencies (Arborist's edge.js,
		// #calculateReferentialOverrideSpec). Another order would admit one spec while npm applies another, an
		// alias declared twice included. A spec that is not a string is refused above, with the whole manifest.
		rootDeps := map[string]string{}
		for _, section := range []string{"devDependencies", "optionalDependencies", "dependencies", "peerDependencies"} {
			if value, ok := manifest[section]; ok {
				var deps map[string]any
				if json.Unmarshal(value, &deps) == nil {
					for name, spec := range deps {
						if _, taken := rootDeps[name]; taken {
							continue
						}
						if text, ok := spec.(string); ok && text != "" {
							rootDeps[name] = text
						}
					}
				}
			}
		}
		if value, ok := manifest["overrides"]; ok && string(value) != "null" {
			var overrides any
			if err := json.Unmarshal(value, &overrides); err != nil {
				return result, fmt.Errorf("manifest: overrides: %w", err)
			}
			walkOverrides("manifest.overrides", overrides, "", 0, rootDeps, refuseManifest, addName, note)
		}
	}

	for _, mm := range in.MemberManifests {
		if !ValidWorkspaceRel(mm.Rel) {
			return result, fmt.Errorf("member manifest %q: not a project-relative workspace path", mm.Rel)
		}
		mraw, err := os.ReadFile(mm.File)
		if err != nil {
			return result, err
		}
		if err := strictjson.RejectRepeatedMembers(mraw); err != nil {
			return result, fmt.Errorf("member %s: %w", mm.Rel, err)
		}
		var mmObj map[string]json.RawMessage
		if err := json.Unmarshal(mraw, &mmObj); err != nil || mmObj == nil {
			return result, fmt.Errorf("member %s: not a JSON object", mm.Rel)
		}
		prefix := "member." + mm.Rel
		memberFile := mm.Rel + "/package.json"
		refuseMemberFix := refuseAt(memberFile, RouteFixMember)
		refuseMemberDep := refuseAt(memberFile, RouteEstablished)
		if nameRaw, ok := mmObj["name"]; ok && strings.TrimSpace(string(nameRaw)) != "null" {
			var mname string
			if err := json.Unmarshal(nameRaw, &mname); err != nil || !ValidPackageName(mname) {
				refuseMemberFix(prefix+".name", mname, "a workspace member name that is not a valid package name")
			} else {
				addName(mname)
			}
		}
		if value, ok := mmObj["overrides"]; ok && strings.TrimSpace(string(value)) != "null" {
			refuseMemberFix(prefix+".overrides", "", "member overrides are not covered by the project lane")
		}
		for _, bfield := range []string{"bundleDependencies", "bundledDependencies"} {
			if value, ok := mmObj[bfield]; ok && memberBundleNonEmpty(value) {
				refuseMemberFix(prefix+"."+bfield, "", "member "+bfield+" is not covered by the project lane")
			}
		}
		if _, hasDirBin, badBins, berr := ExtractMemberBins(mraw); berr != nil {
			return result, fmt.Errorf("member %s: %w", mm.Rel, berr)
		} else {
			if hasDirBin {
				refuseMemberFix(prefix+".directories.bin", "", "member directories.bin is not covered by the project lane; remove directories.bin from the manifest")
			}
			for _, bad := range badBins {
				refuseMemberFix(prefix+"."+bad.Entry, bad.Text, bad.Reason)
			}
		}
		for _, section := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"} {
			value, ok := mmObj[section]
			if !ok || strings.TrimSpace(string(value)) == "null" {
				continue
			}
			var deps map[string]any
			if err := json.Unmarshal(value, &deps); err != nil || deps == nil {
				refuseMemberDep(prefix+"."+section, "", "not a map")
				continue
			}
			for _, name := range sortedStringKeys(deps) {
				where := prefix + "." + section + "." + name
				text, isString := deps[name].(string)
				if !isString {
					refuseMemberDep(where, "", "a dependency spec that is not a string")
					continue
				}
				checkDep(where, name, text, in.AllowRegistryAliases, refuseMemberDep, addName, note)
			}
		}
	}

	if in.LockfileFile != "" {
		raw, err := os.ReadFile(in.LockfileFile)
		if err != nil {
			return result, &LockfileError{err}
		}
		var lock struct {
			Legacy   map[string]any `json:"dependencies"`
			Packages map[string]struct {
				Name                 string         `json:"name"`
				Link                 bool           `json:"link"`
				Dependencies         map[string]any `json:"dependencies"`
				DevDependencies      map[string]any `json:"devDependencies"`
				OptionalDependencies map[string]any `json:"optionalDependencies"`
				PeerDependencies     map[string]any `json:"peerDependencies"`
			} `json:"packages"`
		}
		if err := strictjson.RejectRepeatedMembers(raw); err != nil {
			return result, &LockfileError{err}
		}
		if err := json.Unmarshal(raw, &lock); err != nil {
			return result, &LockfileError{err}
		}
		legacyNames(lock.Legacy, 0, addName)
		paths := make([]string, 0, len(lock.Packages))
		for path := range lock.Packages {
			paths = append(paths, path)
		}
		sort.Strings(paths)
		lockIndex := make(map[string]lockEntryIdentity, len(lock.Packages))
		for path, entry := range lock.Packages {
			lockIndex[path] = lockEntryIdentity{name: entry.Name, link: entry.Link}
		}
		aliasEdges := map[string]map[string][]aliasEdge{} // entry key -> directory name -> the alias edges admitted for it
		for _, path := range paths {
			entry := lock.Packages[path]
			if path != "" {
				name := entry.Name
				if name == "" {
					name = packageNameOfPath(path)
				}
				addName(name)
				// every name the path carries, nested ones included
				for _, carried := range pathNames(path) {
					addName(carried)
				}
			}
			for kind, deps := range map[string]map[string]any{"dependencies": entry.Dependencies, "devDependencies": entry.DevDependencies,
				"optionalDependencies": entry.OptionalDependencies, "peerDependencies": entry.PeerDependencies} {
				for _, name := range sortedStringKeys(deps) {
					where := fmt.Sprintf("lockfile[%s].%s.%s", path, kind, name)
					text, isString := deps[name].(string)
					if in.RegistriesOnly {
						if ValidPackageName(name) {
							addName(name)
						}
						// an alias names a second package: the registry rules apply to it too
						if isString && (lockEntryMayAlias(path) || in.AllowRegistryAliases) {
							if target, ok := AliasTargetOf(text); ok {
								addName(target.Name)
							}
						}
						continue
					}
					if !isString {
						refuseLock(where, "", "a dependency spec that is not a string")
						continue
					}
					if lockEntryMayAlias(path) && ClassifySpec(text) == ClassAlias {
						if target, ok := checkAliasDep(where, name, text, refuseLock, addName, note); ok {
							if aliasEdges[path] == nil {
								aliasEdges[path] = map[string][]aliasEdge{}
							}
							// one name can be in two dependency maps of one entry, with two specs
							aliasEdges[path][name] = append(aliasEdges[path][name], aliasEdge{kind: kind, spec: text, target: target})
						}
						continue
					}
					// (the root's and a member's own entry: an alias there is the option's, as in a manifest)
					checkDep(where, name, text, in.AllowRegistryAliases, refuseLock, addName, note)
				}
			}
		}
		if len(aliasEdges) > 0 {
			checkAliasEdges(lockIndex, aliasEdges, refuseLock)
		}
	}

	if in.NpmrcFile != "" {
		raw, err := os.ReadFile(in.NpmrcFile)
		if err != nil {
			return result, err
		}
		for _, refusal := range AdmitNpmrcWithPrivate(raw, in.Private) {
			refuseNpmrc(refusal.Where, refusal.Text, refusal.Reason)
		}
	}

	if in.Private != nil {
		result.PrivateNamespaces = in.Private.NpmNamespaces()
		sortedNames := make([]string, 0, len(names))
		for name := range names {
			sortedNames = append(sortedNames, name)
		}
		sort.Strings(sortedNames)
		for _, name := range sortedNames {
			if in.Private.Match("npm", name).Lane == "none" && in.Private.Match("npm", strings.ToLower(name)).Lane != "none" {
				refuseConfigExit("configuration.private_name_case", name, "matches a registered private namespace only by case folding", ExitPolicy)
			}
		}
	}

	var config map[string]any
	if in.RegistriesFile != "" {
		raw, err := os.ReadFile(in.RegistriesFile)
		if err != nil {
			return result, err
		}
		rc, err := ReadRegistriesConfig(raw)
		if err != nil {
			return result, err
		}
		config = make(map[string]any, len(rc.Scoped)+2)
		config["registry"] = rc.Registry
		config["scope"] = rc.Scope
		for k, v := range rc.Scoped {
			config[k] = v
		}
		checkRegistries("npm", config, names, in.Private, refuseConfigExit)
	}

	for name := range names {
		result.Names = append(result.Names, name)
	}
	sort.Strings(result.Names)
	sort.SliceStable(result.Refusals, func(i, j int) bool { return result.Refusals[i].Where < result.Refusals[j].Where })
	result.Ok = len(result.Refusals) == 0
	return result, nil
}

// pathNames are the package names a lockfile path carries: one per
// node_modules/ segment.
func pathNames(path string) []string {
	var names []string
	for _, part := range strings.Split(path, "node_modules/")[1:] {
		part = strings.TrimSuffix(part, "/")
		segments := strings.SplitN(part, "/", 3)
		switch {
		case strings.HasPrefix(part, "@") && len(segments) >= 2:
			names = append(names, segments[0]+"/"+segments[1])
		case len(segments) >= 1 && segments[0] != "":
			names = append(names, segments[0])
		}
	}
	return names
}

// legacyNames adds the names of a version 2 lockfile's legacy dependencies
// tree: its keys, the target of an `npm:` alias in a version, and its nested trees.
func legacyNames(tree map[string]any, depth int, addName func(string)) {
	if depth > 64 {
		return
	}
	for name, node := range tree {
		addName(name)
		entry, ok := node.(map[string]any)
		if !ok {
			continue
		}
		if version, ok := entry["version"].(string); ok && strings.HasPrefix(strings.ToLower(version), "npm:") {
			if class, target, _ := ClassifyArg(version[4:]); target != "" && class != "" {
				addName(target)
			}
		}
		if nested, ok := entry["dependencies"].(map[string]any); ok {
			legacyNames(nested, depth+1, addName)
		}
	}
}

func sortedStringKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// checkDep admits one dependency: a registry package, or, where the caller allows an alias (allowAlias: a manifest or
// the root's or a member's lockfile entry under AllowRegistryAliases), an alias for one, by the one reading of an alias
// (checkAliasDep). An alias dependency of an installed lockfile entry does not come here: its edge is held to the entry
// it reaches (checkAliasEdges).
func checkDep(where, name, spec string, allowAlias bool, refuse func(w, t, r string), addName func(string), note func(k, n, s string)) {
	if allowAlias && ClassifySpec(spec) == ClassAlias {
		checkAliasDep(where, name, spec, refuse, addName, note)
		return
	}
	if !ValidPackageName(name) {
		refuse(where, name, "a dependency name that is not a registry package name")
		return
	}
	addName(name)
	if class := ClassifySpec(spec); !IsRegistry(class) {
		refuse(where, spec, "a dependency that is not a registry package ("+class+")")
		return
	}
	note("name", name, "")
	note("dep", name, spec)
}

// lockEntryMayAlias reports whether a lockfile entry's dependency edges may
// name an alias: an installed package (a key with a node_modules SEGMENT; a
// workspace member in a directory whose name merely ends that way is not one).
// The root entry and a workspace member's own entry mirror a manifest, whose
// aliases stay outside the lane, like an alias in an override or on the
// command line.
func lockEntryMayAlias(path string) bool {
	return strings.HasPrefix(path, "node_modules/") || strings.Contains(path, "/node_modules/")
}

// AliasTarget is what the spec of an npm alias names: a registry package.
type AliasTarget struct {
	Name string
	Spec string
}

// AliasTargetOf reads the target of an `npm:` dependency spec the way npm-package-arg
// does: one valid package name with a registry version, range or tag, or none.
func AliasTargetOf(spec string) (AliasTarget, bool) {
	target, reason := parseAliasTarget(spec)
	return target, reason == ""
}

// parseAliasTarget returns the target of an alias spec, or the reason it is not
// a registry package.
func parseAliasTarget(spec string) (AliasTarget, string) {
	if len(spec) < 4 || !strings.EqualFold(spec[:4], "npm:") {
		return AliasTarget{}, "not an npm: alias"
	}
	inner := spec[4:]
	class, name, rest := ClassifyArg(inner)
	switch {
	case strings.HasPrefix(strings.ToLower(inner), "npm:"):
		return AliasTarget{}, "a nested alias (npm: inside npm:)"
	case name == "" && class == ClassInvalid:
		return AliasTarget{}, "an alias target npm would reject"
	case name == "":
		return AliasTarget{}, "an alias target that names no registry package (" + class + ")"
	case class == ClassInvalid:
		return AliasTarget{}, "an alias target npm would reject"
	case !IsRegistry(class):
		return AliasTarget{}, "an alias target that is not a registry package (" + class + ")"
	}
	return AliasTarget{Name: name, Spec: rest}, ""
}

// lockEntryIdentity is what the admission needs of a lockfile entry an edge reaches.
type lockEntryIdentity struct {
	name string
	link bool
}

// aliasEdge is one admitted alias dependency of an installed lockfile entry, kept until the entry it reaches is known
// (its place is the entry's key, the dependency map named by kind and the directory's name: never a copy of the key).
type aliasEdge struct {
	kind   string
	spec   string
	target string
}

// checkAliasDep admits the spec of an alias dependency when it names a registry
// package: the target is valid and both names enter the set the registry rules
// apply to. It returns the target's name. For an installed lockfile entry, the
// entry the edge reaches is then held to it by checkAliasEdges, for every edge
// at once; a manifest's alias (AllowRegistryAliases) has no entry to hold here.
// npm's own parser is asked about the alias exactly as the lockfile spells it
// (kind alias: it must read an alias for that same package) and about the target
// (kind dep).
func checkAliasDep(where, dirName, spec string, refuse func(w, t, r string), addName func(string), note func(k, n, s string)) (string, bool) {
	if !ValidPackageName(dirName) {
		refuse(where, dirName, "a dependency name that is not a registry package name")
		return "", false
	}
	addName(dirName)
	target, reason := parseAliasTarget(spec)
	if reason != "" {
		refuse(where, spec, "a dependency that is not a registry package: "+reason)
		return "", false
	}
	addName(target.Name)
	note("name", dirName, "")
	note("name", target.Name, "")
	note("dep", target.Name, target.Spec)
	note("alias", target.Name, spec)
	return target.Name, true
}

// checkAliasEdges holds every admitted alias edge to the entry it reaches: the
// package the alias names, under its real name, and not a link. npm itself
// checks only the version there (arborist's dep-valid.js: an alias edge is
// satisfied by whatever its directory holds at a version in range), so that a
// package published under the name of an alias DIRECTORY (string-width-cjs is
// one) and required by anything else in the graph would take the alias's place.
// An edge that reaches no entry (an optional or a peer dependency npm did not
// install) is left as a plain dependency of the same kind is.
//
// The entry an edge reaches is npm's lookup, by the walk the tree verifier uses
// (walkLockEdges): one walk for all the edges, bounded by the lockfile's bytes.
// The members are the keys with no node_modules segment; a link is a key like
// any other here, so that an alias that reaches one is refused.
func checkAliasEdges(index map[string]lockEntryIdentity, edges map[string]map[string][]aliasEdge, refuse func(w, t, r string)) {
	var members, keys []string
	for key := range index {
		switch {
		case key == "":
		case lockEntryMayAlias(key):
			keys = append(keys, key)
		default:
			members = append(members, key)
		}
	}
	sort.Strings(members)
	sort.Strings(keys)
	walkLockEdges(members, keys, func(key string, _ dirKind) []string {
		return sortedStringKeys(edges[key]) // only an installed entry has any
	}, func(from, name, to string) {
		hit := index[to]
		real := hit.name
		if real == "" {
			real = packageNameOfPath(to)
		}
		for _, e := range edges[from][name] {
			where := fmt.Sprintf("lockfile[%s].%s.%s", from, e.kind, name)
			switch {
			case hit.link:
				refuse(where, e.spec, "an alias that resolves to a link ("+to+"), not to the registry package "+e.target)
			case real != e.target:
				refuse(where, e.spec, "an alias for "+e.target+" that resolves to "+to+", which is the package "+real)
			}
		}
	})
}

// walkOverrides checks an overrides tree as npm's Arborist reads it: an object
// whose keys are selectors (npm-package-arg must read each as a registry
// package with a name) and whose values are a spec string, a `$name` reference
// or a nested object; the `.` key of an object holds the string that overrides
// the object's own selector. Anything else is not typed overrides.
func walkOverrides(where string, node any, parentName string, depth int, rootDeps map[string]string, refuse func(w, t, r string), addName func(string), note func(k, n, s string)) {
	if depth > 32 {
		refuse(where, "", "overrides nested too deeply")
		return
	}
	object, ok := node.(map[string]any)
	if !ok {
		refuse(where, "", "overrides that are not an object")
		return
	}
	for _, key := range sortedStringKeys(object) {
		keyWhere := where + "." + key
		name := parentName
		if key != "." {
			class, selector, _ := ClassifyArg(key)
			if selector == "" || !IsRegistry(class) {
				refuse(keyWhere, key, "an override selector that is not a registry package")
				continue
			}
			name = selector
			addName(selector)
			note("override-key", "", key)
		}
		switch value := object[key].(type) {
		case string:
			if strings.HasPrefix(value, "$") {
				// A reference is resolved against the ROOT's own dependency of that name; the
				// spec it denotes is admitted. A reference the root does not declare would be
				// resolved against the depending package: refused.
				ref := value[1:]
				spec, declared := rootDeps[ref]
				switch {
				case !ValidPackageName(ref):
					refuse(keyWhere, value, "an override reference that is not a package name")
				case !declared:
					refuse(keyWhere, value, "an override reference to a dependency the root does not declare")
				case !IsRegistry(ClassifySpec(spec)):
					refuse(keyWhere, value, "an override reference to a dependency that is not a registry package")
				default:
					note("override-value", ref, spec)
				}
				continue
			}
			if class := ClassifySpec(value); !IsRegistry(class) {
				refuse(keyWhere, value, "an override that is not a registry package ("+class+")")
				continue
			}
			note("override-value", name, value)
		case map[string]any:
			if key == "." {
				refuse(keyWhere, "", "a self-override that is an object, not a string")
				continue
			}
			walkOverrides(keyWhere, value, name, depth+1, rootDeps, refuse, addName, note)
		default:
			refuse(keyWhere, "", "an override that is neither a string nor an object")
		}
	}
}

// pickRegistry is npm-registry-fetch's choice for a package name: the registry
// of its scope, else of the configured default scope, else the default registry.
func pickRegistry(config map[string]any, name string) (registry, scope string) {
	get := func(key string) string {
		if value, ok := config[key].(string); ok {
			return value
		}
		return ""
	}
	if strings.HasPrefix(name, "@") {
		if i := strings.Index(name, "/"); i > 0 {
			scope = name[:i]
		}
		if registry = get(scope + ":registry"); registry != "" {
			return registry, scope
		}
	}
	if def := get("scope"); def != "" {
		def = "@" + strings.TrimPrefix(def, "@")
		if registry = get(def + ":registry"); registry != "" {
			return registry, def
		}
	}
	return get("registry"), scope
}

func canonicalRegistry(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return u.Scheme == "https" && u.Host == "registry.npmjs.org" && u.User == nil && (u.Path == "/" || u.Path == "") &&
		u.RawQuery == "" && u.Fragment == "" && (strings.EqualFold(raw, CanonicalRegistry) || strings.EqualFold(raw, canonicalRegistryBare))
}

func validRegistryMapping(raw, origin string) bool {
	if raw == "" || origin == "" {
		return false
	}
	if strings.ContainsAny(raw, "?#\\ \t\r\n") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	return privtrust.UnderOrigin(raw, origin)
}

// checkRegistries decides registries on parsed identities: the default
// registry must be the canonical public one; when private origins are active,
// every registered npm scope must map to its registered origin (ruling a43,
// blocking every npm project operation even when the project names no private
// package); every non-private package name found must pick the canonical public
// registry. tool is the manager whose configuration it is, for the messages.
func checkRegistries(tool string, config map[string]any, names map[string]struct{}, private *privtrust.View, refuse func(w, t, r string, exit int)) {
	registry, _ := config["registry"].(string)
	if !canonicalRegistry(registry) {
		refuse("configuration.registry", stripCredentials(registry), "a registry other than the canonical public one over https", 0)
	}
	badScopes := map[string]bool{}
	if private != nil {
		scopeOrigins := private.NpmScopeOrigins()
		scopes := make([]string, 0, len(scopeOrigins))
		for scope := range scopeOrigins {
			scopes = append(scopes, scope)
		}
		sort.Strings(scopes)
		for _, scope := range scopes {
			origins := scopeOrigins[scope]
			mapped, _ := config[scope+":registry"].(string)
			matched := false
			for _, origin := range origins {
				if validRegistryMapping(mapped, origin) {
					matched = true
					break
				}
			}
			if !matched {
				badScopes[scope] = true
				label := "the default public registry"
				if mapped != "" {
					label = stripCredentials(mapped)
				}
				if len(origins) == 1 {
					refuse("configuration.private_scope", scope,
						tool+" maps "+scope+" to "+label+", not to its registered private origin "+origins[0], ExitBlock)
				} else {
					refuse("configuration.private_scope", scope,
						tool+" maps "+scope+" to "+label+", not to any of its registered private origins ("+strings.Join(origins, ", ")+")", ExitBlock)
				}
			}
		}
	}
	sorted := make([]string, 0, len(names))
	for name := range names {
		sorted = append(sorted, name)
	}
	sort.Strings(sorted)
	reported := map[string]bool{}
	for _, name := range sorted {
		if private != nil {
			match := private.Match("npm", name)
			switch match.Lane {
			case "conflict":
				picked, scope := pickRegistry(config, name)
				matched := false
				for _, origin := range match.Origins {
					if validRegistryMapping(picked, origin) {
						matched = true
						break
					}
				}
				if !matched && !badScopes[scope] {
					badScopes[scope] = true
					label := "the default public registry"
					if picked != "" {
						label = stripCredentials(picked)
					}
					refuse("configuration.private_scope", name,
						tool+" maps "+name+" to "+label+", not to any of its registered private origins ("+strings.Join(match.Origins, ", ")+")", ExitBlock)
				}
				continue
			case "private":
				picked, scope := pickRegistry(config, name)
				if !validRegistryMapping(picked, match.Origin) && !badScopes[scope] {
					badScopes[scope] = true
					label := "the default public registry"
					if picked != "" {
						label = stripCredentials(picked)
					}
					refuse("configuration.private_scope", name,
						tool+" maps "+name+" to "+label+", not to its registered private origin "+match.Origin, ExitBlock)
				}
				continue
			default:
				if private.Match("npm", strings.ToLower(name)).Lane != "none" {
					continue
				}
			}
		}
		picked, scope := pickRegistry(config, name)
		if picked == "" || canonicalRegistry(picked) {
			continue
		}
		key := scope
		if key == "" {
			key = "(default scope)"
		}
		if reported[key] {
			continue
		}
		reported[key] = true
		refuse("configuration.registry", stripCredentials(picked), "the package "+name+" resolves through a registry other than the canonical public one", 0)
	}
}

// memberBundleNonEmpty reports whether a member manifest's bundleDependencies
// or bundledDependencies field enables bundling (true, a non-empty array, or an
// unrecognised non-null value).
func memberBundleNonEmpty(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" || trimmed == "false" {
		return false
	}
	var list []any
	if json.Unmarshal(raw, &list) == nil {
		return len(list) > 0
	}
	return true
}
