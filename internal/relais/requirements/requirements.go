// Package requirements extracts the restrictions that a project and its
// currently locked packages put on one dependency, from manifest and lock
// bytes that the caller has already read and bounded.
//
// It reads no file, parses no version and decides no range. Expressions are
// returned as written. A relationship this package cannot describe with
// expressions alone is reported as an Issue, which the caller treats as a hold.
// The client-side resolver remains the authority on the complete new lock.
package requirements

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/relais/ranges"
	"github.com/superbiche/safe/internal/strictjson"
)

// Ecosystems accepted by Parse.
const (
	Composer = "composer"
	NPM      = "npm"
)

// Parse errors never carry document content.
var (
	ErrEcosystem = errors.New("unsupported ecosystem")
	ErrManifest  = errors.New("invalid or unsupported manifest")
	ErrLock      = errors.New("invalid or unsupported lockfile")
)

// Issues. When several apply, the first in byte order is reported.
// IssueAbsent is reported only when no other issue explains the absence.
const (
	IssueAbsent         = "target_absent"             // not in the lock
	IssueAlias          = "target_alias"              // aliased from or to another name or version
	IssueBundled        = "target_bundled"            // shipped inside another package
	IssueLocal          = "target_local"              // path, link or workspace package
	IssueProject        = "target_is_project"         // the project itself
	IssueProvided       = "target_provided"           // another package provides it
	IssueReplaced       = "target_replaced"           // another package replaces it
	IssueProvides       = "target_provides_required"  // it stands in for another restricted name
	IssueSelf           = "target_requires_itself"    // a locked copy depends on its own name
	IssueVersions       = "target_version_ambiguous"  // several or unstated locked versions
	IssueName           = "ambiguous_name"            // spelled twice in one Composer map
	IssueLocalParent    = "local_parent_ambiguous"    // restricted by an npm local package
	IssueParentMissing  = "parent_target_missing"     // a parent cannot see a locked copy
	IssueRootScope      = "root_scope_ambiguous"      // in several npm project fields
	IssueRootLock       = "root_lock_mismatch"        // manifest and lock, or lock sections, disagree
	IssueParentVersion  = "parent_version_constraint" // self.version
	IssueOverride       = "unsupported_override"      // named by npm overrides
	IssueUnsupportedURL = "unsupported_spec"          // npm spec that is not a registry range or tag
)

// Rule is one direct requirement of the project that an update may edit.
type Rule struct {
	Section, Expression string
}

// Requirements are the restrictions on one dependency. Require and Conflict
// are sorted and hold each expression once.
type Requirements struct {
	Root     []Rule   // direct project fields, in section order
	Require  []string // locked parents and project peer requirements
	Conflict []string // project and locked parent conflicts
	Issue    string   // nonempty means hold
}

type kind int

const (
	kindRoot kind = iota
	kindRequire
	kindConflict
)

type edge struct {
	kind                        kind
	parent, section, expression string
	prod                        bool
}

// standIn is a name that a Composer package replaces or provides.
type standIn struct {
	name, relation, version string
}

type locked struct {
	version  string
	dev      bool
	multiple bool // distinct versions under the same npm install name
}

// Missing is a required edge with no visible target. Parent is the npm
// installation path or the canonical Composer name (empty at the root).
// Treat a changed expression as a new requirement on the same parent.
type Missing struct {
	Name, Parent, Section string
	expression            string
}

// Index holds the relationships of one manifest and lock. It keeps no
// reference to the input bytes and is safe for concurrent reads.
type Index struct {
	edges    map[string][]edge
	npmAt    map[string][]edge // incoming edges grouped by resolved installation path
	locked   map[string]locked
	standIns map[string][]standIn
	issues   map[string]string
	missing  map[Missing]bool
	supplied map[string]bool // Composer root, replacements and virtual packages
}

// Parse reads a composer.json with its composer.lock, or a package.json with
// its package-lock.json at version 2 or 3.
func Parse(eco string, manifest, lock []byte) (*Index, error) {
	if eco != Composer && eco != NPM {
		return nil, ErrEcosystem
	}
	root, ok := document(eco, manifest)
	if !ok {
		return nil, ErrManifest
	}
	lockRoot, ok := document(eco, lock)
	if !ok {
		return nil, ErrLock
	}
	x := &Index{
		edges:    map[string][]edge{},
		locked:   map[string]locked{},
		standIns: map[string][]standIn{},
		issues:   map[string]string{},
		missing:  map[Missing]bool{},
	}
	var err error
	if eco == Composer {
		err = x.composer(root, lockRoot)
	} else {
		err = x.npm(root, lockRoot)
	}
	if err != nil {
		return nil, err
	}
	return x, nil
}

// For returns the restrictions on a name already canonicalized by the caller.
// The result shares no memory with the index.
func (x *Index) For(name string) Requirements {
	return x.restrictions(name, "", false)
}

// ForOccurrence returns restrictions for a physical lock entry. Unlike
// choosing a version by name, checking an npm lock can distinguish an
// ancestor's copy from a nested copy. Composer locks one copy per name.
func (x *Index) ForOccurrence(name, path string) Requirements {
	return x.restrictions(name, path, false)
}

// MissingSince returns only newly unresolved edges. The caller must not
// publish their names, paths or expressions. Order is unspecified.
func (x *Index) MissingSince(base *Index) []Missing {
	var out []Missing
	for edge := range x.missing {
		if !base.missing[edge] {
			out = append(out, edge)
		}
	}
	return out
}

// HasContracts reports Composer names provided or replaced by this package.
func (x *Index) HasContracts(name string) bool { return len(x.standIns[name]) != 0 }

// ForDistribution compares locked virtual dependencies with the actual
// manifest in an authenticated Composer ZIP. A package version such as 7.1
// must never be compared directly to a provided API version such as 1.0.
func (x *Index) ForDistribution(name string, manifest []byte) Requirements {
	mismatch := Requirements{Issue: "provider_contract_mismatch"}
	doc, ok := document(Composer, manifest)
	if !ok || !doc.exact("name", "provide", "replace") {
		return mismatch
	}
	pkg, ok := doc.text("name")
	if !ok || strings.ToLower(pkg) != name {
		return mismatch
	}
	expected := map[standIn]bool{}
	for _, s := range x.standIns[name] {
		if expected[s] {
			return mismatch
		}
		expected[s] = true
	}
	for _, relation := range []string{"provide", "replace"} {
		links, ok := doc.links(relation, true)
		if !ok {
			return mismatch
		}
		for key, version := range links {
			key = strings.ToLower(key)
			if key == name || !strings.Contains(key, "/") {
				continue
			}
			s := standIn{key, relation, version}
			if !expected[s] {
				return mismatch
			}
			delete(expected, s)
		}
	}
	if len(expected) != 0 {
		return mismatch
	}
	return x.restrictions(name, "", true)
}

func (x *Index) restrictions(name, path string, authenticated bool) Requirements {
	if x == nil {
		return Requirements{Issue: IssueAbsent}
	}
	var out Requirements
	issue := x.issues[name]
	hold := func(code string) { issue = first(issue, code) }
	target, present := x.locked[name]
	edges := x.edges[name]
	if x.npmAt != nil && path != "" {
		edges = x.npmAt[path]
	} else if target.multiple {
		hold(IssueVersions)
	}
	for _, e := range edges {
		if e.parent == name {
			if e.kind == kindRequire {
				hold(IssueSelf)
			}
			continue
		}
		if e.kind != kindConflict && e.prod && present && target.dev {
			hold(IssueRootLock)
		}
		switch e.kind {
		case kindRoot:
			out.Root = append(out.Root, Rule{e.section, e.expression})
		case kindRequire:
			out.Require = append(out.Require, e.expression)
		case kindConflict:
			out.Conflict = append(out.Conflict, e.expression)
		}
	}
	// A package replacing a name at its own version is bound by every
	// restriction on that name. Any other stand-in needs a range decision.
	for _, s := range x.standIns[name] {
		for _, e := range x.edges[s.name] {
			if e.parent == name {
				continue
			}
			if s.relation != "replace" || s.version != "self.version" {
				version, exact := ranges.Pin(Composer, s.version)
				ok, known := ranges.Match(Composer, e.expression, version)
				if !authenticated || !exact || !known || ok == (e.kind == kindConflict) ||
					e.kind != kindConflict && e.prod && target.dev {
					hold(IssueProvides)
				}
				continue
			}
			if special := composerIssue(e.expression); special != "" {
				hold(special)
			}
			if e.kind == kindConflict {
				out.Conflict = append(out.Conflict, e.expression)
			} else {
				out.Require = append(out.Require, e.expression)
			}
		}
	}
	if !present && issue == "" {
		issue = IssueAbsent
	}
	slices.SortFunc(out.Root, func(a, b Rule) int {
		if c := slices.Index(rootSections, a.Section) - slices.Index(rootSections, b.Section); c != 0 {
			return c
		}
		return strings.Compare(a.Expression, b.Expression)
	})
	slices.Sort(out.Require)
	slices.Sort(out.Conflict)
	out.Require = slices.Compact(out.Require)
	out.Conflict = slices.Compact(out.Conflict)
	out.Issue = issue
	return out
}

// Version returns the locked spelling. Only use it with a restriction set
// without an Issue, which rules out ambiguous versions and aliases.
func (x *Index) Version(name string) string {
	return x.locked[name].version
}

var rootSections = []string{
	"require", "require-dev",
	"dependencies", "devDependencies", "optionalDependencies",
}

func first(a, b string) string {
	if a == "" || b < a {
		return b
	}
	return a
}

func (x *Index) flag(name, code string) { x.issues[name] = first(x.issues[name], code) }

func (x *Index) add(name string, e edge) { x.edges[name] = append(x.edges[name], e) }

// Composer

var (
	composerFields = []string{"name", "version", "require", "require-dev", "conflict", "replace", "provide", "dist", "source"}
	inlineAlias    = regexp.MustCompile(`(?i)\sas\s`)
)

func (x *Index) composer(manifest, lock object) error {
	x.supplied = map[string]bool{}
	if !manifest.exact(composerFields...) {
		return ErrManifest
	}
	name, ok := manifest.text("name")
	if !ok {
		return ErrManifest
	}
	if name != "" {
		x.flag(strings.ToLower(name), IssueProject)
		x.supplied[strings.ToLower(name)] = true
	}
	if !x.composerLinks(manifest, "", "require", kindRoot, true) ||
		!x.composerLinks(manifest, "", "require-dev", kindRoot, false) ||
		!x.composerRelations(manifest, "") {
		return ErrManifest
	}

	if !lock.exact("packages", "packages-dev", "aliases") {
		return ErrLock
	}
	for _, section := range []string{"packages", "packages-dev"} {
		entries, ok := objects(lock[section])
		if !ok {
			return ErrLock
		}
		for _, entry := range entries {
			if !x.composerPackage(entry, section == "packages-dev") {
				return ErrLock
			}
		}
	}
	if raw, found := lock["aliases"]; found {
		entries, ok := objects(raw)
		if !ok {
			return ErrLock
		}
		for _, entry := range entries {
			name, ok := entry.text("package")
			if !ok || name == "" || !entry.exact("package") {
				return ErrLock
			}
			x.flag(strings.ToLower(name), IssueAlias)
		}
	}
	// All providers must be known before checking requirements. Platform
	// requirements (php, ext-*, etc.) are not packages in the lock.
	for name, edges := range x.edges {
		if _, ok := x.locked[name]; ok || x.supplied[name] || !strings.Contains(name, "/") {
			continue
		}
		for _, e := range edges {
			if e.kind != kindConflict {
				x.missing[Missing{name, e.parent, e.section, e.expression}] = true
			}
		}
	}
	return nil
}

func (x *Index) composerPackage(entry object, dev bool) bool {
	if !entry.exact(composerFields...) {
		return false
	}
	name, okName := entry.text("name")
	version, okVersion := entry.text("version")
	name = strings.ToLower(name)
	vendor, project, slash := strings.Cut(name, "/")
	if !okName || !okVersion || version == "" ||
		!slash || vendor == "" || project == "" || strings.Contains(project, "/") {
		return false
	}
	if _, duplicate := x.locked[name]; duplicate {
		return false
	}
	x.locked[name] = locked{version: version, dev: dev}
	for _, field := range []string{"dist", "source"} {
		raw, found := entry[field]
		if !found || isNull(raw) {
			continue
		}
		origin, ok := decode(raw)
		if !ok || !origin.exact("type") {
			return false
		}
		transport, ok := origin.text("type")
		if !ok {
			return false
		}
		if strings.EqualFold(transport, "path") {
			x.flag(name, IssueLocal)
		}
	}
	return x.composerLinks(entry, name, "require", kindRequire, !dev) &&
		x.composerRelations(entry, name)
}

func (x *Index) composerLinks(from object, parent, section string, k kind, prod bool) bool {
	links, ok := from.links(section, true)
	if !ok {
		return false
	}
	seen := map[string]bool{}
	for key, expression := range links {
		name := strings.ToLower(key)
		if seen[name] {
			x.flag(name, IssueName)
		}
		seen[name] = true
		if code := composerIssue(expression); code != "" && name != parent {
			x.flag(name, code)
		}
		x.add(name, edge{k, parent, section, expression, prod})
	}
	return true
}

// composerRelations reads the fields that mean the same thing in the project
// and in a locked package.
func (x *Index) composerRelations(from object, parent string) bool {
	if !x.composerLinks(from, parent, "conflict", kindConflict, false) {
		return false
	}
	for _, relation := range []struct{ section, issue string }{
		{"replace", IssueReplaced}, {"provide", IssueProvided},
	} {
		links, ok := from.links(relation.section, true)
		if !ok {
			return false
		}
		for key, expression := range links {
			name := strings.ToLower(key)
			if name == parent {
				continue
			}
			x.flag(name, relation.issue)
			x.supplied[name] = true
			// Names without a vendor are platform packages such as ext-mbstring.
			if parent != "" && strings.Contains(name, "/") {
				x.standIns[parent] = append(x.standIns[parent], standIn{
					name, relation.section, expression,
				})
			}
		}
	}
	return true
}

func composerIssue(expression string) string {
	if strings.Contains(strings.ToLower(expression), "self.version") {
		return IssueParentVersion
	}
	if inlineAlias.MatchString(expression) {
		return IssueAlias
	}
	return ""
}

// npm

var (
	npmSections = []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"}
	npmFields   = append([]string{"name", "version", "link", "inBundle", "hasShrinkwrap", "overrides"}, npmSections...)
)

func (x *Index) npm(manifest, lock object) error {
	x.npmAt = make(map[string][]edge)
	if !manifest.exact(npmFields...) {
		return ErrManifest
	}
	name, ok := manifest.text("name")
	if !ok {
		return ErrManifest
	}
	if name != "" {
		x.flag(name, IssueProject)
	}
	if raw, found := manifest["overrides"]; found && !x.npmOverrides(raw) {
		return ErrManifest
	}

	var version int
	if !lock.exact("lockfileVersion", "packages") ||
		json.Unmarshal(lock["lockfileVersion"], &version) != nil || (version != 2 && version != 3) {
		return ErrLock
	}
	rawPackages, ok := decode(lock["packages"])
	if !ok {
		return ErrLock
	}
	packages := make(map[string]object, len(rawPackages))
	for path, raw := range rawPackages {
		entry, ok := decode(raw)
		if !ok || !entry.exact(npmFields...) {
			return ErrLock
		}
		packages[path] = entry
	}
	lockRoot, ok := packages[""]
	if !ok {
		return ErrLock
	}
	if err := x.npmRoot(manifest, lockRoot, packages); err != nil {
		return err
	}
	for path, entry := range packages {
		if path != "" && !x.npmPackage(path, entry, packages) {
			return ErrLock
		}
	}
	return nil
}

func (x *Index) npmRoot(manifest, lockRoot object, packages map[string]object) error {
	direct := map[string]bool{}
	optional, _ := manifest.links("optionalDependencies", false) // validated below
	for _, section := range npmSections {
		declared, ok := manifest.links(section, false)
		if !ok {
			return ErrManifest
		}
		recorded, ok := lockRoot.links(section, false)
		if !ok {
			return ErrLock
		}
		for name := range recorded {
			if _, found := declared[name]; !found {
				x.flag(name, IssueRootLock)
			}
		}
		for name, expression := range declared {
			if other, found := recorded[name]; !found || other != expression {
				x.flag(name, IssueRootLock)
			}
			k := kindRoot
			if section == "peerDependencies" {
				k = kindRequire
			} else {
				if direct[name] {
					x.flag(name, IssueRootScope)
				}
				direct[name] = true
			}
			_, overridden := optional[name]
			required := section == "dependencies" && !overridden || section == "devDependencies"
			x.npmEdge(name, edge{kind: k, section: section, expression: expression}, "", required, packages)
		}
	}
	return nil
}

func (x *Index) npmPackage(path string, entry object, packages map[string]object) bool {
	link, okLink := entry.flag("link")
	bundled, okBundle := entry.flag("inBundle")
	_, okShrinkwrap := entry.flag("hasShrinkwrap")
	version, okVersion := entry.text("version")
	declared, okName := entry.text("name")
	if !okLink || !okBundle || !okShrinkwrap || !okVersion || !okName {
		return false
	}
	name, installed, ok := npmPathName(path)
	if !ok {
		return false
	}
	switch {
	case !installed:
		if declared != "" {
			name = declared
		}
		x.flag(name, IssueLocal)
	case link:
		x.flag(name, IssueLocal)
	case declared != "" && declared != name:
		x.flag(name, IssueAlias)
		x.flag(declared, IssueAlias)
	}
	if bundled || insideShrinkwrap(path, packages) {
		x.flag(name, IssueBundled)
	}
	if !link && version == "" {
		x.flag(name, IssueVersions)
	}
	if previous, found := x.locked[name]; !found || !link {
		x.locked[name] = locked{version: version, multiple: previous.multiple || found && previous.version != version}
	}

	parent := name
	if declared != "" {
		parent = declared
	}
	optional, _ := entry.links("optionalDependencies", false) // validated below
	for _, section := range npmSections {
		links, ok := entry.links(section, false)
		if !ok {
			return false
		}
		if installed && section == "devDependencies" {
			continue
		}
		for dependency, expression := range links {
			if !installed {
				x.flag(dependency, IssueLocalParent)
			}
			_, overridden := optional[dependency]
			x.npmEdge(dependency, edge{kind: kindRequire, parent: parent, section: section, expression: expression},
				path, section == "dependencies" && !overridden, packages)
		}
	}
	return true
}

// npmEdge records one dependency. A required one must resolve to a locked copy
// by the lookup that Node performs from the parent's directory upwards.
func (x *Index) npmEdge(name string, e edge, from string, required bool, packages map[string]object) {
	x.add(name, e)
	if actual, ok := npmAlias(e.expression); ok {
		x.flag(name, IssueAlias)
		x.flag(actual, IssueAlias)
	} else if strings.ContainsAny(e.expression, `:/\`) {
		x.flag(name, IssueUnsupportedURL)
	}
	for directory := from; ; directory = parentDirectory(directory) {
		candidate := "node_modules/" + name
		if directory != "" {
			candidate = directory + "/" + candidate
		}
		if _, found := packages[candidate]; found {
			x.npmAt[candidate] = append(x.npmAt[candidate], e)
			return
		}
		if directory == "" {
			if required {
				x.flag(name, IssueParentMissing)
				x.missing[Missing{name, from, e.section, e.expression}] = true
			}
			return
		}
	}
}

// npmOverrides flags every name an override mentions. An override of another
// package does not change what the locked copy of that package requires.
func (x *Index) npmOverrides(raw json.RawMessage) bool {
	members, ok := decode(raw)
	if !ok {
		return false
	}
	for key, value := range members {
		x.flag(npmSpecName(key), IssueOverride)
		if text, ok := stringValue(value); ok {
			if actual, aliased := npmAlias(text); aliased {
				x.flag(actual, IssueOverride)
			}
		} else if !x.npmOverrides(value) {
			return false
		}
	}
	return true
}

// npmPathName returns the directory name of a lock entry, and whether it is an
// installed package as opposed to a local one.
func npmPathName(path string) (name string, installed, ok bool) {
	const marker = "/node_modules/"
	i := strings.LastIndex("/"+path, marker)
	if i < 0 {
		name = path[strings.LastIndexByte(path, '/')+1:]
		return name, false, name != ""
	}
	name = path[i+len(marker)-1:]
	base := name
	if strings.HasPrefix(name, "@") {
		scope, rest, found := strings.Cut(name, "/")
		if !found || scope == "@" {
			return "", true, false
		}
		base = rest
	}
	return name, true, base != "" && !strings.Contains(base, "/")
}

// parentDirectory returns the directory whose node_modules holds path, or ""
// for the project.
func parentDirectory(path string) string {
	if i := strings.LastIndex(path, "/node_modules/"); i >= 0 {
		return path[:i]
	}
	return ""
}

func insideShrinkwrap(path string, packages map[string]object) bool {
	for path = parentDirectory(path); path != ""; path = parentDirectory(path) {
		if set, _ := packages[path].flag("hasShrinkwrap"); set {
			return true
		}
	}
	return false
}

func npmAlias(expression string) (string, bool) {
	expression = strings.TrimSpace(expression)
	if len(expression) < 4 || !strings.EqualFold(expression[:4], "npm:") {
		return "", false
	}
	return npmSpecName(expression[4:]), true
}

// npmSpecName returns the name of name@range, where name may be scoped.
func npmSpecName(spec string) string {
	if len(spec) > 1 {
		if i := strings.IndexByte(spec[1:], '@'); i >= 0 {
			return spec[:i+1]
		}
	}
	return spec
}

// JSON

type object map[string]json.RawMessage

func document(eco string, raw []byte) (object, bool) {
	if !utf8.Valid(raw) || eco == NPM && strictjson.RejectConflictMarkers(raw) != nil {
		return nil, false
	}
	members, err := strictjson.ParseObject(raw)
	return members, err == nil
}

// decode reads an object inside a document that document has checked.
func decode(raw json.RawMessage) (object, bool) {
	var members object
	err := json.Unmarshal(raw, &members)
	return members, err == nil && members != nil
}

func objects(raw json.RawMessage) ([]object, bool) {
	var entries []object
	if json.Unmarshal(raw, &entries) != nil || entries == nil {
		return nil, false
	}
	return entries, !slices.ContainsFunc(entries, func(o object) bool { return o == nil })
}

func (o object) exact(names ...string) bool {
	return strictjson.RejectVariants(o, names...) == nil
}

func stringValue(raw json.RawMessage) (string, bool) {
	var value *string
	if json.Unmarshal(raw, &value) != nil || value == nil {
		return "", false
	}
	return *value, true
}

// text reads an optional string. An absent member is the empty string.
func (o object) text(name string) (string, bool) {
	raw, found := o[name]
	if !found {
		return "", true
	}
	return stringValue(raw)
}

// flag reads an optional boolean. An absent member is false.
func (o object) flag(name string) (value, ok bool) {
	raw, found := o[name]
	if !found {
		return false, true
	}
	if isNull(raw) {
		return false, false
	}
	err := json.Unmarshal(raw, &value)
	return value, err == nil
}

// links reads an optional map of names to expressions. PHP writes an empty map
// as an empty list, which Composer accepts.
func (o object) links(name string, emptyList bool) (map[string]string, bool) {
	raw, found := o[name]
	if !found {
		return nil, true
	}
	if emptyList {
		var list []json.RawMessage
		if json.Unmarshal(raw, &list) == nil && list != nil && len(list) == 0 {
			return nil, true
		}
	}
	members, ok := decode(raw)
	if !ok {
		return nil, false
	}
	links := make(map[string]string, len(members))
	for key, value := range members {
		expression, ok := stringValue(value)
		if !ok || key == "" {
			return nil, false
		}
		links[key] = expression
	}
	return links, true
}

func isNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}
