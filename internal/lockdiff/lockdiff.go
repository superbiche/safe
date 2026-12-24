// Package lockdiff computes the registry-package delta between npm lockfiles.
package lockdiff

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"sort"
	"strings"
	"unicode"

	"github.com/superbiche/safe/internal/strictjson"
)

// Package identifies one registry package occurrence in an npm lockfile: what
// npm would fetch for it, not only what it is called. Two occurrences are the
// same artifact when the location and the hash are the same too (ticket 2563).
type Package struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Source    string `json:"source"`
	Integrity string `json:"integrity,omitempty"`
	// Host is the host of the resolved location, for the operator to read.
	Host string `json:"host,omitempty"`
	// Unbound is why the audit of the name and version does not speak for this
	// artifact, empty when it does. Compare leaves it empty: the command that
	// prints the difference fills it (projectlane.MarkUnaudited).
	Unbound string `json:"unbound,omitempty"`
	// CoveredBy is, for a member of a bundle, the artifact whose tarball carries
	// it ("name@version"), for the operator to read.
	CoveredBy string `json:"covered_by,omitempty"`
	// Resolved is the location as the lockfile writes it. It can carry
	// credentials, so it is compared and never printed.
	Resolved string `json:"-"`
	// Cover is what npm fetches for a member of a bundle, zero for an artifact
	// fetched on its own. Like Resolved it is compared and never printed.
	Cover Cover `json:"-"`
}

// SourceBundled is the source class of a member of a registry artifact's
// bundle: an entry with no location of its own, whose bytes are in the tarball
// of the artifact that covers it.
const SourceBundled = "bundled"

// Cover is the artifact whose tarball carries a member of a bundle, as the
// lockfile writes it, and the place of the member in it. The same child under
// another tarball is other bytes, whatever its own entry says (ticket 2601);
// under the same tarball installed in another directory it is the same.
type Cover struct {
	Name      string
	Version   string
	Resolved  string
	Integrity string
	Member    string
}

// sameBytes reports whether two equal entries stand for the same bytes. A
// registry artifact with no integrity, and what it carries, can be anything npm
// is served: nothing says it is what was fetched before.
func (p Package) sameBytes() bool {
	switch p.Source {
	case "registry":
		return p.Integrity != ""
	case SourceBundled:
		return p.Cover.Integrity != ""
	}
	return true
}

// Change records a package name whose sole old and new occurrences differ.
// From equals To when the version stays and what npm would fetch for it does
// not: another location, another hash, or no hash to compare.
type Change struct {
	Name      string `json:"name"`
	From      string `json:"from"`
	To        string `json:"to"`
	Source    string `json:"source"`
	Integrity string `json:"integrity,omitempty"`
	Host      string `json:"host,omitempty"`
	Unbound   string `json:"unbound,omitempty"`
	CoveredBy string `json:"covered_by,omitempty"`
	Resolved  string `json:"-"`
	Cover     Cover  `json:"-"`
}

// Diff is the versioned lockfile delta emitted by safe-core lockdiff.
type Diff struct {
	Schema  int       `json:"schema"`
	Added   []Package `json:"added"`
	Removed []Package `json:"removed"`
	Changed []Change  `json:"changed"`
}

// Entry is one .packages occurrence with the install path npm materializes it
// at, plus the fields that decide whether a real install materializes it at
// all. Load drops all of it; the reify lane needs every field to tell an
// artifact the delegated command would fetch from one it never will.
type Entry struct {
	Path string
	// CoverPath is the install path of the artifact whose tarball carries a
	// member of a bundle, empty for any other entry.
	CoverPath string
	Package   Package
	Link      bool
	Optional  bool
	Dev       bool
	OS        []string
	CPU       []string
}

// Load reads package occurrences using npm's default registry host.
func Load(path string) ([]Package, error) {
	return LoadWithRegistryHosts(path, nil)
}

// LoadWithRegistryHosts reads package occurrences from an npm lockfileVersion
// 2 or 3 .packages map. A HTTP(S) descriptor is a registry artifact only when
// its host is npm's default registry or one of registryHosts.
func LoadWithRegistryHosts(path string, registryHosts []string) ([]Package, error) {
	entries, err := LoadEntries(path, registryHosts)
	if err != nil {
		return nil, err
	}

	packages := make([]Package, 0, len(entries))
	for _, entry := range entries {
		if entry.Link {
			continue
		}
		packages = append(packages, entry.Package)
	}
	sort.Slice(packages, func(i, j int) bool {
		return packageLess(packages[i], packages[j])
	})
	return packages, nil
}

// LoadEntries reads the same .packages map as LoadWithRegistryHosts while
// keeping each entry's install path and install-decision fields. Link entries
// are returned carrying nothing but their path: npm never fetches them, so
// they are neither validated nor classified here.
func LoadEntries(path string, registryHosts []string) ([]Entry, error) {
	records, err := LoadRecords(path, registryHosts)
	if err != nil {
		return nil, err
	}
	byPath := make(map[string]int, len(records))
	for i, record := range records {
		byPath[record.Path] = i
	}
	loaded := make([]Entry, 0, len(records))
	for _, record := range records {
		if record.Link {
			loaded = append(loaded, Entry{Path: record.Path, Link: true})
			continue
		}
		pkg := Package{
			Name: record.Name, Version: record.Version, Source: record.Source, Integrity: record.Integrity,
			Host: HostOf(record.Resolved), Resolved: record.Resolved,
		}
		coverPath, err := cover(&pkg, record, records, byPath)
		if err != nil {
			return nil, fmt.Errorf("parse %q: .packages[%q] %w", path, record.Path, err)
		}
		loaded = append(loaded, Entry{
			Path:      record.Path,
			CoverPath: coverPath,
			Package:   pkg,
			Optional:  record.Optional,
			Dev:       record.Dev,
			OS:        record.OS,
			CPU:       record.CPU,
		})
	}
	return loaded, nil
}

// member reports whether the entry rides in another artifact's tarball: it is
// marked as bundled and names no location of its own.
func (r Record) member() bool { return r.InBundle && !r.Link && r.Resolved == "" }

// cover fills what a member of a registry artifact's bundle is compared by and
// returns the install path of that artifact. A member whose covering artifact
// is not in the lockfile, or is not a registry artifact, stays an entry of
// unknown source.
func cover(pkg *Package, record Record, records []Record, byPath map[string]int) (string, error) {
	if !record.member() {
		return "", nil
	}
	root, ok := CoveringPath(record.Path, func(path string) (bool, bool) {
		i, present := byPath[path]
		return present && records[i].member(), present
	})
	if !ok || records[byPath[root]].Source != "registry" {
		return "", nil
	}
	by := records[byPath[root]]
	if record.DeclaredName != "" {
		// The member is the package it declares to be: its directory can be an alias.
		if err := validatePackageName(record.DeclaredName); err != nil {
			return "", err
		}
		pkg.Name = record.DeclaredName
	}
	pkg.Source = SourceBundled
	pkg.Host = HostOf(by.Resolved)
	pkg.CoveredBy = by.Name + "@" + by.Version
	pkg.Cover = Cover{
		Name: by.Name, Version: by.Version, Resolved: by.Resolved, Integrity: by.Integrity,
		Member: strings.TrimPrefix(record.Path, by.Path+"/"),
	}
	return by.Path, nil
}

// CoveringPath walks up from the install path of a member of a bundle to the
// first entry that is not one itself: the artifact whose tarball carries the
// whole chain. member says, for an install path, whether the lockfile holds an
// entry there and whether that entry is a member.
func CoveringPath(path string, member func(path string) (isMember, present bool)) (string, bool) {
	const marker = "/node_modules/"
	for depth := 0; depth < 64; depth++ {
		i := strings.LastIndex(path, marker)
		if i < 0 {
			return "", false
		}
		path = path[:i]
		isMember, present := member(path)
		if !present {
			return "", false
		}
		if !isMember {
			return path, true
		}
	}
	return "", false
}

// Record is one .packages occurrence with every lockfile fact the project
// lane's artifact graph reads. LoadEntries reads the same entries through the
// same validation and keeps the subset the reify lane needs; the fields here
// that it drops (the resolved descriptor, bundling, an own shrinkwrap, a
// link's target and the install-path alias) are exactly the ones a binding
// decision cannot do without.
type Record struct {
	Path string
	// Name is the identity the audit vouches for: the registry name an alias
	// points at, else the install-path name. Alias is the install-path name
	// when it differs from Name, empty otherwise.
	Name  string
	Alias string
	// DeclaredName is the entry's own "name" member as written, whatever its
	// source class. LoadEntries ignores it for entries without a registry
	// descriptor; a reader that must know what a descriptor-less bundled entry
	// declares to be (a mount name can differ from the package's) reads it here.
	DeclaredName string
	Version      string
	Resolved     string
	Integrity    string
	// Source is the descriptor class: registry, git, file, remote or unknown.
	Source     string
	Link       bool
	LinkTarget string
	Optional   bool
	Dev        bool
	InBundle   bool
	// HasShrinkwrap is npm's own-shrinkwrap marker on the entry.
	HasShrinkwrap bool
	OS            []string
	CPU           []string
}

// LoadRecords reads the .packages map of an npm lockfileVersion 2 or 3 with
// the validation LoadEntries applies, keeping every fact of each entry. Link
// entries carry their path and target only: npm never fetches them.
func LoadRecords(path string, registryHosts []string) ([]Record, error) {
	return loadRecords(path, registryHosts, false)
}

// LoadRecordsAnyVersion is LoadRecords for a lockfile whose declared version is not
// judged: the package map, when there is one, is read whatever the version says, so that the
// safety checks on its entries (identity, link targets) never depend on a declared version.
func LoadRecordsAnyVersion(path string, registryHosts []string) ([]Record, error) {
	return loadRecords(path, registryHosts, true)
}

// ParseRecords reads the .packages map of an npm lockfileVersion 2 or 3 from
// exact bytes, returning the validated records and declared lockfileVersion.
func ParseRecords(data []byte, label string, registryHosts []string) ([]Record, int64, error) {
	entries, version, err := readPackagesMapBytes(data, label, false)
	if err != nil {
		return nil, 0, err
	}
	records, err := parseRecordsFromEntries(entries, label, registryHosts)
	if err != nil {
		return nil, 0, err
	}
	return records, version, nil
}

func loadRecords(path string, registryHosts []string, anyVersion bool) ([]Record, error) {
	entries, _, err := readPackagesMap(path, anyVersion)
	if err != nil {
		return nil, err
	}
	return parseRecordsFromEntries(entries, path, registryHosts)
}

func parseRecordsFromEntries(entries map[string]json.RawMessage, path string, registryHosts []string) ([]Record, error) {
	allowedRegistryHosts := registryHostSet(registryHosts)

	loaded := make([]Record, 0, len(entries))
	for key, raw := range entries {
		name, include := packageName(key)
		if !include {
			continue
		}

		if err := CheckEntry(raw); err != nil {
			return nil, fmt.Errorf("parse %q: .packages[%q]: %w", path, key, err)
		}
		var entry struct {
			Link          *bool           `json:"link"`
			Optional      *bool           `json:"optional"`
			Dev           *bool           `json:"dev"`
			InBundle      *bool           `json:"inBundle"`
			HasShrinkwrap *bool           `json:"hasShrinkwrap"`
			Name          string          `json:"name"`
			Version       string          `json:"version"`
			Resolved      json.RawMessage `json:"resolved"`
			Integrity     json.RawMessage `json:"integrity"`
			OS            json.RawMessage `json:"os"`
			CPU           json.RawMessage `json:"cpu"`
		}
		if err := json.Unmarshal(raw, &entry); err != nil {
			return nil, fmt.Errorf("parse %q: .packages[%q] must be an object", path, key)
		}
		if entry.Link != nil && *entry.Link {
			// A link's resolved that is not a string reads as no target, exactly as
			// LoadEntries always ignored it: the reify lane never reads a link's
			// target, and a reader it shares must not refuse what it accepted.
			target, _, _ := optionalString(entry.Resolved)
			loaded = append(loaded, Record{Path: key, Link: true, LinkTarget: target})
			continue
		}
		if entry.Version == "" {
			return nil, fmt.Errorf("parse %q: .packages[%q] is missing a string version", path, key)
		}
		resolved, resolvedPresent, err := optionalString(entry.Resolved)
		if err != nil {
			return nil, fmt.Errorf("parse %q: .packages[%q] resolved must be a string", path, key)
		}
		integrity, integrityPresent, err := optionalString(entry.Integrity)
		if err != nil || (integrityPresent && integrity == "") {
			return nil, fmt.Errorf("parse %q: .packages[%q] integrity must be a non-empty string", path, key)
		}
		source := sourceClass(resolved, resolvedPresent, allowedRegistryHosts)
		// npm records the REAL registry identity in .name when the install
		// path is an alias ("foo": "npm:real-pkg@1"). The audit must vouch
		// for that identity only when the descriptor is a registry artifact.
		// A non-registry descriptor can self-declare a registry name, but that
		// must not make an audit of that namesake vouch for its real source.
		alias := ""
		if source == "registry" && entry.Name != "" {
			if entry.Name != name {
				alias = name
			}
			name = entry.Name
		}
		if err := validatePackageName(name); err != nil {
			return nil, fmt.Errorf("parse %q: .packages[%q] %w", path, key, err)
		}
		if err := validateText("package version", entry.Version); err != nil {
			return nil, fmt.Errorf("parse %q: .packages[%q] %w", path, key, err)
		}
		if integrityPresent {
			if err := validateText("package integrity", integrity); err != nil {
				return nil, fmt.Errorf("parse %q: .packages[%q] %w", path, key, err)
			}
		}
		loaded = append(loaded, Record{
			Path:          key,
			Name:          name,
			Alias:         alias,
			DeclaredName:  entry.Name,
			Version:       entry.Version,
			Resolved:      resolved,
			Integrity:     integrity,
			Source:        source,
			Optional:      entry.Optional != nil && *entry.Optional,
			Dev:           entry.Dev != nil && *entry.Dev,
			InBundle:      entry.InBundle != nil && *entry.InBundle,
			HasShrinkwrap: entry.HasShrinkwrap != nil && *entry.HasShrinkwrap,
			OS:            stringList(entry.OS),
			CPU:           stringList(entry.CPU),
		})
	}

	sort.Slice(loaded, func(i, j int) bool {
		return loaded[i].Path < loaded[j].Path
	})
	return loaded, nil
}

// stringList reads npm's one-or-many spelling for os/cpu. An unreadable value
// reads as absent, which matches every platform: over-auditing an entry the
// real command may skip is the safe direction, and a lockfile shape this
// parser does not recognize must not silently exempt an artifact from audit.
func stringList(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err == nil {
		return many
	}
	var one string
	if err := json.Unmarshal(raw, &one); err == nil {
		return []string{one}
	}
	return nil
}

func packageName(key string) (string, bool) {
	if key == "" || !strings.Contains(key, "node_modules/") {
		return "", false
	}
	name := key[strings.LastIndex(key, "node_modules/")+len("node_modules/"):]
	return name, name != ""
}

func optionalString(raw json.RawMessage) (string, bool, error) {
	if len(raw) == 0 {
		return "", false, nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", false, err
	}
	return value, true, nil
}

func registryHostSet(registryHosts []string) map[string]struct{} {
	hosts := map[string]struct{}{"registry.npmjs.org": {}}
	for _, host := range registryHosts {
		host = strings.ToLower(strings.TrimSpace(host))
		if host != "" {
			hosts[host] = struct{}{}
		}
	}
	return hosts
}

func sourceClass(resolved string, present bool, registryHosts map[string]struct{}) string {
	if !present {
		return "unknown"
	}
	lower := strings.ToLower(resolved)
	switch {
	case strings.HasPrefix(lower, "git+"), strings.HasPrefix(lower, "ssh://"), strings.HasPrefix(lower, "git@"):
		return "git"
	case strings.HasPrefix(lower, "file:"):
		return "file"
	case strings.HasPrefix(lower, "registry.npmjs.org/"):
		// npm's lockfile format accepts this magic host-only default-registry
		// descriptor. It has no URL scheme but remains a registry artifact.
		return "registry"
	case strings.HasPrefix(lower, "http://"), strings.HasPrefix(lower, "https://"):
		parsed, err := url.Parse(resolved)
		if err == nil {
			if _, ok := registryHosts[strings.ToLower(parsed.Host)]; ok {
				return "registry"
			}
		}
		return "remote"
	default:
		// npm also permits hosted and other URL-like descriptors. Until a
		// source-aware audit exists, every non-empty unrecognized descriptor
		// is remote and therefore refused by the gate.
		return "remote"
	}
}

// HostOf is the host of a resolved location, in lower case and without any
// credentials; empty when the location is not a URL. npm's host-only spelling
// of its default registry ("registry.npmjs.org/...") names that registry.
func HostOf(resolved string) string {
	if strings.HasPrefix(strings.ToLower(resolved), "registry.npmjs.org/") {
		return "registry.npmjs.org"
	}
	if !strings.Contains(resolved, "://") {
		return ""
	}
	parsed, err := url.Parse(resolved)
	if err != nil {
		return ""
	}
	return strings.ToLower(parsed.Host)
}

func validateText(label, value string) error {
	if value == "" || strings.IndexFunc(value, func(r rune) bool {
		return unicode.IsControl(r) || unicode.IsSpace(r)
	}) >= 0 {
		return fmt.Errorf("has an invalid %s", label)
	}
	return nil
}

func validatePackageName(value string) error {
	if err := validateText("package name", value); err != nil {
		return err
	}
	if strings.HasPrefix(value, "@") {
		if strings.Count(value, "/") != 1 {
			return fmt.Errorf("has an invalid package name")
		}
	} else if strings.Contains(value, "/") {
		return fmt.Errorf("has an invalid package name")
	}
	return nil
}

// Compare returns a deterministic multiset delta. Identical occurrences are
// removed first; only one residual old and new occurrence for the same name
// is represented as a change. All other multiplicity is explicit additions or
// removals.
//
// Identical means the same bytes: the name, the version, the class of source,
// the resolved location and the integrity, and for a member of a bundle those
// of the artifact that covers it with its place in it: a child whose own entry
// did not change is introduced when its parent's tarball is another one. A
// registry entry with no integrity is identical to nothing, itself included:
// nothing says that what npm fetches for it today is what it fetched before, so
// the new lockfile introduces it, with what it carries. Any other entry with no
// resolved location (one npm wrote without it, a member whose covering artifact
// is not a registry artifact) is compared as it is written, and the reader of
// the tree refuses it when npm would fetch it.
func Compare(oldPackages, newPackages []Package) Diff {
	oldCounts := count(oldPackages)
	newCounts := count(newPackages)

	for pair, oldCount := range oldCounts {
		if !pair.sameBytes() {
			continue
		}
		if newCount := newCounts[pair]; newCount > 0 {
			common := min(oldCount, newCount)
			oldCounts[pair] -= common
			newCounts[pair] -= common
		}
	}

	oldByName := byName(oldCounts)
	newByName := byName(newCounts)
	allNames := make(map[string]struct{}, len(oldByName)+len(newByName))
	for name := range oldByName {
		allNames[name] = struct{}{}
	}
	for name := range newByName {
		allNames[name] = struct{}{}
	}

	diff := Diff{Schema: 1, Added: []Package{}, Removed: []Package{}, Changed: []Change{}}
	for name := range allNames {
		oldResidual := oldByName[name]
		newResidual := newByName[name]
		if len(oldResidual) == 1 && len(newResidual) == 1 {
			diff.Changed = append(diff.Changed, Change{
				Name: name, From: oldResidual[0].Version, To: newResidual[0].Version,
				Source: newResidual[0].Source, Integrity: newResidual[0].Integrity,
				Host: newResidual[0].Host, Resolved: newResidual[0].Resolved,
				CoveredBy: newResidual[0].CoveredBy, Cover: newResidual[0].Cover,
			})
			continue
		}
		diff.Removed = append(diff.Removed, oldResidual...)
		diff.Added = append(diff.Added, newResidual...)
	}

	sort.Slice(diff.Added, func(i, j int) bool {
		return packageLess(diff.Added[i], diff.Added[j])
	})
	sort.Slice(diff.Removed, func(i, j int) bool {
		return packageLess(diff.Removed[i], diff.Removed[j])
	})
	sort.Slice(diff.Changed, func(i, j int) bool {
		if diff.Changed[i].Name != diff.Changed[j].Name {
			return diff.Changed[i].Name < diff.Changed[j].Name
		}
		if diff.Changed[i].From != diff.Changed[j].From {
			return diff.Changed[i].From < diff.Changed[j].From
		}
		return diff.Changed[i].To < diff.Changed[j].To
	})
	return diff
}

func count(packages []Package) map[Package]int {
	counts := make(map[Package]int, len(packages))
	for _, pkg := range packages {
		counts[pkg]++
	}
	return counts
}

func byName(counts map[Package]int) map[string][]Package {
	result := make(map[string][]Package)
	for pkg, occurrences := range counts {
		for range occurrences {
			result[pkg.Name] = append(result[pkg.Name], pkg)
		}
	}
	for name := range result {
		sort.Slice(result[name], func(i, j int) bool {
			return packageLess(result[name][i], result[name][j])
		})
	}
	return result
}

func packageLess(a, b Package) bool {
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	if a.Version != b.Version {
		return a.Version < b.Version
	}
	if a.Source != b.Source {
		return a.Source < b.Source
	}
	if a.Integrity != b.Integrity {
		return a.Integrity < b.Integrity
	}
	if a.Resolved != b.Resolved {
		return a.Resolved < b.Resolved
	}
	return a.Cover.less(b.Cover)
}

func (c Cover) less(other Cover) bool {
	mine := [...]string{c.Name, c.Version, c.Member, c.Integrity, c.Resolved}
	theirs := [...]string{other.Name, other.Version, other.Member, other.Integrity, other.Resolved}
	for i := range mine {
		if mine[i] != theirs[i] {
			return mine[i] < theirs[i]
		}
	}
	return false
}

// EntryFields are the members of a lockfile entry that decide what is
// installed, where from and for whom. They are read by exact, case-sensitive
// name: an entry that carries a second spelling of one of them is refused.
// Unrelated npm members stay allowed.
var EntryFields = []string{
	"name", "version", "resolved", "integrity", "link", "inBundle", "hasShrinkwrap",
	"dev", "optional", "devOptional", "peer", "extraneous", "os", "cpu", "libc", "bin",
	"dependencies", "optionalDependencies", "peerDependencies", "devDependencies",
	"peerDependenciesMeta", "bundleDependencies", "bundledDependencies",
}

// IdentityFields are the scalar members of an entry that say what it is and
// where it came from. One that is present is never null: a null is not an
// absent member (npm reads the property as written), and treating it as one
// would let "absent" stand for a value somebody wrote.
var IdentityFields = []string{
	"name", "version", "resolved", "integrity", "link", "inBundle", "hasShrinkwrap",
	"dev", "optional", "devOptional", "peer", "extraneous",
}

// CheckEntry refuses a lockfile entry that carries a second spelling of one of
// its EntryFields or a null identity member. (Repeated members are refused for
// the whole document by the reader.) An entry that is not an object is the
// caller's error. Every entry goes through it, the root and the ones a loader
// goes on to skip included.
func CheckEntry(raw json.RawMessage) error {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return nil
	}
	if err := strictjson.RejectVariants(members, EntryFields...); err != nil {
		return err
	}
	for _, key := range IdentityFields {
		if value, ok := members[key]; ok && bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fmt.Errorf("member %q is null", key)
		}
	}
	return nil
}

// readPackagesMap reads and checks the lockfile document and returns its
// .packages map, the one reading every loader here shares.
func readPackagesMap(path string, anyVersion bool) (map[string]json.RawMessage, int64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, fmt.Errorf("read %q: %w", path, err)
	}
	return readPackagesMapBytes(data, path, anyVersion)
}

func readPackagesMapBytes(data []byte, path string, anyVersion bool) (map[string]json.RawMessage, int64, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	var root map[string]json.RawMessage
	if err := decoder.Decode(&root); err != nil {
		return nil, 0, fmt.Errorf("parse %q: invalid JSON: %w", path, err)
	}
	if root == nil {
		return nil, 0, fmt.Errorf("parse %q: lockfile must be a JSON object", path)
	}
	var extra any
	if err := decoder.Decode(&extra); err == nil {
		return nil, 0, fmt.Errorf("parse %q: lockfile contains multiple JSON documents", path)
	} else if err != io.EOF {
		return nil, 0, fmt.Errorf("parse %q: invalid trailing JSON: %w", path, err)
	}

	// Exact, case-sensitive members (npm reads them so): a repeated member or
	// a second spelling of one of the document's own fields would let this
	// reader and npm read two different lockfiles.
	if err := strictjson.RejectConflictMarkers(data); err != nil {
		return nil, 0, fmt.Errorf("parse %q: %w", path, err)
	}
	if err := strictjson.ExactDocument(data); err != nil {
		return nil, 0, fmt.Errorf("parse %q: %w", path, err)
	}
	if err := strictjson.RejectVariants(root, "lockfileVersion", "packages"); err != nil {
		return nil, 0, fmt.Errorf("parse %q: %w", path, err)
	}

	var lockfileVersion int64
	if !anyVersion {
		versionRaw, ok := root["lockfileVersion"]
		if !ok {
			return nil, 0, fmt.Errorf("parse %q: lockfileVersion is required", path)
		}
		if err := json.Unmarshal(versionRaw, &lockfileVersion); err != nil {
			return nil, 0, fmt.Errorf("parse %q: lockfileVersion must be a number", path)
		}
		if lockfileVersion == 1 {
			return nil, 0, fmt.Errorf("parse %q: lockfileVersion 1 is unsupported because it has no .packages map", path)
		}
		if lockfileVersion != 2 && lockfileVersion != 3 {
			return nil, 0, fmt.Errorf("parse %q: unsupported lockfileVersion %d (expected 2 or 3)", path, lockfileVersion)
		}
	}

	packagesRaw, ok := root["packages"]
	if !ok {
		return nil, 0, fmt.Errorf("parse %q: lockfileVersion %d requires a .packages map", path, lockfileVersion)
	}
	var entries map[string]json.RawMessage
	if err := json.Unmarshal(packagesRaw, &entries); err != nil || entries == nil {
		return nil, 0, fmt.Errorf("parse %q: .packages must be a JSON object", path)
	}
	// Every entry is held to the exact-name rules, the root and the entries
	// the loaders below skip (workspace members, anything outside node_modules)
	// included: what is skipped here is still read by npm.
	for key, raw := range entries {
		if err := CheckEntry(raw); err != nil {
			return nil, 0, fmt.Errorf("parse %q: .packages[%q]: %w", path, key, err)
		}
	}
	return entries, lockfileVersion, nil
}

// LocalPackage is a workspace member or in-project directory a link entry
// points at: the lockfile key that is not under node_modules.
type LocalPackage struct {
	Path    string
	Name    string
	Version string
}

// LoadLocalPackages returns the entries of the lockfile that are not under
// node_modules and that some link entry targets, by their key. Their version
// is what makes a workspace member's change visible in a difference.
func LoadLocalPackages(path string) ([]LocalPackage, error) {
	return loadLocalPackages(path, false)
}

// LoadLocalPackagesAnyVersion is LoadLocalPackages without judging the declared version.
func LoadLocalPackagesAnyVersion(path string) ([]LocalPackage, error) {
	return loadLocalPackages(path, true)
}

// ParseLocalPackages returns the workspace/local link-target entries from exact
// lockfile bytes, applying the same validation as LoadLocalPackages.
func ParseLocalPackages(data []byte, label string) ([]LocalPackage, error) {
	entries, _, err := readPackagesMapBytes(data, label, false)
	if err != nil {
		return nil, err
	}
	return parseLocalPackagesFromEntries(entries, label)
}

func loadLocalPackages(path string, anyVersion bool) ([]LocalPackage, error) {
	entries, _, err := readPackagesMap(path, anyVersion)
	if err != nil {
		return nil, err
	}
	return parseLocalPackagesFromEntries(entries, path)
}

func parseLocalPackagesFromEntries(entries map[string]json.RawMessage, path string) ([]LocalPackage, error) {
	targets := map[string]struct{}{}
	for key, raw := range entries {
		if _, include := packageName(key); !include {
			continue
		}
		if CheckEntry(raw) != nil {
			continue
		}
		var link struct {
			Link     *bool           `json:"link"`
			Resolved json.RawMessage `json:"resolved"`
		}
		if json.Unmarshal(raw, &link) != nil || link.Link == nil || !*link.Link {
			continue
		}
		if target, _, _ := optionalString(link.Resolved); target != "" {
			targets[target] = struct{}{}
		}
	}
	var locals []LocalPackage
	for target := range targets {
		raw, ok := entries[target]
		if !ok {
			continue
		}
		if err := CheckEntry(raw); err != nil {
			return nil, fmt.Errorf("parse %q: .packages[%q]: %w", path, target, err)
		}
		var entry struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		}
		if json.Unmarshal(raw, &entry) != nil {
			continue
		}
		name := entry.Name
		if name == "" {
			name = target[strings.LastIndex(target, "/")+1:]
		}
		locals = append(locals, LocalPackage{Path: target, Name: name, Version: entry.Version})
	}
	sort.Slice(locals, func(i, j int) bool { return locals[i].Path < locals[j].Path })
	return locals, nil
}
