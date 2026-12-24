// Package yarn is Yarn Berry's half of the project lane.
package yarn

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/yamlsubset"
)

// lockfile is a yarn.lock of Yarn Berry.
type lockfile struct {
	// version is 0 for an empty file.
	version  int
	cacheKey string
	entries  []*entry
	// by finds an entry by one of its descriptors, name@range, and at by its
	// locator.
	by, at map[string]*entry
}

// entry is one package of the lockfile, or one workspace.
type entry struct {
	// descriptors are what the entry answers for.
	descriptors []descriptor
	// name and reference are the two halves of its resolution, and locator the
	// whole of it.
	name, reference, locator string
	version                  string
	dependencies             []descriptor
	// optional are the dependencies whose absence is no error.
	optional map[string]bool
	// checksum is that of Yarn's own archive of the package, as
	// <cacheKey>/<sha512>: empty when the lockfile has none.
	checksum   string
	conditions string
}

type descriptor struct{ name, rng string }

func (d descriptor) String() string { return d.name + "@" + d.rng }

func (e *entry) workspace() (dir string, is bool) {
	dir, is = strings.CutPrefix(e.reference, "workspace:")
	if dir == "." {
		dir = ""
	}
	return dir, is
}

// errLegacy is a lockfile of Yarn Classic.
var errLegacy = errors.New("it is a lockfile of Yarn Classic")

// errConflict is a lockfile with the marks of an unfinished merge.
var errConflict = errors.New("it holds the marks of an unfinished merge")

var (
	conflictMark = regexp.MustCompile(`(?m)^(<<<<<<<|>>>>>>>) `)
	legacyMark   = regexp.MustCompile(`(?m)^# yarn lockfile v1\r?$`)
	checksumForm = regexp.MustCompile(`\A(?:([0-9]+(?:c[0-9a-z]+)?)/)?([0-9a-f]{128})\z`)
	cacheKeyForm = regexp.MustCompile(`\A[0-9]+(?:c[0-9a-z]+)?\z`)
)

// entryFields are the members an entry can have. One safe does not know could
// change what Yarn installs.
var entryFields = []string{"version", "resolution", "dependencies", "peerDependencies", "dependenciesMeta", "peerDependenciesMeta", "bin", "checksum", "conditions", "languageName", "linkType"}

// readLockfile reads a yarn.lock of any version of Yarn Berry. Yarn lets a
// later key take the place of an earlier one and an unknown member pass; here
// both are errors, so that what is judged is what Yarn reads.
func readLockfile(raw []byte) (*lockfile, error) {
	switch {
	case conflictMark.Match(raw):
		return nil, errConflict
	case legacyMark.Match(raw):
		return nil, errLegacy
	}
	doc, err := oneDocument(raw)
	if err != nil {
		return nil, err
	}
	if doc.Empty() {
		// An empty file marks the root of a new project.
		return &lockfile{by: map[string]*entry{}, at: map[string]*entry{}}, nil
	}
	meta := doc.Get("__metadata")
	if meta == nil {
		return nil, errors.New("it has no __metadata")
	}
	lock := &lockfile{by: map[string]*entry{}, at: map[string]*entry{}}
	if lock.version, err = strconv.Atoi(meta.Get("version").String()); err != nil || lock.version < 1 {
		return nil, errors.New("its __metadata has no version that is a number")
	}
	if key := meta.Get("cacheKey"); key != nil {
		if lock.cacheKey = key.String(); !cacheKeyForm.MatchString(lock.cacheKey) {
			return nil, errors.New("its cacheKey is not one")
		}
	}
	for _, key := range doc.Keys {
		if key == "__metadata" {
			continue
		}
		e, err := lock.entry(key, doc.Get(key))
		if err != nil {
			return nil, fmt.Errorf("the entry %.80q: %w", key, err)
		}
		if lock.at[e.locator] != nil {
			return nil, fmt.Errorf("two entries for %.80q", e.locator)
		}
		lock.at[e.locator] = e
		for _, d := range e.descriptors {
			if lock.by[d.String()] != nil {
				return nil, fmt.Errorf("two entries for %.80q", d.String())
			}
			lock.by[d.String()] = e
		}
		lock.entries = append(lock.entries, e)
	}
	return lock, nil
}

// oneDocument reads a file of Yarn, which holds one map.
func oneDocument(raw []byte) (*yamlsubset.Node, error) {
	documents, err := yamlsubset.Parse(raw)
	switch {
	case err != nil:
		return nil, err
	case len(documents) != 1 || documents[0].Kind != yamlsubset.Map && !documents[0].Empty():
		return nil, errors.New("it is not one map")
	}
	return documents[0], nil
}

func (lock *lockfile) entry(key string, from *yamlsubset.Node) (*entry, error) {
	if from.Kind != yamlsubset.Map {
		return nil, errors.New("it is not a map")
	}
	for _, name := range from.Keys {
		if !slices.Contains(entryFields, name) {
			return nil, fmt.Errorf("a member safe does not know (%.40q)", name)
		}
	}
	e := &entry{}
	for _, one := range strings.Split(key, ",") {
		d, ok := splitIdent(strings.Trim(one, " "))
		if !ok {
			return nil, errors.New("a key that names no package")
		}
		e.descriptors = append(e.descriptors, d)
	}
	texts := map[string]string{}
	for _, name := range []string{"version", "resolution", "checksum", "conditions", "linkType"} {
		value := from.Get(name)
		if value != nil && value.Kind != yamlsubset.Scalar {
			return nil, fmt.Errorf("its %s is not a text", name)
		}
		texts[name] = value.String()
	}
	resolution, ok := splitIdent(texts["resolution"])
	if !ok || resolution.rng == "" {
		return nil, errors.New("a resolution that names no package")
	}
	e.name, e.reference, e.locator = resolution.name, resolution.rng, texts["resolution"]
	e.version, e.conditions = texts["version"], texts["conditions"]
	if e.version == "" {
		return nil, errors.New("no version")
	}
	if text := texts["checksum"]; text != "" {
		parts := checksumForm.FindStringSubmatch(text)
		if parts == nil {
			return nil, errors.New("a checksum that is not one")
		}
		// An old lockfile writes the digest alone, and the key once for all.
		if parts[1] == "" {
			parts[1] = lock.cacheKey
		}
		e.checksum = parts[1] + "/" + parts[2]
	}
	if dependencies := from.Get("dependencies"); dependencies != nil {
		if dependencies.Kind != yamlsubset.Map {
			return nil, errors.New("its dependencies are not a map")
		}
		for _, name := range dependencies.Keys {
			value := dependencies.Get(name)
			if value.Kind != yamlsubset.Scalar || !projectlane.ValidPackageName(name) {
				return nil, errors.New("a dependency that is not `name: range`")
			}
			e.dependencies = append(e.dependencies, descriptor{name, value.Text})
		}
	}
	e.optional = map[string]bool{}
	if meta := from.Get("dependenciesMeta"); meta != nil {
		for _, name := range meta.Keys {
			if meta.Get(name, "optional").String() == "true" {
				e.optional[name] = true
			}
		}
	}
	// The version beside a resolution is what tools read, the one inside it
	// what Yarn fetches.
	if version, _, ok := e.registry(); ok && version != e.version {
		return nil, errors.New("its version is not the one of its resolution")
	}
	return e, nil
}

// splitIdent splits name@rest after the scope.
func splitIdent(text string) (descriptor, bool) {
	at := strings.Index(text[min(len(text), 1):], "@") + 1
	if at < 1 || !projectlane.ValidPackageName(text[:at]) {
		return descriptor{}, false
	}
	return descriptor{text[:at], text[at+1:]}, true
}

// registry reads a reference to a registry's package: its exact version, and
// the place of its archive when that is not the usual one.
func (e *entry) registry() (version, archive string, ok bool) { return registryReference(e.reference) }

func registryReference(reference string) (version, archive string, ok bool) {
	rest, ok := strings.CutPrefix(reference, "npm:")
	if !ok {
		return "", "", false
	}
	version, bindings, bound := strings.Cut(rest, "::")
	if !projectlane.StrictVersion(version) {
		return "", "", false
	}
	if bound {
		values, err := url.ParseQuery(bindings)
		if err != nil || len(values) != 1 || len(values["__archiveUrl"]) != 1 || values["__archiveUrl"][0] == "" {
			return "", "", false
		}
		archive = values["__archiveUrl"][0]
	}
	return version, archive, true
}

// patch is a package Yarn changes after it fetched it: the package below and
// what is applied to it.
type patch struct {
	name, reference string
	// files are the patch files of the project, relative to it. The others are
	// Yarn's own, or come with the package that asks for the patch.
	files []string
}

// builtin is a patch in Yarn itself. Yarn 3 writes ~ for an optional patch and
// Yarn 4 the word.
var builtin = regexp.MustCompile(`\A(?:~|(?:[a-z]+!)*)builtin<[^<>]+>\z`)

// patched reads a patch: reference, a lockfile's resolution or a range in a
// manifest of the project. dir is the workspace whose manifest it is; a
// lockfile names its own. what says why a reference cannot be followed.
func patched(reference, dir string) (found patch, what string, is bool) {
	rest, is := strings.CutPrefix(reference, "patch:")
	if !is {
		return patch{}, "", false
	}
	unread := func() (patch, string, bool) { return patch{}, "a patch: reference safe does not read", true }
	source, rest, ok := strings.Cut(rest, "#")
	inner, err := url.PathUnescape(source)
	below, named := splitIdent(inner)
	if !ok || err != nil || !named {
		return unread()
	}
	found.name, found.reference = below.name, below.rng
	files, bindings, _ := strings.Cut(rest, "::")
	values, err := url.ParseQuery(bindings)
	if err != nil {
		return unread()
	}
	if parent := values.Get("locator"); parent != "" {
		by, ok := splitIdent(parent)
		if !ok {
			return unread()
		}
		e := entry{reference: by.rng}
		if dir, ok = e.workspace(); !ok {
			return found, "", true
		}
	}
	for _, file := range strings.Split(files, "&") {
		if builtin.MatchString(file) {
			continue
		}
		file = file[strings.LastIndex(file, "!")+1:]
		if below, ok := strings.CutPrefix(file, "~/"); ok {
			file = below
		} else if !path.IsAbs(file) {
			file = path.Join(dir, strings.TrimPrefix(file, "~"))
		}
		if !projectlane.ValidWorkspaceRel(file) {
			return patch{}, "a patch file outside the project, or with a name safe does not take", true
		}
		found.files = append(found.files, file)
	}
	return found, "", true
}
