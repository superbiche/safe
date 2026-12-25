//go:build linux

package uv

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/tomlread"
)

// lockfile is what a uv.lock says that the lane needs.
type lockfile struct {
	packages []pkg
	python   string // requires-python
}

// pkg is one entry of a uv.lock.
type pkg struct {
	name, version string
	// source is the kind of its source (registry, git, url, path, directory,
	// editable, virtual) and from what the source names.
	source, from string
	files        []file
	needs        needs
	// dev: only the development groups of the project reach it. namedBy are
	// the directories whose manifest names it.
	dev     bool
	namedBy []string
}

// file is one distribution file of a release.
type file struct {
	url, hash string
	wheel     bool
	uploaded  time.Time
}

// needs are the dependencies of an entry, by what asks for them.
type needs struct {
	always         []need
	extras, groups map[string][]need
}

type need struct{ name, version string }

// local: the entry is a directory: the project, a member of its workspace or
// another project beside it. It is the operator's own code, no artifact.
func (p pkg) local() bool {
	return p.source == "directory" || p.source == "editable" || p.source == "virtual"
}

func (p pkg) spec() string { return p.name + "@" + p.version }

// wheels are the files that install without running code of the package.
func (p pkg) wheels() (found []file) {
	for _, f := range p.files {
		if f.wheel {
			found = append(found, f)
		}
	}
	return found
}

// uploaded is when the last file of the release came, zero when the index does
// not say.
func (p pkg) uploaded() (last time.Time) {
	for _, f := range p.files {
		if f.uploaded.After(last) {
			last = f.uploaded
		}
	}
	return last
}

func readLock(raw []byte) (*lockfile, error) {
	doc, err := tomlread.Parse(raw)
	if err != nil {
		return nil, err
	}
	// uv reads a lockfile of another version as if there were none.
	if doc["version"] != int64(1) {
		return nil, errors.New("it is not version 1 of the format")
	}
	entries, whole := doc.Tables("package")
	if !whole {
		return nil, errors.New("package is not a list of tables")
	}
	lock := &lockfile{python: doc.Text("requires-python")}
	seen := map[string]bool{}
	for _, entry := range entries {
		p, err := readPackage(entry)
		if err != nil {
			return nil, err
		}
		key := p.spec() + " " + p.source + " " + p.from
		if seen[key] {
			return nil, fmt.Errorf("%s is there twice", p.spec())
		}
		seen[key] = true
		lock.packages = append(lock.packages, p)
	}
	lock.reach()
	return lock, nil
}

func readPackage(entry tomlread.Table) (pkg, error) {
	p := pkg{name: entry.Text("name"), version: entry.Text("version")}
	if p.name == "" || p.name != normal(p.name) {
		return p, fmt.Errorf("a package without a normalized name (%q)", p.name)
	}
	source := entry.Table("source")
	if len(source) == 0 {
		return p, fmt.Errorf("%s has no source", p.name)
	}
	for _, kind := range []string{"registry", "git", "url", "path", "directory", "editable", "virtual"} {
		if from, ok := source[kind].(string); ok {
			if p.source != "" {
				return p, fmt.Errorf("%s has two sources", p.name)
			}
			p.source, p.from = kind, from
		}
	}
	if p.source == "" {
		return p, fmt.Errorf("%s has a source this safe does not know", p.name)
	}
	if p.version == "" && !p.local() {
		return p, fmt.Errorf("%s has no version", p.name)
	}
	wheels, whole := entry.Tables("wheels")
	if !whole {
		return p, fmt.Errorf("%s: wheels is not a list of tables", p.name)
	}
	for _, item := range wheels {
		p.files = append(p.files, readFile(item, true))
	}
	if sdist, given := entry["sdist"]; given {
		item, ok := sdist.(tomlread.Table)
		if !ok {
			return p, fmt.Errorf("%s: sdist is not a table", p.name)
		}
		p.files = append(p.files, readFile(item, false))
	}
	var err error
	p.needs, err = readNeeds(entry)
	if err != nil {
		return p, fmt.Errorf("%s: %w", p.name, err)
	}
	return p, nil
}

func readFile(item tomlread.Table, wheel bool) file {
	f := file{url: item.Text("url"), hash: item.Text("hash"), wheel: wheel}
	if f.url == "" {
		// A file of an index in a directory of this machine.
		f.url = item.Text("path")
	}
	if at, ok := item["upload-time"].(tomlread.Date); ok {
		f.uploaded, _ = time.Parse(time.RFC3339Nano, string(at))
	} else {
		f.uploaded, _ = time.Parse(time.RFC3339Nano, item.Text("upload-time"))
	}
	return f
}

func readNeeds(entry tomlread.Table) (n needs, err error) {
	list := func(items []tomlread.Table, whole bool) (found []need) {
		if !whole {
			err = errors.New("its dependencies are not a list of tables")
		}
		for _, item := range items {
			found = append(found, need{item.Text("name"), item.Text("version")})
		}
		return found
	}
	byName := func(key string) map[string][]need {
		sections := entry.Table(key)
		found := make(map[string][]need, len(sections))
		for name := range sections {
			found[name] = list(sections.Tables(name))
		}
		return found
	}
	n.always = list(entry.Tables("dependencies"))
	n.extras, n.groups = byName("optional-dependencies"), byName("dev-dependencies")
	return n, err
}

// reach finds who names each entry, and which ones only development groups
// need. An extra of a package is taken as needed: the lock does not say whether
// something asks for it.
func (l *lockfile) reach() {
	byName := map[string][]int{}
	for i, p := range l.packages {
		byName[p.name] = append(byName[p.name], i)
	}
	used := make([]bool, len(l.packages))
	var visit func(needs []need)
	entries := func(n need) (found []int) {
		for _, i := range byName[n.name] {
			if n.version == "" || l.packages[i].version == n.version {
				found = append(found, i)
			}
		}
		return found
	}
	visit = func(list []need) {
		for _, n := range list {
			for _, i := range entries(n) {
				if used[i] {
					continue
				}
				used[i] = true
				visit(l.packages[i].needs.always)
				for _, extra := range l.packages[i].needs.extras {
					visit(extra)
				}
			}
		}
	}
	for _, p := range l.packages {
		if !p.local() {
			continue
		}
		where := path.Clean(p.from)
		if where == "." {
			where = ""
		}
		visit(p.needs.always)
		for _, extra := range p.needs.extras {
			visit(extra)
		}
		for _, n := range p.needs.all() {
			for _, i := range entries(n) {
				if q := &l.packages[i]; !slices.Contains(q.namedBy, where) {
					q.namedBy = append(q.namedBy, where)
				}
			}
		}
	}
	for i := range l.packages {
		l.packages[i].dev = !used[i]
	}
}

func (n needs) all() (all []need) {
	all = slices.Clone(n.always)
	for _, sections := range []map[string][]need{n.extras, n.groups} {
		for _, list := range sections {
			all = append(all, list...)
		}
	}
	return all
}

func (l *lockfile) find(name string) (found []pkg) {
	for _, p := range l.packages {
		if p.name == name {
			found = append(found, p)
		}
	}
	return found
}

// --- what holds an entry to its registry --------------------------------------

const (
	publicIndex  = "https://pypi.org/simple"
	registryHost = "pypi.org"
	filesHost    = "files.pythonhosted.org"
)

// index is the address of the entry's index without its last slash.
func (p pkg) index() string { return strings.TrimRight(p.from, "/") }

// artifact is the entry as the core compares it. Its source is the package's
// page on the index. The hash covers every file of the release, wheels and
// source: which wheel uv takes depends on the machine.
func (p pkg) artifact() projectlane.Artifact {
	a := projectlane.Artifact{Name: p.name, Version: p.version, Path: p.spec(), Dev: p.dev, NamedBy: p.namedBy}
	if p.source != "registry" {
		a.Kind, a.Source = projectlane.KindUnknown, p.from
		return a
	}
	a.Source = p.index() + "/" + p.name + "/"
	address, err := url.Parse(p.index())
	if err != nil || address.Scheme != "https" || address.User != nil {
		a.Unbound = append(a.Unbound, projectlane.ReasonOriginNotCanonical)
		return a
	}
	host := strings.ToLower(address.Host)
	if p.index() == publicIndex {
		host = filesHost
	}
	hashes := make([]string, 0, len(p.files))
	for _, f := range p.files {
		if !f.held(p, host) && !slices.Contains(a.Unbound, projectlane.ReasonOriginNotCanonical) {
			a.Unbound = append(a.Unbound, projectlane.ReasonOriginNotCanonical)
		}
		if !fileHash.MatchString(f.hash) {
			// Without the digest of each file, uv installs whatever it is served.
			return a
		}
		hashes = append(hashes, f.hash)
	}
	if len(hashes) == 0 {
		return a
	}
	sort.Strings(hashes)
	sum := sha256.Sum256([]byte(strings.Join(hashes, "\n")))
	a.Hash = "files-sha256:" + hex.EncodeToString(sum[:])
	return a
}

var (
	fileHash   = regexp.MustCompile(`\Asha256:[0-9a-f]{64}\z`)
	publicFile = regexp.MustCompile(`\A/packages/(?:[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f]{60}|[a-z0-9.]+/[A-Za-z0-9]/[A-Za-z0-9_.-]+)/[^/]+\z`)
)

// held reports whether a file is one of the entry's own on the host of its
// index. A uv.lock is a file of the project, and could name another file under
// a trusted name; its digest would then be right.
func (f file) held(p pkg, host string) bool {
	address, err := url.Parse(f.url)
	if err != nil || address.Scheme != "https" || address.User != nil || address.RawQuery != "" || !strings.EqualFold(address.Host, host) {
		return false
	}
	if host == filesHost && !publicFile.MatchString(address.EscapedPath()) {
		return false
	}
	return fits(path.Base(address.Path), f.wheel, p.name, p.version)
}

var archive = regexp.MustCompile(`\.(?:tar\.gz|zip|tar\.bz2|tgz|tar\.xz|tar\.zst)\z`)

// fits reports whether a file name is one of that release.
func fits(filename string, wheel bool, name, version string) bool {
	if wheel {
		stem, ok := strings.CutSuffix(filename, ".whl")
		parts := strings.Split(stem, "-")
		return ok && (len(parts) == 5 || len(parts) == 6) && normal(parts[0]) == name && sameVersion(strings.ReplaceAll(parts[1], "_", "+"), version)
	}
	end := archive.FindStringIndex(filename)
	if end == nil {
		return false
	}
	// Both a name and an old version can have a dash.
	stem := filename[:end[0]]
	for i := range stem {
		if stem[i] == '-' && normal(stem[:i]) == name && sameVersion(stem[i+1:], version) {
			return true
		}
	}
	return false
}

var separators = regexp.MustCompile(`[-_.]+`)

// normal is a package name as every index compares it.
func normal(name string) string {
	return separators.ReplaceAllString(strings.ToLower(name), "-")
}

var pep440 = regexp.MustCompile(`\Av?(?:([0-9]+)!)?([0-9]+(?:\.[0-9]+)*)` +
	`(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?([0-9]*))?` +
	`(?:-([0-9]+)|[-_.]?(post|rev|r)[-_.]?([0-9]*))?` +
	`(?:[-_.]?(dev)[-_.]?([0-9]*))?` +
	`(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?\z`)

// sameVersion compares two spellings of a version by the rules of PEP 440.
func sameVersion(a, b string) bool {
	x, okX := canonical(a)
	y, okY := canonical(b)
	return okX && okY && x == y
}

func canonical(version string) (string, bool) {
	m := pep440.FindStringSubmatch(strings.ToLower(strings.TrimSpace(version)))
	if m == nil {
		return "", false
	}
	number := func(text string) string {
		if text = strings.TrimLeft(text, "0"); text == "" {
			return "0"
		}
		return text
	}
	release := strings.Split(m[2], ".")
	for i := range release {
		release[i] = number(release[i])
	}
	for len(release) > 1 && release[len(release)-1] == "0" {
		release = release[:len(release)-1]
	}
	out := number(m[1]) + "!" + strings.Join(release, ".")
	if m[3] != "" {
		kind := map[string]string{"alpha": "a", "beta": "b", "c": "rc", "pre": "rc", "preview": "rc"}[m[3]]
		if kind == "" {
			kind = m[3]
		}
		out += kind + number(m[4])
	}
	if m[5] != "" || m[6] != "" {
		out += ".post" + number(m[5]+m[7])
	}
	if m[8] != "" {
		out += ".dev" + number(m[9])
	}
	if m[10] != "" {
		out += "+" + separators.ReplaceAllString(m[10], ".")
	}
	return out, true
}

// oddity is one reason why the lane does not judge a lockfile, and the packages
// it is about.
type oddity struct {
	what     string
	packages []pkg
}

func (o oddity) text() string {
	var names []string
	for _, p := range o.packages {
		if !slices.Contains(names, p.name) {
			names = append(names, p.name)
		}
	}
	return o.what + " (" + some(names) + ")"
}

// outside says what of a lockfile the lane does not judge. known reports
// whether the operator registered the name of a package as a private one, and
// registered whether they registered an index.
func (l *lockfile) outside(known func(p pkg) bool, registered func(index string) bool) (found []oddity) {
	kinds := map[string][]pkg{}
	for _, p := range l.packages {
		what := ""
		switch {
		case p.local():
			continue
		case p.source == "git":
			what = "packages from git"
		case p.source != "registry":
			what = "packages from an address or a file of their own"
		case p.index() != publicIndex && !known(p) && registered(p.index()):
			what = "packages of a registered index whose names are not in its namespace (safe run private-registry list)"
		case p.index() != publicIndex && !known(p):
			what = "packages of an index that is neither PyPI nor one the operator registered (safe run private-registry list)"
		default:
			continue
		}
		kinds[what] = append(kinds[what], p)
	}
	for _, what := range sortedKeys(kinds) {
		found = append(found, oddity{what, kinds[what]})
	}
	return found
}

// some names the first of a list.
func some(names []string) string {
	const shown = 5
	if more := len(names) - shown; more > 0 {
		return strings.Join(names[:shown], ", ") + " and " + strconv.Itoa(more) + " more"
	}
	return strings.Join(names, ", ")
}

func sortedKeys[T any](set map[string]T) []string {
	keys := make([]string, 0, len(set))
	for key := range set {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
