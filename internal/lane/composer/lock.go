//go:build linux

package composer

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/strictjson"
)

// object is a JSON object as Composer reads it: member names are exact.
type object map[string]any

// decodeObject reads a document in which no member is given twice.
func decodeObject(raw []byte) (object, error) {
	if err := strictjson.ExactDocument(raw); err != nil {
		return nil, err
	}
	return decodeLast(raw)
}

// decodeLast reads a document as PHP does: of a member given twice, the last
// one counts.
func decodeLast(raw []byte) (object, error) {
	reader := json.NewDecoder(bytes.NewReader(raw))
	reader.UseNumber()
	var doc object
	if err := reader.Decode(&doc); err != nil {
		return nil, err
	}
	if _, err := reader.Token(); doc == nil || err != io.EOF {
		return nil, errors.New("not one object")
	}
	return doc, nil
}

func (o object) object(name string) object {
	inner, _ := o[name].(map[string]any)
	return inner
}

func (o object) text(name string) string {
	text, _ := o[name].(string)
	return text
}

func (o object) list(name string) []any {
	list, _ := o[name].([]any)
	return list
}

// is reports whether a setting is on: Composer takes the word false for off.
func (o object) is(name string) bool {
	switch value := o[name].(type) {
	case bool:
		return value
	case string:
		return value != "" && value != "0" && value != "false"
	case json.Number:
		return value != "0"
	}
	return false
}

// --- composer.lock ------------------------------------------------------------

// lockfile is what a composer.lock says that the lane needs.
type lockfile struct {
	packages []pkg
	// pluginAPI is the version of Composer's plugin interface it was written
	// with.
	pluginAPI string
}

// pkg is one entry of a composer.lock.
type pkg struct {
	name, version string
	kind          string // Composer's type: library, metapackage, composer-plugin
	dev           bool

	archive, url, reference, sha1 string
	// clone is the repository to clone, for an entry without an archive, and
	// cloneRef its commit.
	clone, cloneRef    string
	packagist, patches bool // Packagist listed it; it brings patches for others
	installerName      string
	requires, provides []string
	bins               []string
	// odd says what about the entry has no place in the lane's reading of it.
	odd string
}

const packagistNotify = "https://packagist.org/downloads/"

func readLock(raw []byte) (*lockfile, error) {
	doc, err := decodeObject(raw)
	if err != nil {
		return nil, err
	}
	lock := &lockfile{pluginAPI: doc.text("plugin-api-version")}
	seen := map[string]bool{}
	for _, section := range []string{"packages", "packages-dev"} {
		list, ok := doc[section].([]any)
		if !ok && doc[section] != nil || !ok && section == "packages" {
			return nil, fmt.Errorf("%s is not a list", section)
		}
		for _, item := range list {
			entry, _ := item.(map[string]any)
			p, err := readPackage(entry)
			if err != nil {
				return nil, err
			}
			if seen[p.name] {
				return nil, fmt.Errorf("%q is listed twice", p.name)
			}
			seen[p.name] = true
			p.dev = section == "packages-dev"
			lock.packages = append(lock.packages, p)
		}
	}
	return lock, nil
}

func readPackage(entry object) (pkg, error) {
	p := pkg{name: strings.ToLower(entry.text("name")), version: entry.text("version"), kind: entry.text("type")}
	if p.name == "" || p.version == "" {
		return p, errors.New("a package without a name or a version")
	}
	dist := entry.object("dist")
	p.archive, p.url, p.reference, p.sha1 = dist.text("type"), dist.text("url"), dist.text("reference"), dist.text("shasum")
	if source := entry.object("source"); source.text("type") == "git" {
		p.clone, p.cloneRef = source.text("url"), source.text("reference")
		if p.url == "" {
			p.reference = p.cloneRef
		}
	}
	p.packagist, p.patches = entry.text("notification-url") == packagistNotify, len(entry.object("extra").object("patches")) > 0
	p.installerName = entry.object("extra").text("installer-name")
	for name := range entry.object("require") {
		p.requires = append(p.requires, strings.ToLower(name))
	}
	for _, member := range []string{"provide", "replace"} {
		for name := range entry.object(member) {
			p.provides = append(p.provides, strings.ToLower(name))
		}
	}
	for _, bin := range entry.list("bin") {
		if text, ok := bin.(string); ok {
			p.bins = append(p.bins, text)
		}
	}
	switch {
	case entry["target-dir"] != nil:
		p.odd = "is installed below a directory of its own (target-dir)"
	case p.archive != "path" && len(entry.object("transport-options"))+len(entry.list("transport-options")) > 0:
		p.odd = "is fetched with options of its own (transport-options)"
	case len(dist.list("mirrors")) > 0:
		p.odd = "is fetched from a mirror"
	}
	return p, nil
}

// path is where Composer installs a package without a plugin that says
// otherwise.
func (p pkg) path() string { return "vendor/" + p.name }

// hash stands for the digest of the archive: a repository gives the commit it
// is made from, and rarely a digest. Without either, it is what the lockfile
// says of the archive.
func (p pkg) hash() string {
	switch {
	case p.sha1 != "":
		return "sha1:" + p.sha1
	case commit.MatchString(p.reference):
		return "git:" + p.reference
	}
	return "ref:" + textDigest(p.url+"\n"+p.reference)
}

// address is where the bytes come from: the archive, or the clone without one.
func (p pkg) address() string {
	if p.url != "" {
		return p.url
	}
	return p.clone
}

func (p pkg) branch() bool { return projectlane.ComposerBranch(p.version) }
func (p pkg) local() bool  { return p.archive == "path" }

// unattested says why no public record speaks for an entry. Packagist's
// releases have one.
func (p pkg) unattested() string {
	switch {
	case p.local():
		return projectlane.UnattestedLocal
	case !p.packagist:
		return projectlane.UnattestedSource
	case p.branch():
		return projectlane.UnattestedBranch
	}
	return ""
}

func (p pkg) spec() string { return p.name + "@" + p.version }

var commit = regexp.MustCompile(`\A[0-9a-f]{40}\z`)

// addresses are the forms in which Packagist gives an archive that a commit
// names, REF in its place. An address of another form can serve anything
// tomorrow.
var addresses = func() (all []*regexp.Regexp) {
	const part = `[A-Za-z0-9_.-]+`
	for _, form := range []string{
		`https://api\.github\.com/repos/PART/PART/(?:zip|tar)ball/REF`,
		`https://gitlab\.com/api/v4/projects/[A-Za-z0-9_.%-]+/repository/archive\.(?:zip|tar\.gz|tar)\?sha=REF`,
		`https://bitbucket\.org/PART/PART/get/REF\.(?:zip|tar\.gz)`,
		`https://codeberg\.org/api/v1/repos/PART/PART/archive/REF\.(?:zip|tar\.gz)`,
	} {
		all = append(all, regexp.MustCompile(`\A`+strings.NewReplacer("PART", part, "REF", `([0-9a-f]{40})`).Replace(form)+`\z`))
	}
	return all
}()

// problem says why the lane cannot hold an entry to what the lockfile says of
// it, in words that follow the package's name. Empty: it can.
func (p pkg) problem() string {
	eco, _ := projectlane.EcosystemOf(ecosystem)
	switch {
	case !eco.ValidName(p.name):
		return "has a name that is none of a package"
	case !eco.ValidVersion(p.version):
		return "has a version that is neither one exact release nor a branch"
	case p.odd != "":
		return p.odd
	case p.local():
		if _, ok := inProject(p.url); !ok {
			return "comes from a directory outside the project"
		}
		return ""
	case p.address() == "":
		return "has neither an archive nor a git repository"
	case privtrust.ComposerHome(p.address()) == "":
		return "comes from an address without TLS or SSH"
	case p.url == "" && !commit.MatchString(p.reference):
		return "is cloned at no exact commit"
	case p.url == "":
		return ""
	case p.archive != "zip" && p.archive != "tar":
		return "has an archive of a kind the lane cannot open"
	case !p.packagist:
		return ""
	case !commit.MatchString(p.reference):
		return "has an archive that no commit names"
	case !slices.ContainsFunc(addresses, func(form *regexp.Regexp) bool {
		found := form.FindStringSubmatch(p.url)
		return found != nil && found[1] == p.reference
	}):
		return "has an archive whose address does not name its commit"
	}
	return ""
}

func (l *lockfile) find(name string) (pkg, bool) {
	at := slices.IndexFunc(l.packages, func(p pkg) bool { return p.name == name })
	if at < 0 {
		return pkg{}, false
	}
	return l.packages[at], true
}

// outside says of each entry that the lane cannot hold to what the lockfile
// says of it why that is.
func (l *lockfile) outside() map[string]string {
	odd := map[string]string{}
	for _, p := range l.packages {
		if why := p.problem(); why != "" {
			odd[p.name] = p.spec() + " " + why
		}
	}
	return odd
}

// listed names a few of the entries that are outside.
func listed(odd map[string]string) string {
	found := slices.Sorted(maps.Values(odd))
	if len(found) > 3 {
		found = append(found[:3], "and "+strconv.Itoa(len(found)-3)+" more")
	}
	return strings.Join(found, "; ")
}

// same reports whether two entries are the same artifact.
func (p pkg) same(other pkg) bool {
	return p.name == other.name && p.version == other.version && p.address() == other.address() && p.hash() == other.hash() &&
		p.clone == other.clone && p.cloneRef == other.cloneRef && p.packagist == other.packagist
}

// --- composer.json ------------------------------------------------------------

type manifest struct{ object }

func readManifest(path string) (manifest, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return manifest{}, err
	}
	// People write this file, and Composer takes one with a member twice.
	doc, err := decodeLast(raw)
	return manifest{doc}, err
}

func (m manifest) requires() (names []string) {
	for _, section := range []string{"require", "require-dev"} {
		for name := range m.object.object(section) {
			names = append(names, strings.ToLower(name))
		}
	}
	return names
}
