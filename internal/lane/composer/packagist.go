//go:build linux

package composer

import (
	"encoding/json"
	"errors"
	"io"
	"maps"
	"strings"
	"sync"
	"time"

	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/releases"
)

// registryHost is where Packagist publishes its records.
const registryHost = "repo.packagist.org"

// record is one version in a package's record.
type record struct {
	version, archive, url, reference, sha1 string
	clone, cloneRef, published             string
}

// packagist reads Packagist's record of a package: its releases, each with the
// archive and the time Packagist itself noted when it saw the tag. The older
// "time" is the date of the commit, which its author writes, and serves only
// where the other is missing.
//
// keep, when it is given, gets each version asked about.
func packagist(keep func(name string, found record)) releases.Registry {
	return releases.Registry{
		Path: func(name, version string) string {
			if projectlane.ComposerBranch(version) {
				name += "~dev"
			}
			return "/p2/" + name + ".json"
		},
		Parse: func(r io.Reader, wanted []string) (releases.Document, error) {
			name, records, err := readRecords(r)
			doc := releases.Document{Name: name, Times: map[string]string{}, Listed: map[string]bool{}}
			if err != nil {
				return doc, err
			}
			for _, version := range wanted {
				found, ok := records[version]
				if !ok {
					continue
				}
				doc.Listed[version] = true
				if found.published != "" && !projectlane.ComposerBranch(version) {
					doc.Times[version] = found.published
				}
				if keep != nil {
					keep(name, found)
				}
			}
			return doc, nil
		},
		List: func(r io.Reader) (releases.Document, error) {
			name, records, err := readRecords(r)
			doc := releases.Document{Name: name, Times: map[string]string{}, Listed: map[string]bool{}}
			for version, found := range records {
				doc.Listed[version] = true
				if found.published != "" {
					doc.Times[version] = found.published
				}
			}
			return doc, err
		},
	}
}

// readRecords reads the document of one package. In the minified form each
// version holds only what differs from the one before it.
func readRecords(r io.Reader) (name string, records map[string]record, err error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return "", nil, err
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", nil, errors.New("not one JSON document")
	}
	var packages map[string][]object
	if json.Unmarshal(doc["packages"], &packages) != nil || len(packages) != 1 {
		return "", nil, errors.New("not the record of one package")
	}
	var form string
	json.Unmarshal(doc["minified"], &form)
	if form != "" && form != "composer/2.0" {
		return "", nil, errors.New("an unknown minified form")
	}
	records = map[string]record{}
	for asked, versions := range packages {
		name = asked
		whole := object{}
		for _, entry := range versions {
			if form == "" {
				whole = object{}
			}
			maps.Copy(whole, entry)
			maps.DeleteFunc(whole, func(_ string, value any) bool { return value == "__unset" })
			dist := whole.object("dist")
			version := whole.text("version")
			if _, twice := records[version]; twice || version == "" {
				return "", nil, errors.New("a version without a name, or given twice")
			}
			published := whole.text("published-time")
			if published == "" {
				published = whole.text("time")
			}
			found := record{version: version, archive: dist.text("type"), url: dist.text("url"), reference: dist.text("reference"), sha1: dist.text("shasum"), published: published}
			if source := whole.object("source"); source.text("type") == "git" {
				found.clone, found.cloneRef = source.text("url"), source.text("reference")
			}
			if found.url == "" {
				found.reference = found.cloneRef
			}
			records[version] = found
		}
	}
	return name, records, nil
}

// ledger collects the records of one reading, whose documents arrive in
// parallel.
type ledger struct {
	sync.Mutex
	found map[string]record
}

func (l *ledger) keep(name string, found record) {
	l.Lock()
	defer l.Unlock()
	l.found[name+"@"+found.version] = found
}

// writeOnly has every version read from Packagist itself, and keeps the times
// for the reading of the cooldown that follows.
type writeOnly struct{ releases.Cache }

func (writeOnly) Get(string, string, string) (time.Time, bool) { return time.Time{}, false }

// differs says how an entry of a composer.lock is not what Packagist records
// for that release, and nothing when it is.
func (p pkg) differs(found record) string {
	at := found.url
	if at == "" {
		at = orNone(found.clone)
	}
	home := privtrust.ComposerHome(at)
	switch {
	case p.branch() && (home != privtrust.ComposerHome(p.address()) || p.clone != "" && home != privtrust.ComposerHome(p.clone)):
		return "comes from " + p.address() + ", and Packagist has that branch at " + at
	case p.branch():
		// The record has a branch as it is now, and a lockfile where it was.
		return ""
	}
	switch {
	case !strings.EqualFold(p.reference, found.reference):
		return "names the commit " + p.reference + ", and Packagist has " + orNone(found.reference) + " for that release"
	case p.address() != at || p.archive != found.archive:
		return "is fetched from " + p.address() + ", and Packagist has " + at
	case p.clone != "" && (p.clone != found.clone || p.cloneRef != found.cloneRef):
		return "names another repository to clone than Packagist"
	case p.sha1 != found.sha1:
		return "has another digest than Packagist"
	}
	return ""
}

func orNone(text string) string {
	if text == "" {
		return "none"
	}
	return text
}
