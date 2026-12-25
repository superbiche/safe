//go:build linux

package uv

import (
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"slices"
	"time"

	"github.com/superbiche/safe/internal/releases"
)

// distribution is a file of a release in PyPI's records.
type distribution struct {
	Uploaded string `json:"upload_time_iso_8601"`
	Yanked   bool
}

// newest is the time of the last file: a wheel can come long after the release,
// and uv may take that one.
func newest(files []distribution) (published string, err error) {
	var last time.Time
	for _, file := range files {
		at, err := time.Parse(time.RFC3339Nano, file.Uploaded)
		if err != nil {
			return "", errors.New("a file without an upload time")
		}
		if at.After(last) {
			last, published = at, file.Uploaded
		}
	}
	return published, nil
}

// pypi reads PyPI's record of one release, or the one of the whole project.
var pypi = releases.Registry{
	Grows: true,
	Path: func(name, version string) string {
		return "/pypi/" + url.PathEscape(name) + "/" + url.PathEscape(version) + "/json"
	},
	Parse: func(r io.Reader, wanted []string) (releases.Document, error) {
		var doc struct {
			Info struct{ Name, Version string }
			URLs []distribution
		}
		none := releases.Document{}
		raw, err := io.ReadAll(r)
		if err != nil {
			return none, err
		}
		if json.Unmarshal(raw, &doc) != nil || doc.Info.Name == "" || len(wanted) != 1 {
			return none, errors.New("not the record of one release")
		}
		found := releases.Document{Name: normal(doc.Info.Name), Times: map[string]string{}, Listed: map[string]bool{}}
		if !sameVersion(doc.Info.Version, wanted[0]) {
			return found, nil
		}
		found.Listed[wanted[0]] = true
		published, err := newest(doc.URLs)
		if err != nil {
			return none, err
		}
		if published != "" {
			found.Times[wanted[0]] = published
		}
		return found, nil
	},
	ListPath: func(name string) string { return "/pypi/" + url.PathEscape(name) + "/json" },
	List: func(r io.Reader) (releases.Document, error) {
		var doc struct {
			Info     struct{ Name string }
			Releases map[string][]distribution
		}
		none := releases.Document{}
		raw, err := io.ReadAll(r)
		if err != nil {
			return none, err
		}
		if json.Unmarshal(raw, &doc) != nil || doc.Info.Name == "" || doc.Releases == nil {
			return none, errors.New("not the record of a project")
		}
		found := releases.Document{Name: normal(doc.Info.Name), Times: map[string]string{}, Listed: map[string]bool{}, Withdrawn: map[string]bool{}}
		for version, files := range doc.Releases {
			// A release without files cannot be installed, and one whose time
			// is not readable is not offered.
			published, err := newest(files)
			if err != nil || published == "" {
				continue
			}
			found.Listed[version], found.Times[version] = true, published
			found.Withdrawn[version] = !slices.ContainsFunc(files, func(file distribution) bool { return !file.Yanked })
		}
		return found, nil
	},
}
