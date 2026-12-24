//go:build linux

package uv

import (
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"time"

	"github.com/superbiche/safe/internal/releases"
)

// pypi reads PyPI's record of one release. The newest of its files gives the
// time: a wheel can come long after the release, and uv may take that one.
var pypi = releases.Registry{
	Grows: true,
	Path: func(name, version string) string {
		return "/pypi/" + url.PathEscape(name) + "/" + url.PathEscape(version) + "/json"
	},
	Parse: func(r io.Reader, wanted []string) (releases.Document, error) {
		var doc struct {
			Info struct{ Name, Version string }
			URLs []struct {
				Uploaded string `json:"upload_time_iso_8601"`
			}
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
		var last time.Time
		for _, file := range doc.URLs {
			at, err := time.Parse(time.RFC3339Nano, file.Uploaded)
			if err != nil {
				return none, errors.New("a file without an upload time")
			}
			if at.After(last) {
				last, found.Times[wanted[0]] = at, file.Uploaded
			}
		}
		return found, nil
	},
}
