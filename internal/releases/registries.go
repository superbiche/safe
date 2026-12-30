package releases

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Public registry hosts for ecosystems outside npm.
const (
	NPMHost       = "registry.npmjs.org"
	PyPIHost      = "pypi.org"
	CratesIOHost  = "index.crates.io"
	GoProxyHost   = "proxy.golang.org"
	PackagistHost = "repo.packagist.org"
)

var pythonNameRuns = regexp.MustCompile(`[-_.]+`)

func normalizePythonName(name string) string {
	return strings.ToLower(pythonNameRuns.ReplaceAllString(name, "-"))
}

// PyPI reads PyPI's project JSON (`/pypi/<name>/json`), recording each release's
// newest file upload timestamp (matching uv's lane) and marking a release
// withdrawn when every file of it is yanked.
var PyPI = Registry{
	Grows: true,
	Path: func(name, version string) string {
		if version == "" {
			return "/pypi/" + url.PathEscape(name) + "/json"
		}
		return "/pypi/" + url.PathEscape(name) + "/" + url.PathEscape(version) + "/json"
	},
	ListPath: func(name string) string {
		return "/pypi/" + url.PathEscape(name) + "/json"
	},
	Parse: func(r io.Reader, wanted []string) (Document, error) {
		var doc struct {
			Info struct{ Name, Version string }
			URLs []pypiFile
		}
		raw, err := io.ReadAll(r)
		if err != nil {
			return Document{}, err
		}
		if json.Unmarshal(raw, &doc) != nil || doc.Info.Name == "" || len(wanted) != 1 {
			return Document{}, errors.New("not the record of one PyPI release")
		}
		found := Document{Name: normalizePythonName(doc.Info.Name), Times: map[string]string{}, Listed: map[string]bool{}}
		if strings.EqualFold(doc.Info.Version, wanted[0]) {
			found.Listed[wanted[0]] = true
			published, err := newestPyPIFile(doc.URLs)
			if err != nil {
				return Document{}, err
			}
			if published != "" {
				found.Times[wanted[0]] = published
			}
		}
		return found, nil
	},
	List: func(r io.Reader) (Document, error) {
		var doc struct {
			Info struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"info"`
			Releases map[string][]pypiFile `json:"releases"`
		}
		raw, err := io.ReadAll(r)
		if err != nil {
			return Document{}, err
		}
		if json.Unmarshal(raw, &doc) != nil || doc.Info.Name == "" || doc.Releases == nil {
			return Document{}, errors.New("not the record of a PyPI project")
		}
		found := Document{
			Name:      normalizePythonName(doc.Info.Name),
			Times:     map[string]string{},
			Listed:    map[string]bool{},
			Withdrawn: map[string]bool{},
			DistTags:  map[string]string{},
		}
		for version, files := range doc.Releases {
			published, err := newestPyPIFile(files)
			if err != nil || published == "" {
				continue
			}
			found.Listed[version] = true
			found.Times[version] = published
			found.Withdrawn[version] = !slices.ContainsFunc(files, func(f pypiFile) bool { return !f.Yanked })
		}
		if doc.Info.Version != "" && found.Listed[doc.Info.Version] && !found.Withdrawn[doc.Info.Version] {
			found.DistTags["latest"] = doc.Info.Version
		}
		return found, nil
	},
}

type pypiFile struct {
	Uploaded string `json:"upload_time_iso_8601"`
	Yanked   bool   `json:"yanked"`
}

func newestPyPIFile(files []pypiFile) (string, error) {
	var last time.Time
	published := ""
	for _, f := range files {
		at, err := time.Parse(time.RFC3339Nano, f.Uploaded)
		if err != nil {
			return "", errors.New("a PyPI file without an upload time")
		}
		if at.After(last) {
			last, published = at, f.Uploaded
		}
	}
	return published, nil
}

// CratesIndexPath returns the crates.io sparse-index path for a crate name.
func CratesIndexPath(name string) string {
	low := strings.ToLower(name)
	switch len(low) {
	case 0:
		return "/"
	case 1, 2:
		return "/" + strconv.Itoa(len(low)) + "/" + low
	case 3:
		return "/3/" + low[:1] + "/" + low
	}
	return "/" + low[:2] + "/" + low[2:4] + "/" + low
}

// CratesIO reads the crates.io sparse index (one JSON object per line).
var CratesIO = Registry{
	Nameless: true,
	Path:     func(name, _ string) string { return CratesIndexPath(name) },
	Parse: func(r io.Reader, wanted []string) (Document, error) {
		return parseCratesIndex(r, func(v string) bool { return slices.Contains(wanted, v) })
	},
	List: func(r io.Reader) (Document, error) {
		return parseCratesIndex(r, func(string) bool { return true })
	},
}

func parseCratesIndex(r io.Reader, want func(string) bool) (Document, error) {
	doc := Document{Times: map[string]string{}, Listed: map[string]bool{}, Withdrawn: map[string]bool{}}
	lines := bufio.NewReader(r)
	for {
		line, err := lines.ReadBytes('\n')
		if text := bytes.TrimSpace(line); len(text) > 0 {
			var entry struct {
				Name    string `json:"name"`
				Version string `json:"vers"`
				Time    string `json:"pubtime"`
				Yanked  bool   `json:"yanked"`
			}
			if json.Unmarshal(text, &entry) != nil || entry.Name == "" || (doc.Name != "" && !strings.EqualFold(entry.Name, doc.Name)) {
				return doc, errors.New("not the sparse index of one crate")
			}
			doc.Name = entry.Name
			if want(entry.Version) {
				if doc.Listed[entry.Version] {
					return doc, errors.New("a crate version is listed twice")
				}
				doc.Listed[entry.Version] = true
				if entry.Yanked {
					doc.Withdrawn[entry.Version] = true
				}
				if entry.Time != "" {
					doc.Times[entry.Version] = entry.Time
				}
			}
		}
		if err == io.EOF {
			return doc, nil
		}
		if err != nil {
			return doc, err
		}
	}
}

// GoEscape escapes uppercase ASCII letters in a Go module path or version as
// `!` followed by the lowercase letter, matching the Go module proxy protocol.
func GoEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsUpper(r) {
			b.WriteByte('!')
			r = unicode.ToLower(r)
		}
		b.WriteRune(r)
	}
	return b.String()
}

// GoProxy reads `/@v/list` and `/@v/<version>.info` from a Go module proxy.
var GoProxy = Registry{
	Nameless: true,
	Path:     func(name, version string) string { return "/" + GoEscape(name) + "/@v/" + GoEscape(version) + ".info" },
	Parse: func(r io.Reader, wanted []string) (Document, error) {
		doc := Document{Times: map[string]string{}, Listed: map[string]bool{}}
		raw, err := io.ReadAll(r)
		if err != nil {
			return doc, err
		}
		var info struct{ Version, Time string }
		if json.Unmarshal(raw, &info) != nil || info.Version == "" {
			return doc, errors.New("not a Go proxy .info record")
		}
		if slices.Contains(wanted, info.Version) {
			doc.Listed[info.Version] = true
			if info.Time != "" {
				doc.Times[info.Version] = info.Time
			}
		}
		return doc, nil
	},
	ListPath: func(name string) string { return "/" + GoEscape(name) + "/@v/list" },
	List: func(r io.Reader) (Document, error) {
		doc := Document{Listed: map[string]bool{}}
		raw, err := io.ReadAll(r)
		for _, v := range strings.Fields(string(raw)) {
			doc.Listed[v] = true
		}
		return doc, err
	},
}

// GoProxyLatest reads a Go module proxy's `/@latest` endpoint.
var GoProxyLatest = Registry{
	Nameless: true,
	Path:     func(name, _ string) string { return "/" + GoEscape(name) + "/@latest" },
	ListPath: func(name string) string { return "/" + GoEscape(name) + "/@latest" },
	List: func(r io.Reader) (Document, error) {
		doc := Document{Times: map[string]string{}, Listed: map[string]bool{}, DistTags: map[string]string{}}
		raw, err := io.ReadAll(r)
		if err != nil {
			return doc, err
		}
		var info struct{ Version, Time string }
		if json.Unmarshal(raw, &info) != nil || info.Version == "" {
			return doc, errors.New("not a Go proxy @latest record")
		}
		doc.DistTags["latest"] = info.Version
		doc.Listed[info.Version] = true
		if info.Time != "" {
			doc.Times[info.Version] = info.Time
		}
		return doc, nil
	},
}

// Packagist reads Packagist v2 metadata (`/p2/<vendor>/<package>.json`),
// supporting both full and composer/2.0 minified documents.
var Packagist = Registry{
	Path: func(name, _ string) string { return "/p2/" + strings.ToLower(name) + ".json" },
	Parse: func(r io.Reader, wanted []string) (Document, error) {
		return parsePackagist(r, func(v string) bool { return slices.Contains(wanted, v) })
	},
	List: func(r io.Reader) (Document, error) {
		return parsePackagist(r, func(string) bool { return true })
	},
}

func parsePackagist(r io.Reader, want func(string) bool) (Document, error) {
	doc := Document{Times: map[string]string{}, Listed: map[string]bool{}}
	raw, err := io.ReadAll(r)
	if err != nil {
		return doc, err
	}
	var root map[string]json.RawMessage
	if json.Unmarshal(raw, &root) != nil {
		return doc, errors.New("not a Packagist JSON document")
	}
	var packages map[string][]map[string]any
	if json.Unmarshal(root["packages"], &packages) != nil || len(packages) != 1 {
		return doc, errors.New("not the record of one Packagist package")
	}
	var minified string
	_ = json.Unmarshal(root["minified"], &minified)
	if minified != "" && minified != "composer/2.0" {
		return doc, errors.New("unsupported Packagist minified format")
	}
	for asked, versions := range packages {
		doc.Name = strings.ToLower(asked)
		whole := map[string]any{}
		for _, entry := range versions {
			if minified == "" {
				whole = map[string]any{}
			}
			maps.Copy(whole, entry)
			maps.DeleteFunc(whole, func(_ string, v any) bool { return v == "__unset" })
			version, _ := whole["version"].(string)
			if version == "" {
				return doc, errors.New("Packagist release missing version")
			}
			if !want(version) {
				continue
			}
			doc.Listed[version] = true
			published, _ := whole["published-time"].(string)
			if published == "" {
				published, _ = whole["time"].(string)
			}
			if published != "" {
				doc.Times[version] = published
			}
		}
	}
	return doc, nil
}
