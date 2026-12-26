package pkgaudit

import (
	"bytes"
	"net/url"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/releases"
)

// releaseAges is how long ago each resolved version was published, in days.
type releaseAges struct {
	// status is 0 when every version has an age, 1 when the registry did not
	// say, 2 when nobody was asked or the ecosystem has no such record.
	status    int
	days      map[string]int
	youngest  string
	published string // the youngest version's date, as the registry wrote it
}

func (r releaseAges) age(version string) int {
	if days, ok := r.days[version]; ok {
		return days
	}
	return unknownAge
}

// readAges reads the ages from the public registry. A failure is said and
// weighs nothing: an age is a hint, not evidence.
func (a *Auditor) readAges(ecosystem, name string, versions []string) releaseAges {
	var published func(version string) (string, bool)
	switch ecosystem {
	case "npm":
		raw, err := a.download("-fsSL", "--max-time", "5", publicNpm+"/"+url.QueryEscape(name))
		if err != nil {
			return releaseAges{status: 1}
		}
		document, _ := decode(raw)
		published = func(version string) (string, bool) {
			at, ok := member(document, "time", version).(string)
			return at, ok
		}
	case "python":
		published = func(version string) (string, bool) {
			raw, err := a.download("-fsSL", "--max-time", "5", "https://pypi.org/pypi/"+url.QueryEscape(name)+"/"+url.QueryEscape(version)+"/json")
			if err != nil {
				return "", false
			}
			document, _ := decode(raw)
			// A release can get a new file later, and pip can choose that one: the
			// newest file is the age.
			newest := ""
			for _, file := range list(member(document, "urls")) {
				newest = max(newest, text(member(file, "upload_time_iso_8601")))
			}
			return newest, newest != ""
		}
	case "rust":
		raw, err := a.download("-fsSL", "--max-time", "5", "https://"+releases.CratesIOHost+releases.CratesIndexPath(name))
		if err != nil {
			return releaseAges{status: 1}
		}
		doc, err := releases.CratesIO.List(bytes.NewReader(raw))
		if err != nil {
			return releaseAges{status: 1}
		}
		published = func(version string) (string, bool) {
			at, ok := doc.Times[version]
			return at, ok && at != ""
		}
	case "go":
		published = func(version string) (string, bool) {
			raw, err := a.download("-fsSL", "--max-time", "5", "https://"+releases.GoProxyHost+"/"+proxyPath(name)+"/@v/"+proxyPath(version)+".info")
			if err != nil {
				return "", false
			}
			document, _ := decode(raw)
			at := text(member(document, "Time"))
			return at, at != ""
		}
	case "php":
		raw, err := a.download("-fsSL", "--max-time", "5", "https://"+releases.PackagistHost+"/p2/"+strings.ToLower(name)+".json")
		if err != nil {
			return releaseAges{status: 1}
		}
		doc, err := releases.Packagist.List(bytes.NewReader(raw))
		if err != nil {
			return releaseAges{status: 1}
		}
		published = func(version string) (string, bool) {
			if at, ok := doc.Times[version]; ok && at != "" {
				return at, true
			}
			if at, ok := doc.Times["v"+strings.TrimPrefix(version, "v")]; ok && at != "" {
				return at, true
			}
			if at, ok := doc.Times[strings.TrimPrefix(version, "v")]; ok && at != "" {
				return at, true
			}
			return "", false
		}
	default:
		return releaseAges{status: 2}
	}
	ages := releaseAges{days: map[string]int{}}
	for _, version := range versions {
		written, ok := published(version)
		at, err := time.Parse(time.RFC3339, written)
		if !ok || err != nil {
			return releaseAges{status: 1}
		}
		days := max(int(a.now().Sub(at)/(24*time.Hour)), 0)
		if ages.youngest == "" || days < ages.days[ages.youngest] {
			ages.youngest, ages.published = version, written
		}
		ages.days[version] = days
	}
	return ages
}
