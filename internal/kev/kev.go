// Package kev keeps CISA's catalog of known exploited vulnerabilities. A
// vulnerability in it is at least high, whatever its label says.
//
// The catalog is used only when it is whole and recent. A reader that has none
// must not lower anything: it takes the most severe of every source.
package kev

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/seam"
	"github.com/superbiche/safe/internal/strictjson"
)

const (
	maxAge     = 7 * 24 * time.Hour
	refreshAge = 24 * time.Hour
	retryAge   = time.Hour
)

// URL is where CISA publishes the catalog.
func URL() string {
	if url, ok := seam.Value("kev_url"); ok {
		return url
	}
	return "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
}

// Catalog is a set of CVE identifiers.
type Catalog struct {
	cves   map[string]bool
	digest string
}

// Lists reports whether one of the identifiers is in the catalog.
func (c *Catalog) Lists(ids ...string) bool {
	return slices.ContainsFunc(ids, func(id string) bool { return c.cves[strings.ToUpper(id)] })
}

// Digest names the content of the catalog.
func (c *Catalog) Digest() string { return c.digest }

var cve = regexp.MustCompile(`\ACVE-[0-9]{4}-[0-9]{4,}\z`)

// Parse reads the catalog of CISA. It states how many entries it holds, one
// for each CVE. A catalog that is not whole could miss the entry that matters,
// so nothing of it is read.
func Parse(raw []byte) (*Catalog, error) {
	members, err := strictjson.ParseObject(raw)
	if err != nil {
		return nil, err
	}
	var count int
	var entries []map[string]any
	if json.Unmarshal(members["count"], &count) != nil || json.Unmarshal(members["vulnerabilities"], &entries) != nil {
		return nil, errors.New("not a KEV catalog")
	}
	cves := map[string]bool{}
	for _, entry := range entries {
		id, _ := entry["cveID"].(string)
		if !cve.MatchString(id) {
			return nil, errors.New("an entry has no CVE identifier")
		}
		cves[id] = true
	}
	if len(cves) == 0 || count != len(entries) || count != len(cves) {
		return nil, errors.New("the number of entries is not the one the catalog states")
	}
	ids := make([]string, 0, len(cves))
	for id := range cves {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	sum := sha256.Sum256([]byte(strings.Join(ids, "\n")))
	return &Catalog{cves: cves, digest: hex.EncodeToString(sum[:8])}, nil
}

// Store is the directory of the catalog: <data root>/audit/ioc/catalogs.
type Store struct{ Dir string }

func (s Store) file() string    { return s.Dir + "/cisa-kev.json" }
func (s Store) fetched() string { return s.Dir + "/cisa-kev-fetched" }
func (s Store) attempt() string { return s.Dir + "/cisa-kev-attempt" }

// stamp is a time safe wrote, in seconds.
func stamp(file string) (time.Time, bool) {
	raw, err := os.ReadFile(file)
	line, _, _ := strings.Cut(string(raw), "\n")
	seconds, numeric := strconv.ParseInt(line, 10, 64)
	if err != nil || numeric != nil || seconds < 0 || len(line) > 12 {
		return time.Time{}, false
	}
	return time.Unix(seconds, 0), true
}

// recent reports a time that is at most age ago, and not in the future.
func recent(at time.Time, now time.Time, age time.Duration) bool {
	return !at.After(now) && now.Sub(at) < age
}

func (s Store) write(file string, data []byte) error {
	staged, err := os.CreateTemp(s.Dir, ".cisa-kev.*")
	if err != nil {
		return err
	}
	defer os.Remove(staged.Name())
	_, err = staged.Write(data)
	if err = errors.Join(err, staged.Close()); err != nil {
		return err
	}
	return os.Rename(staged.Name(), file)
}

func seconds(at time.Time) []byte { return []byte(strconv.FormatInt(at.Unix(), 10) + "\n") }

// Save checks a fetched catalog and replaces the stored one.
func (s Store) Save(raw []byte, now time.Time) error {
	if _, err := Parse(raw); err != nil {
		return err
	}
	if err := s.write(s.file(), raw); err != nil {
		return err
	}
	return s.write(s.fetched(), seconds(now))
}

// Refresh fetches the catalog when the stored one is a day old, at most once
// an hour. A failure changes nothing: the stored catalog serves while it is
// recent enough.
func (s Store) Refresh(now time.Time, fetch func() ([]byte, error)) {
	if info, err := os.Stat(s.Dir); err != nil || !info.IsDir() {
		return
	}
	if at, ok := stamp(s.fetched()); ok && recent(at, now, refreshAge) {
		if _, err := os.Stat(s.file()); err == nil {
			return
		}
	}
	if at, ok := stamp(s.attempt()); ok && recent(at, now, retryAge) {
		return
	}
	if s.write(s.attempt(), seconds(now)) != nil {
		return
	}
	if raw, err := fetch(); err == nil {
		s.Save(raw, now) //nolint:errcheck // the stored catalog stays
	}
}

// Read gives the stored catalog, or nil and why there is none to use.
func (s Store) Read(now time.Time) (*Catalog, string) {
	const refused = "the KEV catalog was not read: "
	raw, err := os.ReadFile(s.file())
	at, stamped := stamp(s.fetched())
	switch {
	case errors.Is(err, os.ErrNotExist) || !stamped:
		return nil, refused + "it was never fetched (safe audit ioc --update fetches it)"
	case at.After(now.Add(5 * time.Minute)):
		return nil, refused + "its fetch time is in the future"
	case now.Sub(at) > maxAge:
		return nil, refused + fmt.Sprintf("its last fetch is older than %d days (safe audit ioc --update fetches it)", int(maxAge.Hours())/24)
	}
	if err == nil {
		var catalog *Catalog
		if catalog, err = Parse(raw); err == nil {
			return catalog, ""
		}
	}
	return nil, refused + "it is unreadable or not of the expected shape (safe audit ioc --update fetches it again)"
}
