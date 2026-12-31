// Package sas collects and authenticates observations about public artifacts.
// Nothing here grants permission to install one or to execute its code.
package sas

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/strictjson"
)

const (
	Schema      = 1
	Policy      = "public-archive-v1"
	Lifetime    = 6 * time.Hour
	MaxDocument = 8 << 20
	maxTargets  = 1024
)

// Watch is an origin's explicit public list. An empty version asks for the
// newest stable release, before any consumer's age filter.
type Watch struct {
	SchemaVersion int      `json:"schema_version"`
	Ecosystem     string   `json:"ecosystem"`
	Platform      string   `json:"platform"`
	Public        []Target `json:"public"`
}

// ParseWatch accepts an explicit false from watchlist generators. Use a
// pointer only on input to distinguish absence from null. The canonical
// signed representation continues to omit a false priority.
func ParseWatch(raw []byte) (Watch, error) {
	var input struct {
		SchemaVersion int    `json:"schema_version"`
		Ecosystem     string `json:"ecosystem"`
		Platform      string `json:"platform"`
		Public        []struct {
			Target
			Priority *bool `json:"priority,omitempty"`
		} `json:"public"`
	}
	if err := Decode(raw, &input); err != nil {
		return Watch{}, err
	}
	w := Watch{SchemaVersion: input.SchemaVersion, Ecosystem: input.Ecosystem, Platform: input.Platform}
	for _, entry := range input.Public {
		entry.Target.Priority = entry.Priority != nil && *entry.Priority
		w.Public = append(w.Public, entry.Target)
	}
	return w, nil
}

type Target struct {
	Name          string `json:"name"`
	Version       string `json:"version,omitempty"`
	NPMOptionalOf string `json:"npm_optional_of,omitempty"`
	NPMInstallAs  string `json:"npm_install_as,omitempty"`
	Priority      bool   `json:"priority,omitempty"`
	AnnouncedFor  string `json:"announced_for,omitempty"`
	DisclosedAt   string `json:"disclosed_at,omitempty"`
}

type Snapshot struct {
	SchemaVersion int      `json:"schema_version"`
	PolicyVersion string   `json:"policy_version"`
	Ecosystem     string   `json:"ecosystem"`
	Platform      string   `json:"platform"`
	StartedAt     string   `json:"started_at"`
	EvaluatedAt   string   `json:"evaluated_at"`
	ExpiresAt     string   `json:"expires_at"`
	Results       []Result `json:"results"`
}

// ReleaseCounts counts requests with a measured archive. A watch and
// an exact pin can resolve to the same release. Counts say nothing about
// the findings or completeness of the signals for that release.
type ReleaseCounts struct {
	Availability string `json:"availability"`
	Requested    int    `json:"requested"`
	Observed     int    `json:"observed"`
}

func (s Snapshot) Counts() ReleaseCounts {
	c := ReleaseCounts{Requested: len(s.Results)}
	for _, r := range s.Results {
		if r.Artifact != nil {
			c.Observed++
		}
	}
	switch {
	case c.Observed == 0:
		c.Availability = "none"
	case c.Observed < c.Requested:
		c.Availability = "partial"
	default:
		c.Availability = "all"
	}
	return c
}

type Result struct {
	Request            Target                  `json:"request"`
	NPMOptionalVersion string                  `json:"npm_optional_version,omitempty"`
	Artifact           *Artifact               `json:"artifact"`
	Signals            *cidelta.SignalReadings `json:"signals"`
	Gap                string                  `json:"gap"`
}

type Artifact struct {
	Ecosystem   string `json:"ecosystem"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	Source      string `json:"source"`
	Integrity   string `json:"integrity"`
	SHA256      string `json:"sha256"`
	PublishedAt string `json:"published_at"`
}

// Public is a mandatory check against the local private registry stores.
// A failure to load them is never permission to query a public service.
type Public func(ecosystem, name string) bool

var (
	platformRE    = regexp.MustCompile(`^[a-z0-9]{2,20}/[a-z0-9_]{2,20}$`)
	githubArchive = regexp.MustCompile(`^https://api\.github\.com/repos/[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*/zipball/[0-9a-f]{40}$`)
	sha256Hex     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	distSHA1      = regexp.MustCompile(`^shasum:[0-9a-f]{40}$`)
)

func timestamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }
func Digest(raw []byte) string     { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }

// Decode checks the exact JSON shape after decoding. encoding/json alone
// accepts case variants, nulls for scalar fields and missing zero values.
// Only explicitly optional fields may be absent. Never echo input data.
func Decode(raw []byte, dst any) error {
	bad := errors.New("invalid or ambiguous JSON document")
	if len(raw) > MaxDocument || !utf8.Valid(raw) || strictjson.RejectRepeatedMembers(raw) != nil || strictjson.ExactDocument(raw) != nil {
		return bad
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return bad
	}
	canonical, err := json.Marshal(dst)
	var given, expected any
	if err != nil || json.Unmarshal(raw, &given) != nil || json.Unmarshal(canonical, &expected) != nil || !reflect.DeepEqual(given, expected) {
		return bad
	}
	return nil
}

func validVersion(eco, version string) bool {
	if eco == cidelta.EcosystemComposer {
		// Retain the exact Packagist tag, including versions such as 2.0.
		// Branches have no immutable release identity.
		e, _ := projectlane.EcosystemOf(eco)
		return e.ValidVersion(version) && !projectlane.ComposerBranch(version)
	}
	return projectlane.StrictVersion(version)
}

func (w Watch) Check(now time.Time, public Public) error {
	return w.check(&now, public)
}

// CheckScope checks a consumer's trusted list before reading a local mirror.
// Snapshot.Validate checks the actual disclosure against the signed collection
// start. A slow host clock must not hide a newer authenticated position.
func (w Watch) CheckScope(public Public) error {
	return w.check(nil, public)
}

func (w Watch) check(collected *time.Time, public Public) error {
	if w.SchemaVersion != Schema || (w.Ecosystem != cidelta.EcosystemNPM && w.Ecosystem != cidelta.EcosystemComposer) ||
		!platformRE.MatchString(w.Platform) || len(w.Public) == 0 || len(w.Public) > maxTargets || public == nil {
		return errors.New("invalid watch scope or missing public registry policy")
	}
	eco, _ := projectlane.EcosystemOf(w.Ecosystem)
	seen := make(map[projectlane.Identity]bool)
	parents := make(map[string]int)
	for _, t := range w.Public {
		if t.NPMOptionalOf == "" {
			parents[t.watchRef()]++
		}
	}
	optional := make(map[[2]string]bool)
	for i, t := range w.Public {
		id := projectlane.Identity{Name: t.Name, Version: t.Version}
		ok := projectlane.ValidPackageName(t.Name) && t.Name == strings.ToLower(t.Name)
		if w.Ecosystem == cidelta.EcosystemComposer {
			ok = eco.ValidName(t.Name)
		}
		if !ok || (t.Version != "" && !validVersion(w.Ecosystem, t.Version)) || !public(w.Ecosystem, t.Name) {
			return fmt.Errorf("public entry %d is invalid, repeated or protected", i+1)
		}
		if t.NPMOptionalOf != "" {
			key := [2]string{t.NPMOptionalOf, t.installKey()}
			if w.Ecosystem != cidelta.EcosystemNPM || t.Version != "" || parents[t.NPMOptionalOf] != 1 ||
				optional[key] || t.NPMInstallAs != "" && (!eco.ValidName(t.NPMInstallAs) || t.NPMInstallAs == t.Name ||
				t.NPMInstallAs != strings.ToLower(t.NPMInstallAs) || !public(w.Ecosystem, t.NPMInstallAs)) {
				return fmt.Errorf("public entry %d needs one npm parent and a distinct public install key", i+1)
			}
			optional[key] = true
		} else {
			if seen[id] || t.NPMInstallAs != "" {
				return fmt.Errorf("public entry %d is repeated or has no npm parent", i+1)
			}
			seen[id] = true
		}
		if t.AnnouncedFor != "" {
			if _, err := cidelta.ParseUTCInstant(t.AnnouncedFor); err != nil {
				return errors.New("invalid announcement time")
			}
		}
		if t.DisclosedAt != "" {
			at, err := cidelta.ParseUTCInstant(t.DisclosedAt)
			if err != nil || collected != nil && at.After(*collected) {
				return errors.New("actual disclosure must be a public event at or before collection")
			}
		}
	}
	return nil
}

func (a Artifact) valid(eco string, t Target, checked time.Time) bool {
	released, err := cidelta.ParseUTCInstant(a.PublishedAt)
	if err != nil || released.After(checked) || a.Ecosystem != eco || a.Name != t.Name || !validVersion(eco, a.Version) ||
		t.Version != "" && t.Version != a.Version || !sha256Hex.MatchString(a.SHA256) {
		return false
	}
	return a.publicArchive()
}

func (a Artifact) publicArchive() bool {
	if a.Ecosystem == cidelta.EcosystemComposer {
		return githubArchive.MatchString(a.Source) && distSHA1.MatchString(a.Integrity)
	}
	_, bare, scoped := strings.Cut(a.Name, "/")
	if !scoped {
		bare = a.Name
	}
	want := "https://registry.npmjs.org/" + a.Name + "/-/" + bare + "-" + a.Version + ".tgz"
	sri, ok := strings.CutPrefix(a.Integrity, "sha512-")
	digest, err := base64.StdEncoding.Strict().DecodeString(sri)
	return a.Source == want && ok && err == nil && len(digest) == 64 && base64.StdEncoding.EncodeToString(digest) == sri
}

func (r Result) Reading() cidelta.IdentityReading {
	a := r.Artifact
	return cidelta.IdentityReading{Ecosystem: a.Ecosystem, Name: a.Name, Version: a.Version, PublishedAt: &a.PublishedAt, Signals: *r.Signals}
}

// LocalReading overlays a consumer block without changing signed evidence.
func (r Result) LocalReading(blocked bool) cidelta.IdentityReading {
	id := r.Reading()
	if blocked {
		id.Signals.Blocklist.Matched = true
		id.Signals.Blocklist.Reasons = append([]string{"local_blocklist"}, id.Signals.Blocklist.Reasons...)
	}
	return id
}

// Validate also runs before signing. An unavailable release and each missing
// signal remain evidence gaps in the signed record.
func (s Snapshot) Validate(now time.Time, public Public) error {
	started, e1 := cidelta.ParseUTCInstant(s.StartedAt)
	checked, e2 := cidelta.ParseUTCInstant(s.EvaluatedAt)
	expires, e3 := cidelta.ParseUTCInstant(s.ExpiresAt)
	if e1 != nil || e2 != nil || e3 != nil || started.After(checked) || checked.After(now) ||
		!expires.Equal(started.Add(Lifetime)) || !now.Before(expires) {
		return errors.New("expired or inconsistent Sas observation times")
	}
	if s.PolicyVersion != Policy {
		return errors.New("unsupported Sas policy")
	}
	w := Watch{SchemaVersion: s.SchemaVersion, Ecosystem: s.Ecosystem, Platform: s.Platform}
	for _, r := range s.Results {
		w.Public = append(w.Public, r.Request)
	}
	if err := w.Check(started, public); err != nil {
		return err
	}
	if err := s.checkOptionals(w); err != nil {
		return err
	}
	var readings []cidelta.IdentityReading
	seen := map[projectlane.Identity]Result{}
	for _, r := range s.Results {
		if r.Artifact == nil && r.Signals == nil {
			switch r.Gap {
			case platformGap:
				if s.Ecosystem != cidelta.EcosystemNPM {
					return errors.New("unexpected npm platform gap")
				}
			case "release_not_listed", "release_lookup_timeout", "registry_or_archive_rate_limited", "registry_or_archive_unavailable", "archive_integrity_mismatch",
				"unsupported_release", "unverified_registry_metadata", "unverified_staged_archive", "release_unavailable_or_unverified", noParent, noOptionalPin:
			default:
				return errors.New("unknown release gap")
			}
			continue
		}
		if r.Gap != "" || r.Artifact == nil || r.Signals == nil || !r.Artifact.valid(s.Ecosystem, r.Request, checked) {
			return errors.New("inconsistent Sas artifact or gap")
		}
		// A watched newest release can converge on a pinned version.
		key := projectlane.Identity{Name: r.Artifact.Name, Version: r.Artifact.Version}
		if previous, ok := seen[key]; ok {
			if *previous.Artifact != *r.Artifact || !reflect.DeepEqual(previous.Signals, r.Signals) {
				return errors.New("conflicting observations for one release")
			}
			continue
		}
		seen[key] = r
		readings = append(readings, r.Reading())
	}
	return cidelta.ValidateReadings(s.Ecosystem, readings)
}

// Matches compares every request field, including the origin's exact notice.
// Both supplementation and signing require this stronger comparison.
func (s Snapshot) Matches(w Watch) bool {
	return s.matches(w, func(a, b Target) bool { return a == b })
}

func (s Snapshot) matches(w Watch, same func(Target, Target) bool) bool {
	if w.SchemaVersion != s.SchemaVersion || w.Platform != s.Platform || w.Ecosystem != s.Ecosystem || len(s.Results) != len(w.Public) {
		return false
	}
	for i, r := range s.Results {
		if !same(w.Public[i], r.Request) {
			return false
		}
	}
	return true
}

func canonical(s Snapshot) ([]byte, error) {
	raw, err := json.Marshal(s)
	if err != nil || len(raw) > MaxDocument {
		return nil, errors.New("Sas observation exceeds its size limit")
	}
	return raw, nil
}

func parseCanonical(raw []byte) (Snapshot, error) {
	var s Snapshot
	if err := Decode(raw, &s); err != nil {
		return Snapshot{}, err
	}
	normalized, err := canonical(s)
	if err != nil || !bytes.Equal(raw, normalized) {
		return Snapshot{}, errors.New("noncanonical Sas payload")
	}
	return s, nil
}
