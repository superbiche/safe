package projectlane

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/strictjson"
)

// The advisory-record cache (spec 1625, ticket 1671): what the lane's advisory reader may keep between two commands, and
// the strict reading of an entry on disk. The store itself is advisorycache_linux.go.
//
// What the checks hold, and what they do not: an entry is the local user's (owner, mode, no link, a strict document naming
// its own key); that is not proof that the lane wrote it. A process of the same user can write a reading for a non-malware
// advisory, as it can write a publish time. The store can neither create nor hide a membership, a known-malware record or a
// blocklist entry: those are asked of the service and read from the blocklist on every command.
const (
	// AdvisoryCacheSchema is the version of an entry.
	AdvisoryCacheSchema = 2
	// AdvisoryMaxAge is how long a reading is trusted at most: one day, a constant (the bound the scan cache sets for a reading).
	AdvisoryMaxAge = 24 * time.Hour
	// AdvisoryCap is the number of entries the store keeps.
	AdvisoryCap = 10000
)

// AdvisoryKey names one reading.
type AdvisoryKey struct {
	ID       string `json:"id"`
	Modified string `json:"modified"`
	Package  string `json:"package"`
}

// AdvisoryReading is one stored reading: the classification of the record for the package, or the fact that the record
// is withdrawn (it is then no advisory of anything, and carries no band). LowImpact is AdvisoryHit's. Fetched is when the record was fetched, in
// seconds since the epoch.
type AdvisoryReading struct {
	AdvisoryKey
	Severity  string `json:"severity"`
	LowImpact bool   `json:"low_impact"`
	Withdrawn bool   `json:"withdrawn"`
	Fetched   int64  `json:"fetched"`
}

var readingMembers = []string{"id", "modified", "package", "severity", "low_impact", "withdrawn", "fetched"}

// A classification safe stores: the four bands. "unknown" (a record that could not be classified) is never stored.
func storableSeverity(severity string) bool {
	switch severity {
	case "critical", "high", "moderate", "low":
		return true
	}
	return false
}

// A key's parts are one printable line: they name a file and are compared as written.
func advisoryKeyOK(key AdvisoryKey) bool {
	for _, part := range []string{key.ID, key.Modified, key.Package} {
		if part == "" || len(part) > 512 || strings.ContainsAny(part, "\x00\n\r") {
			return false
		}
	}
	return true
}

// validReading is what the store holds: a key that is one line each, and either a withdrawn record with
// no band or a record with one of the four.
func validReading(reading AdvisoryReading) bool {
	if !advisoryKeyOK(reading.AdvisoryKey) {
		return false
	}
	if reading.Withdrawn {
		return reading.Severity == "" && !reading.LowImpact
	}
	return storableSeverity(reading.Severity)
}

// strictObject decodes raw as exactly one JSON object into into: one document (a stray closing delimiter, a second document or
// trailing data is refused), no member named twice, no second spelling of a required name (another case, a Unicode fold), every
// required member present and not null, no member the type does not name. The repository's strict readers do the work.
func strictObject(raw []byte, into any, required ...string) error {
	members, err := strictjson.ParseObject(raw)
	if err != nil {
		return err
	}
	if err := strictjson.RejectVariants(members, required...); err != nil {
		return err
	}
	for _, name := range required {
		value, present := members[name]
		if !present || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fmt.Errorf("member %q is missing or null", name)
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return err
	}
	return nil
}

// the writer's own temporary names: ".new-" and 32 lowercase hexadecimal digits. Nothing else is ever removed as a leftover.
var tempNamePattern = regexp.MustCompile(`^\.new-[0-9a-f]{32}$`)

// the names of entries: 64 lowercase hexadecimal digits
var entryNamePattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
