package kev

import (
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"time"
)

type transferCatalog struct {
	Count           int             `json:"count"`
	Vulnerabilities []transferEntry `json:"vulnerabilities"`
}

type transferEntry struct {
	CVEID string `json:"cveID"`
}

// PublicTransfer validates a complete stored CISA KEV catalog and its original
// cisa-kev-fetched timestamp line, returning a deterministic minimal JSON
// catalog containing only count and sorted distinct cveID fields alongside the
// original fetch timestamp.
//
// The fetched line must be a canonical unsigned decimal Unix timestamp in
// seconds followed by a single newline, not in the future relative to now and
// at most maxAge old. Any invalid, partial, ambiguous or stale input returns
// nil, the zero time and false.
func PublicTransfer(raw, fetched []byte, now time.Time) (catalog []byte, fetchedAt time.Time, ok bool) {
	at, ok := parseFetched(fetched)
	if !ok || at.After(now) || now.Sub(at) > maxAge {
		return nil, time.Time{}, false
	}
	parsed, err := Parse(raw)
	if err != nil {
		return nil, time.Time{}, false
	}
	ids := make([]string, 0, len(parsed.cves))
	for id := range parsed.cves {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	entries := make([]transferEntry, len(ids))
	for i, id := range ids {
		entries[i] = transferEntry{CVEID: id}
	}
	minimal, err := json.Marshal(transferCatalog{
		Count:           len(entries),
		Vulnerabilities: entries,
	})
	if err != nil {
		return nil, time.Time{}, false
	}
	roundTrip, err := Parse(minimal)
	if err != nil || roundTrip.Digest() != parsed.Digest() || !maps.Equal(roundTrip.cves, parsed.cves) {
		return nil, time.Time{}, false
	}
	return minimal, at, true
}

// parseFetched parses a canonical unsigned decimal Unix seconds line terminated
// by a single LF, keeping the 12-digit width limit accepted by stamp.
func parseFetched(raw []byte) (time.Time, bool) {
	if len(raw) < 2 || raw[len(raw)-1] != '\n' {
		return time.Time{}, false
	}
	digits := raw[:len(raw)-1]
	if len(digits) > 12 || (len(digits) > 1 && digits[0] == '0') {
		return time.Time{}, false
	}
	for _, b := range digits {
		if b < '0' || b > '9' {
			return time.Time{}, false
		}
	}
	sec, err := strconv.ParseInt(string(digits), 10, 64)
	if err != nil {
		return time.Time{}, false
	}
	return time.Unix(sec, 0).UTC(), true
}
