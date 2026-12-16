package runstore

import (
	"encoding/json"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/runcli"
	"github.com/superbiche/safe/internal/strictjson"
)

// A FollowObservation combines a normalized signed row with the result of
// the pre-lock lookup. Override retains the statement's compact key order.
type FollowObservation struct {
	Name, Version, Ecosystem, SHA, Added, Override string
	Local, RegistrySHA                             string
}

type followCollection struct {
	Candidates []followCandidate   `json:"candidates"`
	IDs        []string            `json:"ids"`
	Overrides  map[string][]string `json:"overrides"`
}

// CollectFollow builds the statement projection before selecting candidates.
// The ledger later intersects IDs with applied pins. An already-applied pin
// must remain in this projection even though it needs no registry request.
func CollectFollow(origin, stamp string, rows []FollowObservation) ([]byte, error) {
	if _, err := followEpoch(stamp); err != nil || !signedHost.MatchString(origin) {
		return nil, errInvalid
	}
	out := followCollection{[]followCandidate{}, make([]string, 0, len(rows)), make(map[string][]string)}
	for _, r := range rows {
		pkg := runcli.ParsePackage(pinRunner(r.Ecosystem), r.Name)
		if pkg.Role != "bare" || pkg.Name != r.Name || !importVersion.MatchString(r.Version) ||
			!utf8.ValidString(r.SHA) || !utf8.ValidString(r.RegistrySHA) || strings.ContainsAny(r.SHA, "\x00\r\n") {
			return nil, errInvalid
		}
		if r.Added != "" {
			if _, err := time.Parse(time.DateOnly, r.Added); err != nil {
				return nil, errInvalid
			}
		}
		key := canonicalEcosystem(r.Ecosystem) + ":" + r.Name + "@" + r.Version
		out.IDs = append(out.IDs, key)
		if r.Override != "" {
			doc, err := strictjson.ParseObject([]byte(r.Override))
			if err != nil || !utf8.ValidString(r.Override) || !overrideFields(doc, true) {
				return nil, errInvalid
			}
			var ids []string
			if json.Unmarshal(doc["advisories"], &ids) != nil {
				return nil, errInvalid
			}
			slices.Sort(ids)
			// Aliases can produce the same key. As in the original projection,
			// the last explicit override wins, and an omitted one leaves it alone.
			out.Overrides[key] = slices.Compact(ids)
		}

		c := followCandidate{Name: r.Name, Version: r.Version, Ecosystem: r.Ecosystem, Added: r.Added, Override: r.Override, Generation: stamp}
		switch r.Local {
		case "skip", "present":
			if r.RegistrySHA != "" {
				return nil, errInvalid
			}
			if r.Local == "skip" {
				continue
			}
			c.Disposition, c.SHA = "present", r.SHA
		case "absent", "different":
			if r.RegistrySHA == "" || (r.SHA != "" && r.RegistrySHA != r.SHA) {
				continue
			}
			c.Disposition, c.SHA = "verified", r.RegistrySHA
			if r.Local == "different" {
				c.Disposition = "replace"
			}
		default:
			return nil, errInvalid
		}
		out.Candidates = append(out.Candidates, c)
	}
	return json.Marshal(out)
}
