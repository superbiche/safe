package runstore

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/strictjson"
)

// A candidate comes from an already verified statement. Only verified and
// replace have a registry result. Present must never recreate a removed pin.
type followCandidate struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	SHA         string `json:"sha"`
	Ecosystem   string `json:"ecosystem"`
	Added       string `json:"added"`
	Generation  string `json:"generation"`
	Disposition string `json:"disposition"`
	Override    string `json:"block_override"`
}

type followedPin struct {
	Version    string          `json:"version"`
	SHA        string          `json:"sha"`
	Ecosystem  string          `json:"ecosystem"`
	Added      string          `json:"added"`
	Origin     string          `json:"followed_from"`
	Generation string          `json:"followed_generation"`
	Override   json.RawMessage `json:"block_override,omitempty"`
}

// FollowPinPlan carries a row only when the host store needs a write.
// A keep still marks the identity in the ledger.
type FollowPinPlan struct {
	Identity        string
	Action          string
	PriorGeneration string
	Refused         bool
	Row             []byte
}

// PrepareFollowPin compares the locked local observation (or a preview's
// planned row) with one candidate before the caller publishes its mark.
func PrepareFollowPin(origin, stamp, today string, ledger, candidate, local []byte) (FollowPinPlan, error) {
	g, m, err := readGeneration(ledger, origin, stamp, "")
	if err != nil || g.Action != "current" || !utf8.Valid(candidate) || !utf8.Valid(local) {
		return FollowPinPlan{}, errInvalid
	}
	var c followCandidate
	if strictjson.ExactDocument(candidate) != nil || json.Unmarshal(candidate, &c) != nil ||
		c.Generation != stamp || c.Name == "" || strings.ContainsAny(c.Name, "\x00\r\n") || !importVersion.MatchString(c.Version) {
		return FollowPinPlan{}, errInvalid
	}
	switch c.Disposition {
	case "present":
	case "verified", "replace":
		if c.SHA == "" {
			return FollowPinPlan{}, errInvalid
		}
	default:
		return FollowPinPlan{}, errInvalid
	}
	if pinRunner(c.Ecosystem) == "" {
		return FollowPinPlan{}, errInvalid
	}
	row, err := strictjson.ParseObject(local)
	if err != nil {
		return FollowPinPlan{}, errInvalid
	}
	var version, from, prior string
	eco := "npm"
	for key, dest := range map[string]*string{"version": &version, "followed_from": &from, "followed_generation": &prior, "ecosystem": &eco} {
		if raw := row[key]; !absent(raw) && !importString(raw, dest) {
			return FollowPinPlan{}, errInvalid
		}
	}
	id := c.Name + "@" + c.Version
	if slices.Contains(m.applied, id) {
		return FollowPinPlan{}, errInvalid
	}
	// A legacy row has no stamp. Only its exact applied identity can
	// associate it with the other origin's high-water mark.
	if from != "" && prior == "" && version != "invalid" {
		other, marks, err := readGeneration(ledger, from, stamp, "")
		if err != nil {
			return FollowPinPlan{}, errInvalid
		}
		if slices.Contains(marks.applied, c.Name+"@"+version) {
			prior = other.Prior
		}
	}
	plan := FollowPinPlan{Identity: id, PriorGeneration: prior, Refused: slices.Contains(m.refused, id)}
	switch {
	case version == "invalid":
		plan.Action = "conflict"
	case version != "" && canonicalEcosystem(eco) != canonicalEcosystem(c.Ecosystem):
		plan.Action = "ecosystem"
	case version != "" && version != c.Version && c.Disposition != "replace":
		plan.Action = "conflict"
	case plan.Refused && prior == "" && version != c.Version:
		plan.Action = "skip"
	case version != "" && version != c.Version:
		plan.Action = "replace"
		if prior != "" {
			incoming, _ := followEpoch(stamp) // checked by readGeneration
			existing, err := followEpoch(prior)
			if err != nil {
				plan.Action = "malformed"
			} else if incoming <= existing {
				plan.Action = "refuse"
			}
		}
	case version == "" && c.Disposition != "present":
		plan.Action = "add"
	default:
		plan.Action = "keep"
		// A signed statement is indented and the store is not.
		old := row["block_override"]
		if absent(old) {
			old = nil
		}
		if version == c.Version && from == origin && c.Disposition != "verified" && compact(string(old)) != compact(c.Override) {
			plan.Action = "refresh"
			if c.Disposition == "present" {
				c.SHA = ""
				if !absent(row["sha"]) && !importString(row["sha"], &c.SHA) {
					return FollowPinPlan{}, errInvalid
				}
			}
		}
	}
	switch plan.Action {
	case "add", "replace", "refresh":
		if c.Added == "" {
			c.Added = today
		}
		if _, err := time.Parse(time.DateOnly, c.Added); err != nil {
			return FollowPinPlan{}, errInvalid
		}
		if c.Override != "" {
			override, err := strictjson.ParseObject([]byte(c.Override))
			if err != nil || !overrideFields(override, true) {
				return FollowPinPlan{}, errInvalid
			}
		}
		plan.Row, err = json.Marshal(followedPin{c.Version, c.SHA, c.Ecosystem, c.Added, origin, stamp, json.RawMessage(c.Override)})
		if err != nil {
			return FollowPinPlan{}, err
		}
	}
	return plan, nil
}

// compact is a JSON text without the spaces between its parts, and any other
// text as it is.
func compact(text string) string {
	var out bytes.Buffer
	if json.Compact(&out, []byte(text)) != nil {
		return text
	}
	return out.String()
}
