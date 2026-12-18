package runstore

import (
	"bytes"
	"cmp"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/strictjson"
)

// SignedHostExport adds the origin and generation after the portable export is checked.
type hostExport struct {
	Schema   string             `json:"schema"`
	Exported string             `json:"exported"`
	Packages json.RawMessage    `json:"packages"`
	Installs []installAllowance `json:"install_allowances"`
	Closures []closureAllowance `json:"closure_allowances"`
}

type portablePin struct {
	Version   json.RawMessage `json:"version"`
	SHA       json.RawMessage `json:"sha"`
	Ecosystem json.RawMessage `json:"ecosystem"`
	Added     json.RawMessage `json:"added"`
	Override  json.RawMessage `json:"block_override,omitempty"`
}

type identity struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
}

func (a identity) compare(b identity) int {
	return cmp.Or(cmp.Compare(a.Ecosystem, b.Ecosystem), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version))
}

type installAllowance struct {
	identity
	Verdict string          `json:"verdict"`
	Allowed json.RawMessage `json:"allowed"`
}

type closureAllowance struct {
	identity
	Advisories []string `json:"advisories"`
	Wait       bool     `json:"wait"`
	Allowed    string   `json:"allowed"`
}

func portablePins(raw []byte) (json.RawMessage, error) {
	_, pins, err := decode(raw)
	if err != nil {
		return nil, err
	}
	for _, name := range pins.order {
		var row map[string]json.RawMessage
		if err := json.Unmarshal(pins.rows[name], &row); err != nil {
			return nil, err
		}
		pin := portablePin{Version: row["version"], SHA: row["sha"], Ecosystem: row["ecosystem"], Added: row["added"]}
		if string(row["block_override"]) != "null" {
			pin.Override = row["block_override"]
		}
		if err := pins.put(name, pin); err != nil {
			return nil, err
		}
	}
	return pins.encode()
}

var allowanceVersion = regexp.MustCompile(`^v?[0-9][A-Za-z0-9.+_!-]*\n?$`)

func exactAllowance(v string) bool {
	if !allowanceVersion.MatchString(v) {
		return false
	}
	core, _, _ := strings.Cut(strings.TrimPrefix(v, "v"), "-")
	core, _, _ = strings.Cut(core, "+")
	for part := range strings.SplitSeq(core, ".") {
		if part == "x" || part == "X" {
			return false
		}
	}
	return true
}

// Match jq's // defaults, which treat false as absent as well as null.
func absent(raw json.RawMessage) bool {
	return len(raw) == 0 || string(raw) == "null" || string(raw) == "false"
}

func installRow(key string, raw json.RawMessage) (installAllowance, bool) {
	var a installAllowance
	var row map[string]json.RawMessage
	if json.Unmarshal(raw, &row) != nil || json.Unmarshal(row["verdict"], &a.Verdict) != nil {
		return a, false
	}
	if !allowedVerdict(a.Verdict) {
		return a, false
	}
	var source string
	if s := row["source"]; !absent(s) && (json.Unmarshal(s, &source) != nil || source != "implicit-default") {
		return a, false
	}
	if json.Unmarshal(row["version"], &a.Version) != nil || !exactAllowance(a.Version) {
		return a, false
	}
	eco, name, ok := strings.Cut(key, ":")
	// The legacy jq end anchor also matches before a single final LF.
	n := strings.TrimSuffix(name, "\n")
	if !ok || n == "" || strings.IndexFunc(n, unicode.IsSpace) >= 0 {
		return a, false
	}
	a.Name, a.Ecosystem = name, canonicalEcosystem(eco)
	a.Allowed = row["first_allowed"]
	if absent(a.Allowed) {
		a.Allowed = json.RawMessage(`""`)
	}
	return a, true
}

// install-known may contain non-object values. They are ineligible, unlike
// malformed host pins, which stop the export. Read in file order so ties
// after ecosystem alias normalization preserve the original order.
func installs(raw json.RawMessage) ([]installAllowance, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, errInvalid
	}
	rows := []installAllowance{}
	for d.More() {
		k, err := d.Token()
		key, ok := k.(string)
		var value json.RawMessage
		if err != nil || !ok || d.Decode(&value) != nil {
			return nil, errInvalid
		}
		if row, ok := installRow(key, value); ok {
			rows = append(rows, row)
		}
	}
	slices.SortStableFunc(rows, func(a, b installAllowance) int { return a.compare(b.identity) })
	return rows, nil
}

// The shared record-installed predicate and lane switch select the keys.
// Project from those keys in the same install-known snapshot, so no second
// read can substitute a different confirmation.
func closures(raw, keys json.RawMessage) ([]closureAllowance, error) {
	var selected []string
	if strictjson.ExactDocument(keys) != nil || !utf8.Valid(keys) || json.Unmarshal(keys, &selected) != nil || selected == nil {
		return nil, errInvalid
	}
	rows := []closureAllowance{}
	if len(selected) == 0 {
		return rows, nil
	}
	var records map[string]json.RawMessage
	if json.Unmarshal(raw, &records) != nil {
		return nil, errInvalid
	}
	for _, key := range selected {
		var r map[string]json.RawMessage
		if json.Unmarshal(records[key], &r) != nil {
			return nil, errInvalid
		}
		var a closureAllowance
		var source string
		if json.Unmarshal(r["ecosystem"], &a.Ecosystem) != nil || a.Ecosystem != "npm" ||
			json.Unmarshal(r["source"], &source) != nil || source != "implicit-default" ||
			json.Unmarshal(r["name"], &a.Name) != nil || json.Unmarshal(r["version"], &a.Version) != nil ||
			key != "npm:"+a.Name+"@"+a.Version ||
			json.Unmarshal(r["advisories"], &a.Advisories) != nil || a.Advisories == nil ||
			json.Unmarshal(r["wait"], &a.Wait) != nil || string(r["wait"]) == "null" ||
			json.Unmarshal(r["first_allowed"], &a.Allowed) != nil || a.Allowed == "" {
			return nil, errInvalid
		}
		delete(records, key)
		rows = append(rows, a)
	}
	return rows, nil
}

// HostExport builds the unsigned schema from two independent store snapshots.
func HostExport(day string, host, known, keys []byte) ([]byte, error) {
	return buildHostExport(day, host, known, func(raw json.RawMessage) ([]closureAllowance, error) {
		return closures(raw, keys)
	})
}

func buildHostExport(day string, host, known []byte, selectClosures func(json.RawMessage) ([]closureAllowance, error)) ([]byte, error) {
	if _, err := time.Parse(time.DateOnly, day); err != nil {
		return nil, errInvalid
	}
	pins, err := portablePins(host)
	if err != nil {
		return nil, err
	}
	doc, err := strictjson.ParseObject(known)
	if err != nil || !utf8.Valid(known) {
		return nil, errInvalid
	}
	i, err := installs(doc["packages"])
	if err != nil {
		return nil, err
	}
	c, err := selectClosures(doc["closure_confirmed"])
	if err != nil {
		return nil, err
	}
	slices.SortFunc(c, func(a, b closureAllowance) int { return a.compare(b.identity) })
	return json.Marshal(hostExport{"safe-host-allow-export/1", day, pins, i, c})
}
