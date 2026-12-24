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

// LocalHostExport applies the record-installed rules to the same snapshot used
// for install allowances.
func LocalHostExport(day string, host, known []byte, lane bool) ([]byte, ClosureSkips, error) {
	var skipped ClosureSkips
	if _, err := time.Parse(time.DateOnly, day); err != nil {
		return nil, skipped, errInvalid
	}
	pins, err := portablePins(host)
	if err != nil {
		return nil, skipped, err
	}
	doc, err := strictjson.ParseObject(known)
	if err != nil || !utf8.Valid(known) {
		return nil, skipped, errInvalid
	}
	i, err := installs(doc["packages"])
	if err != nil {
		return nil, skipped, err
	}
	// The slot of a package holds its last check only. An answer of the
	// operator about another version is still theirs.
	for _, approved := range approvedInstalls(doc["approvals"]) {
		if !slices.ContainsFunc(i, func(a installAllowance) bool { return a.identity == approved.identity }) {
			i = append(i, approved)
		}
	}
	slices.SortStableFunc(i, func(a, b installAllowance) int { return a.compare(b.identity) })
	c, err := localClosures(doc["closure_confirmed"], lane, &skipped)
	if err != nil {
		return nil, skipped, err
	}
	slices.SortFunc(c, func(a, b closureAllowance) int { return a.compare(b.identity) })
	body, err := json.Marshal(hostExport{"safe-host-allow-export/1", day, pins, i, c})
	return body, skipped, err
}
