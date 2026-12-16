package runstore

import (
	"bytes"
	"encoding/json"
	"reflect"
	"regexp"
	"time"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/strictjson"
)

// HostGrant is a local pin. A rewrite never inherits provenance or an
// override from the old version. Imports and followed pins have other writers.
type HostGrant struct {
	Version   string          `json:"version"`
	SHA       string          `json:"sha"`
	Ecosystem string          `json:"ecosystem"`
	Added     string          `json:"added"`
	Override  json.RawMessage `json:"block_override,omitempty"`
}

var advisoryID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]*$`)

func validOverride(raw []byte) bool {
	doc, err := strictjson.ParseObject(raw)
	var ids []string
	var day string
	if err != nil || !utf8.Valid(raw) || json.Unmarshal(doc["advisories"], &ids) != nil ||
		len(ids) == 0 || json.Unmarshal(doc["accepted"], &day) != nil {
		return false
	}
	for _, id := range ids {
		if !advisoryID.MatchString(id) {
			return false
		}
	}
	_, err = time.Parse(time.DateOnly, day)
	return err == nil
}

// Compare the reviewed row, not the entire pre-review file. The shell
// formatted the row with jq, so spacing and object key order may differ.
func samePin(row, reviewed []byte) bool {
	if len(row) == 0 || !utf8.Valid(reviewed) {
		return false
	}
	if _, err := strictjson.ParseObject(reviewed); err != nil {
		return false
	}
	var a, b map[string]any
	for _, item := range []struct {
		raw  []byte
		dest *map[string]any
	}{{row, &a}, {reviewed, &b}} {
		d := json.NewDecoder(bytes.NewReader(item.raw))
		d.UseNumber()
		if d.Decode(item.dest) != nil {
			return false
		}
	}
	return reflect.DeepEqual(a, b)
}

// PrepareHost receives only the snapshot taken under the host writer lock.
// An update must still refer to the entry seen before the registry lookup.
func PrepareHost(raw []byte, name string, grant *HostGrant, reviewed []byte) (Edit, error) {
	doc, p, err := decode(raw)
	if err != nil || name == "" || !utf8.ValidString(name) {
		return Edit{}, errInvalid
	}
	if grant == nil {
		name = p.remove(name)
		if name == "" || reviewed != nil {
			return Edit{}, errInvalid
		}
	} else {
		switch grant.Ecosystem {
		case "npm", "bun", "py", "python", "uv", "pipx":
		default:
			return Edit{}, errInvalid
		}
		if _, err := time.Parse(time.DateOnly, grant.Added); err != nil ||
			grant.Version == "" || grant.Version == "latest" || !utf8.ValidString(grant.Version) ||
			grant.SHA == "" || !utf8.ValidString(grant.SHA) {
			return Edit{}, errInvalid
		}
		if reviewed != nil {
			if len(grant.Override) != 0 || !samePin(p.rows[name], reviewed) {
				return Edit{}, errInvalid
			}
		} else if len(grant.Override) != 0 && !validOverride(grant.Override) {
			return Edit{}, errInvalid
		}
		if err := p.put(name, grant); err != nil {
			return Edit{}, err
		}
	}
	doc["packages"], err = p.encode()
	if err != nil {
		return Edit{}, err
	}
	return Edit{Document: doc, Key: name, Count: len(p.rows)}, nil
}
