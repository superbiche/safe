package runstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"regexp"
	"time"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/strictjson"
)

// HostGrant is a local pin. A rewrite never inherits provenance or an
// override from the old version. Signed follow has its own writer.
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
	return err == nil && utf8.Valid(raw) && overrideFields(doc, false)
}

// Signed statements historically check date shape. Local grants and
// manual imports also check the calendar date.
func overrideFields(doc map[string]json.RawMessage, signed bool) bool {
	var ids []string
	var day string
	if json.Unmarshal(doc["advisories"], &ids) != nil ||
		len(ids) == 0 || json.Unmarshal(doc["accepted"], &day) != nil {
		return false
	}
	for _, id := range ids {
		if !advisoryID.MatchString(id) {
			return false
		}
	}
	if signed {
		return signedDay.MatchString(day)
	}
	_, err := time.Parse(time.DateOnly, day)
	return err == nil
}

func canonicalEcosystem(eco string) string {
	switch eco {
	case "py", "python", "uv", "pipx", "pypi":
		return "python"
	case "bun":
		return "npm"
	}
	return eco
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

// ErrHostName means removal found no exact key or valid normalized name.
var ErrHostName = errors.New("invalid host-allow package name")

// PrepareHost receives only the snapshot taken under the host writer lock.
// An update must still refer to the entry seen before the registry lookup.
func PrepareHost(raw []byte, name string, grant *HostGrant, reviewed []byte) (Edit, error) {
	return prepareHost(raw, name, grant, reviewed, hostEdit)
}

// ErrImportConflict means an otherwise valid store no longer matches the reviewed pin.
var ErrImportConflict = errors.New("host pin changed during import")

// PrepareHostImport requires an explicit pre-lookup observation. JSON null
// means the key was absent. Only a reviewed override may replace an existing
// pin, and only on the same version and canonical ecosystem.
func PrepareHostImport(raw []byte, name string, grant HostGrant, prior []byte) (Edit, error) {
	return prepareHost(raw, name, &grant, prior, hostImport)
}

func importMatches(row, prior []byte, grant *HostGrant) bool {
	if len(row) == 0 {
		return string(prior) == "null"
	}
	if len(grant.Override) == 0 || !samePin(row, prior) {
		return false
	}
	var fields map[string]json.RawMessage
	var version string
	if json.Unmarshal(row, &fields) != nil || json.Unmarshal(fields["version"], &version) != nil || version != grant.Version {
		return false
	}
	eco := "npm"
	if v := fields["ecosystem"]; !absent(v) && json.Unmarshal(v, &eco) != nil {
		return false
	}
	return canonicalEcosystem(eco) == canonicalEcosystem(grant.Ecosystem)
}

type hostOperation int

const (
	hostEdit hostOperation = iota
	hostImport
	hostAdd
)

func prepareHost(raw []byte, name string, grant *HostGrant, reviewed []byte, op hostOperation) (Edit, error) {
	doc, p, err := decode(raw)
	if err != nil || name == "" || !utf8.ValidString(name) {
		return Edit{}, errInvalid
	}
	if grant == nil {
		name = p.remove(name)
		if reviewed != nil {
			return Edit{}, errInvalid
		}
		if name == "" {
			return Edit{}, ErrHostName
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
		switch op {
		case hostAdd:
			current := p.rows[name]
			if (reviewed == nil && current != nil) || (reviewed != nil && !samePin(current, reviewed)) {
				return Edit{}, errInvalid
			}
		case hostImport:
			if !importVersion.MatchString(grant.Version) {
				return Edit{}, errInvalid
			}
			if !importMatches(p.rows[name], reviewed, grant) {
				return Edit{}, ErrImportConflict
			}
		default:
			if reviewed != nil && (len(grant.Override) != 0 || !samePin(p.rows[name], reviewed)) {
				return Edit{}, errInvalid
			}
		}
		if len(grant.Override) != 0 && !validOverride(grant.Override) {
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
