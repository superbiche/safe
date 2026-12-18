package runstore

import (
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/runcli"
	"github.com/superbiche/safe/internal/strictjson"
)

// ImportRow describes a candidate, never a grant. Only the live registry
// can confirm that a digit-leading version really names an exact release.
type ImportRow struct {
	State     string          `json:"state"`
	Name      string          `json:"name"`
	Version   string          `json:"version"`
	Ecosystem string          `json:"ecosystem"`
	SHA       string          `json:"sha"`
	Added     string          `json:"added"`
	Override  json.RawMessage `json:"override"`
}

var importVersion = regexp.MustCompile(`^[0-9][A-Za-z0-9.+_!-]*$`)

// Keep legacy optional fields type-checked, but never copy a reason or
// followed provenance. A line break must not become a different identity
// through command substitution or add a line to the operator's report.
func importString(raw json.RawMessage, dest *string) bool {
	if len(raw) == 0 || string(raw) == "null" {
		return true
	}
	return json.Unmarshal(raw, dest) == nil && !strings.ContainsAny(*dest, "\x00\r\n")
}

// Portable pins use the same runner grammar in import and signed follow.
func pinRunner(eco string) string {
	switch eco {
	case "npm", "bun":
		return eco
	case "py", "python", "uv", "pipx":
		return "uv"
	}
	return ""
}

func importRow(name string, raw json.RawMessage, signed bool) ImportRow {
	bad := ImportRow{State: "fields", Name: name}
	if strings.ContainsAny(name, "\x00\r\n") {
		bad.Name = "[invalid name]"
		return bad
	}
	var row map[string]json.RawMessage
	if json.Unmarshal(raw, &row) != nil || row == nil {
		bad.State = "object"
		return bad
	}
	r := ImportRow{Name: name, Ecosystem: "npm"}
	if v := row["version"]; len(v) == 0 || v[0] != '"' || !importString(v, &r.Version) ||
		!importString(row["ecosystem"], &r.Ecosystem) || !importString(row["sha"], &r.SHA) {
		return bad
	}
	for _, k := range []string{"added", "reason"} {
		if v := row[k]; len(v) != 0 && string(v) != "null" && v[0] != '"' {
			return bad
		}
	}
	if v := row["block_override"]; len(v) > 0 && string(v) != "null" {
		var override map[string]json.RawMessage
		if json.Unmarshal(v, &override) != nil || !overrideFields(override, signed) {
			return bad
		}
		r.Override = v
	}
	kind := pinRunner(r.Ecosystem)
	if kind == "" {
		bad.State, bad.Ecosystem = "ecosystem", r.Ecosystem
		return bad
	}
	if !importVersion.MatchString(r.Version) {
		bad.State, bad.Version = "version", r.Version
		return bad
	}
	pkg := runcli.ParsePackage(kind, strings.Trim(name, " \t\v\f"))
	if pkg.Role != "bare" {
		bad.State = "name"
		return bad
	}
	r.State, r.Name = "ready", pkg.Name
	var added string
	if json.Unmarshal(row["added"], &added) == nil {
		if _, err := time.Parse(time.DateOnly, added); err == nil {
			r.Added = added
		}
	}
	return r
}

// HostImport prepares manual imports only. Both portable schemas carry
// packages. Neither schema grants manual imports any follower allowances.
func HostImport(raw []byte) ([]ImportRow, error) {
	doc, err := strictjson.ParseObject(raw)
	if err != nil || !utf8.Valid(raw) {
		return nil, errInvalid
	}
	var schema string
	if json.Unmarshal(doc["schema"], &schema) != nil ||
		(schema != "safe-host-allow-export/1" && schema != "safe-host-allow-export/2") {
		return nil, errInvalid
	}
	return importRows(doc["packages"], false)
}

func importRows(raw json.RawMessage, signed bool) ([]ImportRow, error) {
	var entries map[string]json.RawMessage
	if json.Unmarshal(raw, &entries) != nil || entries == nil {
		return nil, errInvalid
	}
	rows := make([]ImportRow, 0, len(entries))
	for _, key := range slices.Sorted(maps.Keys(entries)) {
		rows = append(rows, importRow(key, entries[key], signed))
	}
	return rows, nil
}

// ImportReview binds the exact pre-fetch observation, including absence.
// A matching pin is already present unless the import changes its override.
type ImportReview struct {
	Registry string
	Present  bool
	Conflict string
	prior    json.RawMessage
	row      ImportRow
}

func ReviewHostImport(raw []byte, row ImportRow) (ImportReview, error) {
	registry := canonicalEcosystem(row.Ecosystem)
	if row.State != "ready" || !RegistryTarget(registry, row.Name, row.Version) {
		return ImportReview{}, errInvalid
	}
	_, p, err := decode(raw)
	if err != nil {
		return ImportReview{}, err
	}
	review := ImportReview{Registry: registry, row: row, prior: p.rows[row.Name]}
	if review.prior == nil {
		review.prior = json.RawMessage("null")
		return review, nil
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(review.prior, &fields) != nil {
		return ImportReview{}, errInvalid
	}
	eco, version := "npm", ""
	if v := fields["ecosystem"]; !absent(v) && json.Unmarshal(v, &eco) != nil {
		eco = "invalid"
	}
	if canonicalEcosystem(eco) != registry {
		review.Conflict = "ecosystem"
	} else if json.Unmarshal(fields["version"], &version) != nil || version != row.Version {
		review.Conflict = "version"
	} else {
		review.Present = len(row.Override) == 0 || samePin(fields["block_override"], row.Override)
	}
	return review, nil
}

// Apply never uses the digest from the file as evidence of registry integrity.
func (v ImportReview) Apply(snapshot []byte, sha, today string) (Edit, error) {
	r := v.row
	if v.Present || v.Conflict != "" || sha == "" || (r.SHA != "" && sha != r.SHA) {
		return Edit{}, errInvalid
	}
	day := r.Added
	if day == "" {
		day = today
	}
	return PrepareHostImport(snapshot, r.Name, HostGrant{Version: r.Version, SHA: sha, Ecosystem: r.Ecosystem, Added: day, Override: r.Override}, v.prior)
}
