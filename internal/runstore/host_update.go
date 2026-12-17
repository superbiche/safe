package runstore

import (
	"encoding/json"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/runcli"
	"github.com/superbiche/safe/internal/strictjson"
)

var (
	ErrHostMissing   = errors.New("package not in host-allow")
	ErrHostEcosystem = errors.New("unsupported host-allow ecosystem")
)

// HostChange binds the operator's question, both probes and the final
// compare-and-replace to the same local or followed pin, including an observed absence.
type HostChange struct {
	Name, Version, Previous, Ecosystem, Registry string
	reviewed                                     json.RawMessage
	adding                                       bool
}

func ReviewHostUpdate(raw []byte, spec string) (HostChange, error) {
	var u HostChange
	at := strings.LastIndexByte(spec, '@')
	if at <= 0 || !importVersion.MatchString(spec[at+1:]) {
		return u, ErrHostName
	}
	name := spec[:at]
	if runcli.ParsePackage("npm", name).Role != "bare" || strings.TrimSpace(name) != name {
		return u, ErrHostName
	}
	_, p, err := decode(raw)
	if err != nil {
		return u, err
	}
	if p.rows[name] == nil {
		name = runcli.BlockName(name)
	}
	row := p.rows[name]
	if row == nil {
		return u, ErrHostMissing
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(row, &fields) != nil || json.Unmarshal(fields["version"], &u.Previous) != nil || !importVersion.MatchString(u.Previous) {
		return u, errInvalid
	}
	u.Ecosystem = "npm"
	if !importString(fields["ecosystem"], &u.Ecosystem) {
		return u, errInvalid
	}
	kind := pinRunner(u.Ecosystem)
	parsed := runcli.ParsePackage(kind, name)
	if parsed.Role != "bare" {
		return u, errInvalid
	}
	u.Name, u.Version, u.Registry, u.reviewed = name, spec[at+1:], canonicalEcosystem(u.Ecosystem), row
	if u.Registry == "npm" && !scriptVersion.MatchString(u.Version) {
		return u, ErrHostName
	}
	return u, nil
}

// ReviewHostAdd snapshots the destination key before the operator review.
// Unlike update, add can create a pin or explicitly replace an existing one.
func ReviewHostAdd(raw []byte, spec, ecosystem string) (HostChange, error) {
	var u HostChange
	at := strings.LastIndexByte(spec, '@')
	if at <= 0 {
		return u, ErrHostName
	}
	name, version := spec[:at], spec[at+1:]
	kind := pinRunner(ecosystem)
	if kind == "" {
		return u, ErrHostEcosystem
	}
	parsed := runcli.ParsePackage(kind, name)
	registry := canonicalEcosystem(ecosystem)
	if parsed.Role != "bare" || strings.TrimSpace(name) != name || !importVersion.MatchString(version) || (registry == "npm" && !scriptVersion.MatchString(version)) {
		return u, ErrHostName
	}
	_, p, err := decode(raw)
	if err != nil {
		return u, err
	}
	return HostChange{Name: parsed.Name, Version: version, Ecosystem: ecosystem, Registry: registry, reviewed: p.rows[parsed.Name], adding: true}, nil
}

func (u HostChange) Apply(snapshot []byte, sha, day string, advisories []string) (Edit, error) {
	grant := HostGrant{Version: u.Version, SHA: sha, Ecosystem: u.Ecosystem, Added: day}
	if !u.adding {
		if len(u.reviewed) == 0 || len(advisories) > 0 {
			return Edit{}, errInvalid
		}
		return PrepareHost(snapshot, u.Name, &grant, u.reviewed)
	}
	if len(advisories) > 0 {
		override, err := json.Marshal(struct {
			Advisories []string `json:"advisories"`
			Accepted   string   `json:"accepted"`
		}{advisories, day})
		if err != nil {
			return Edit{}, err
		}
		grant.Override = override
	}
	return prepareHost(snapshot, u.Name, &grant, u.reviewed, hostAdd)
}

// RegistryTarget checks the canonical name before it is used in a URL.
// Import and follow support legacy exact versions confirmed by the registry.
func RegistryTarget(registry, name, version string) bool {
	p := runcli.ParsePackage(pinRunner(registry), name)
	return (registry == "npm" || registry == "python") && p.Role == "bare" && p.Name == name && importVersion.MatchString(version)
}

// RegistryIntegrity accepts one exact version response. PyPI uses the first
// file's SHA-256, as in import and follow, and PEP 503 name equivalence.
func RegistryIntegrity(registry, name, version string, raw []byte) (string, error) {
	if registry == "npm" {
		name = strings.ToLower(name)
	}
	if !RegistryTarget(registry, name, version) {
		return "", ErrIntegrity
	}
	if registry == "npm" {
		_, sha, err := npmVersion(raw, name, version)
		return sha, err
	}
	doc, err := strictjson.ParseObject(raw)
	if err != nil || !utf8.Valid(raw) || registry != "python" {
		return "", ErrIntegrity
	}
	var info map[string]json.RawMessage
	var files []map[string]json.RawMessage
	var hashes map[string]json.RawMessage
	var gotName, gotVersion, sha string
	if json.Unmarshal(doc["info"], &info) != nil || json.Unmarshal(info["name"], &gotName) != nil ||
		runcli.ParsePackage("uv", gotName).Role != "bare" || privtrust.NormalizeName("python", gotName) != privtrust.NormalizeName("python", name) ||
		json.Unmarshal(info["version"], &gotVersion) != nil || gotVersion != version ||
		json.Unmarshal(doc["urls"], &files) != nil || len(files) == 0 || json.Unmarshal(files[0]["digests"], &hashes) != nil ||
		json.Unmarshal(hashes["sha256"], &sha) != nil || !validDigest(sha) {
		return "", ErrIntegrity
	}
	return "sha256-" + sha, nil
}

func validDigest(sha string) bool {
	return sha != "" && strings.IndexFunc(sha, unicode.IsSpace) < 0 && strings.IndexFunc(sha, unicode.IsControl) < 0
}
