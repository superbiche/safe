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

var ErrHostMissing = errors.New("package not in host-allow")

// HostUpdate binds the operator's question, both probes and the final
// compare-and-replace to the same existing local or followed pin.
type HostUpdate struct {
	Name, Version, Previous, Ecosystem, Registry string
	reviewed                                     json.RawMessage
}

func ReviewHostUpdate(raw []byte, spec string) (HostUpdate, error) {
	var u HostUpdate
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

func (u HostUpdate) Apply(snapshot []byte, sha, day string) (Edit, error) {
	if len(u.reviewed) == 0 {
		return Edit{}, errInvalid
	}
	return PrepareHost(snapshot, u.Name, &HostGrant{Version: u.Version, SHA: sha, Ecosystem: u.Ecosystem, Added: day}, u.reviewed)
}

// RegistryIntegrity accepts one exact version response. PyPI uses the first
// file's SHA-256, as in import and follow, and PEP 503 name equivalence.
func (u HostUpdate) RegistryIntegrity(raw []byte) (string, error) {
	if u.Registry == "npm" {
		_, sha, err := npmVersion(raw, strings.ToLower(u.Name), u.Version)
		return sha, err
	}
	doc, err := strictjson.ParseObject(raw)
	if err != nil || !utf8.Valid(raw) || u.Registry != "python" {
		return "", ErrIntegrity
	}
	var info map[string]json.RawMessage
	var files []map[string]json.RawMessage
	var hashes map[string]json.RawMessage
	var name, version, sha string
	if json.Unmarshal(doc["info"], &info) != nil || json.Unmarshal(info["name"], &name) != nil ||
		runcli.ParsePackage("uv", name).Role != "bare" || privtrust.NormalizeName("python", name) != privtrust.NormalizeName("python", u.Name) ||
		json.Unmarshal(info["version"], &version) != nil || version != u.Version ||
		json.Unmarshal(doc["urls"], &files) != nil || len(files) == 0 || json.Unmarshal(files[0]["digests"], &hashes) != nil ||
		json.Unmarshal(hashes["sha256"], &sha) != nil || !validDigest(sha) {
		return "", ErrIntegrity
	}
	return "sha256-" + sha, nil
}

func validDigest(sha string) bool {
	return sha != "" && strings.IndexFunc(sha, unicode.IsSpace) < 0 && strings.IndexFunc(sha, unicode.IsControl) < 0
}
