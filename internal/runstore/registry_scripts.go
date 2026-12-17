package runstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/runcli"
	"github.com/superbiche/safe/internal/strictjson"
)

var ErrIntegrity = errors.New("missing registry integrity")

func ScriptIdentity(spec string) (name, version string) {
	p := runcli.ParsePackage("npm", spec)
	if p.Role != "explicit" {
		return p.Name, ""
	}
	version = spec[strings.LastIndexByte(spec, '@')+1:]
	if strings.Count(spec, "@") != 1+strings.Count(p.Name, "@") || !scriptVersion.MatchString(version) {
		version = ""
	}
	return p.Name, version
}

// RegistryScripts binds both the preview and integrity to one exact
// version document. Keep registry order, including for scoped packages.
func RegistryScripts(raw []byte, name, version string) (*ScriptGrant, string, error) {
	doc, sha, err := npmVersion(raw, name, version)
	if err != nil {
		return nil, "", err
	}
	scripts := doc["scripts"]
	if scripts == nil || string(scripts) == "null" {
		scripts = []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(scripts))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, "", errInvalid
	}
	hooks := packages{rows: make(map[string]json.RawMessage)}
	var preview strings.Builder
	for dec.More() {
		tok, err := dec.Token()
		hook, ok := tok.(string)
		var value json.RawMessage
		if err != nil || !ok || dec.Decode(&value) != nil {
			return nil, "", errInvalid
		}
		if !lifecycle(hook) {
			continue
		}
		var command string
		if value[0] != '"' || json.Unmarshal(value, &command) != nil {
			return nil, "", errInvalid
		}
		hooks.order = append(hooks.order, hook)
		hooks.rows[hook] = value
		if strings.IndexFunc(command, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
			command = strconv.Quote(command)
		}
		preview.WriteString("  " + hook + ": " + command + "\n")
	}
	snapshot, err := hooks.encode()
	if err != nil {
		return nil, "", err
	}
	return &ScriptGrant{Version: version, SHA: sha, Ecosystem: "npm", Scripts: snapshot}, preview.String(), nil
}

func npmVersion(raw []byte, name, version string) (map[string]json.RawMessage, string, error) {
	doc, err := strictjson.ParseObject(raw)
	var actualName, actualVersion string
	if err != nil || !utf8.Valid(raw) || json.Unmarshal(doc["name"], &actualName) != nil || actualName != name || json.Unmarshal(doc["version"], &actualVersion) != nil || actualVersion != version {
		return nil, "", errInvalid
	}
	dist, err := strictjson.ParseObject(doc["dist"])
	var sha string
	digest := dist["integrity"]
	if digest == nil || string(digest) == "null" {
		digest = dist["shasum"]
	}
	if err != nil || json.Unmarshal(digest, &sha) != nil || !validDigest(sha) {
		return nil, "", ErrIntegrity
	}
	return doc, sha, nil
}
