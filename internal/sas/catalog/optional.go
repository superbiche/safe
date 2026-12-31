package catalog

import (
	"encoding/json"
	"strings"

	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/strictjson"
)

// NPMOptional names one companion package the public watch approves: a tool may
// ship its executable in a separate package, per platform, that its manifest
// lists in optionalDependencies. Name is the package's name in the public
// registry. As is the exact optionalDependencies key it is installed under;
// empty means Name. They differ for an npm alias:
//
//	"@openai/codex-linux-x64": "npm:@openai/codex@0.180.0-linux-x64"
//
// has Name @openai/codex and As @openai/codex-linux-x64.
type NPMOptional struct {
	Name string
	As   string
}

func (r NPMOptional) key() string {
	if r.As != "" {
		return r.As
	}
	return r.Name
}

// Read the section from the same strictly decoded object as the archive
// metadata. A second spelling makes the whole section ambiguous.
func optionalSection(root map[string]json.RawMessage) json.RawMessage {
	if strictjson.RejectVariants(root, "optionalDependencies") != nil {
		return nil
	}
	return root["optionalDependencies"]
}

// optionalPins reads the exact version a release pins for each requested
// companion. The answer has one element per request,
// in order: the exact version, or "" when the manifest does not pin that
// companion. One refused companion does not affect the others.
//
// Only two forms of value are read: a strict version, when the key is the
// registry name itself, and npm:<Name>@<strict version>. A range, a tag, a URL,
// a path or another package's name is refused, never resolved. A key or section
// with a second spelling (another case) is ambiguous and refused. Only
// optionalDependencies is read, and only for the companions requested: nothing
// is discovered.
func optionalPins(raw json.RawMessage, requests []NPMOptional) []string {
	versions := make([]string, len(requests))
	var optional map[string]json.RawMessage
	if json.Unmarshal(raw, &optional) != nil {
		return versions
	}
	// Count variants in one pass. A registry can return many more
	// unrelated keys than the watch requested.
	spellings := make(map[string]int, len(requests))
	for _, r := range requests {
		spellings[strictjson.FoldName(r.key())] = 0
	}
	for name := range optional {
		folded := strictjson.FoldName(name)
		if _, ok := spellings[folded]; ok {
			spellings[folded]++
		}
	}
	for i, request := range requests {
		key := request.key()
		if spellings[strictjson.FoldName(key)] == 1 {
			versions[i] = npmOptionalVersion(optional[key], request)
		}
	}
	return versions
}

func npmOptionalVersion(raw json.RawMessage, request NPMOptional) string {
	key := request.key()
	eco, ok := projectlane.EcosystemOf(ecosystemNPM)
	if !ok || !eco.ValidName(request.Name) || !eco.ValidName(key) {
		return ""
	}
	var spec string
	if json.Unmarshal(raw, &spec) != nil {
		return ""
	}
	version, aliased := strings.CutPrefix(spec, "npm:"+request.Name+"@")
	if !aliased && key != request.Name || !projectlane.StrictVersion(version) {
		return ""
	}
	return version
}
