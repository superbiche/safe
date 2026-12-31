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

// npmOptionalVersions reads the exact version a release pins for each requested
// companion. raw is the whole version manifest, already accepted by
// parseManifest for the release asked. The answer has one element per request,
// in order: the exact version, or "" when the manifest does not pin that
// companion. One refused companion does not affect the others.
//
// Only two forms of value are read: a strict version, when the key is the
// registry name itself, and npm:<Name>@<strict version>. A range, a tag, a URL,
// a path or another package's name is refused, never resolved. A key or section
// with a second spelling (another case) is ambiguous and refused. Only
// optionalDependencies is read, and only for the companions requested: nothing
// is discovered.
func npmOptionalVersions(raw []byte, requests []NPMOptional) []string {
	versions := make([]string, len(requests))
	root, err := strictjson.ParseObject(raw)
	if err != nil || strictjson.RejectVariants(root, "optionalDependencies") != nil {
		return versions
	}
	var optional map[string]json.RawMessage
	if json.Unmarshal(root["optionalDependencies"], &optional) != nil {
		return versions
	}
	for i, request := range requests {
		versions[i] = npmOptionalVersion(optional, request)
	}
	return versions
}

func npmOptionalVersion(optional map[string]json.RawMessage, request NPMOptional) string {
	key := request.As
	if key == "" {
		key = request.Name
	}
	eco, ok := projectlane.EcosystemOf(ecosystemNPM)
	if !ok || !eco.ValidName(request.Name) || !eco.ValidName(key) || strictjson.RejectVariants(optional, key) != nil {
		return ""
	}
	var spec string
	if json.Unmarshal(optional[key], &spec) != nil {
		return ""
	}
	version, aliased := strings.CutPrefix(spec, "npm:"+request.Name+"@")
	if !aliased && key != request.Name || !projectlane.StrictVersion(version) {
		return ""
	}
	return version
}
