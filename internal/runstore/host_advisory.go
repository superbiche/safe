package runstore

import (
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/strictjson"
)

var (
	ErrNoBlock     = errors.New("safe audit did not return an exact BLOCK")
	ErrNotAdvisory = errors.New("only advisory blocks can be recorded")
)

// BlockingAdvisories binds the typed decision to the sibling auditor's
// single result. Never accept a caller-supplied list of advisory IDs.
func BlockingAdvisories(raw []byte, registry, name, version string) ([]string, error) {
	doc, err := strictjson.ParseObject(raw)
	var verdict, pkg, eco, class string
	var versions, ids []string
	if err != nil || !utf8.Valid(raw) || json.Unmarshal(doc["verdict"], &verdict) != nil || verdict != "BLOCK" ||
		json.Unmarshal(doc["ecosystem"], &eco) != nil || eco != registry ||
		json.Unmarshal(doc["package"], &pkg) != nil || privtrust.NormalizeName(eco, pkg) != privtrust.NormalizeName(eco, name) ||
		json.Unmarshal(doc["resolved_versions"], &versions) != nil || len(versions) != 1 || versions[0] != version {
		return nil, ErrNoBlock
	}
	block, err := strictjson.ParseObject(doc["block"])
	if err != nil || json.Unmarshal(block["class"], &class) != nil || class != "advisory" ||
		json.Unmarshal(block["advisories"], &ids) != nil || len(ids) == 0 {
		return nil, ErrNotAdvisory
	}
	for _, id := range ids {
		if !advisoryID.MatchString(id) || strings.HasPrefix(strings.ToUpper(id), "MAL-") {
			return nil, ErrNotAdvisory
		}
	}
	return ids, nil
}
