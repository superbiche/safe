package runstore

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/privtrust"
)

// Blocked checks the entire document before accepting a miss. An unreadable
// row is a broken blocklist, even if its key is unrelated to this request.
// PyPI reads several spellings of a name as one, so a blocked name is compared
// with a Python one in their normal form.
func Blocked(raw []byte, name string, python bool) (bool, error) {
	_, blocks, err := decode(raw)
	if err != nil {
		return false, err
	}
	if python {
		return slices.ContainsFunc(blocks.order, func(key string) bool {
			return privtrust.NormalizeName("python", key) == privtrust.NormalizeName("python", name)
		}), nil
	}
	scope, _, scoped := strings.Cut(name, "/")
	return blocks.rows[name] != nil || (scoped && blocks.rows[scope+"/*"] != nil), nil
}

// ExecutionPin returns the exact npm version, or an empty string on a miss.
// For other runners the presence of a row is informational only. A malformed
// pin never grants host access or silently sends an npm request to Podman.
func ExecutionPin(raw []byte, name string) (version string, present bool, err error) {
	_, pins, err := decodeRows(raw)
	if err != nil {
		return "", false, err
	}
	row := pins.rows[name]
	if row == nil {
		return "", false, nil
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(row, &fields) != nil || json.Unmarshal(fields["version"], &version) != nil || !scriptVersion.MatchString(version) {
		return "", true, errInvalid
	}
	// Legacy local pins predate the ecosystem field.
	if value, ok := fields["ecosystem"]; ok {
		var eco string
		if json.Unmarshal(value, &eco) != nil || canonicalEcosystem(eco) != "npm" {
			return "", true, ErrHostEcosystem
		}
	}
	return version, true, nil
}
