package runblock

import (
	"encoding/json"
	"strings"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/runcli"
)

var escapeWarning = strings.NewReplacer("\\", `\\`, "\n", `\n`, "\r", `\r`, "\t", `\t`)

// Parse JSON-shaped inputs as a single object, never as lines on failure.
// A text import accepts a legacy suffix after | but never stores it.
func (p *packages) merge(raw []byte, today string) ([]string, error) {
	if !utf8.Valid(raw) {
		return nil, errInvalid
	}
	// jq's file reader accepts an initial UTF-8 BOM. Strip it before
	// identifying JSON so an entire object cannot be skipped as a bad name.
	text := strings.TrimPrefix(string(raw), "\ufeff")
	if strings.ContainsRune(text, 0) {
		return nil, errInvalid
	}
	var skipped []string
	apply := func(name, added string) error {
		key := runcli.BlockName(name)
		if key == "" {
			skipped = append(skipped, escapeWarning.Replace(name))
			return nil
		}
		return p.set(key, added)
	}
	trimmed := strings.Trim(text, " \t\r\n")
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		_, incoming, err := decode([]byte(trimmed))
		if err != nil {
			return nil, err
		}
		for _, name := range incoming.order {
			var row map[string]json.RawMessage
			if err := json.Unmarshal(incoming.rows[name], &row); err != nil {
				return nil, err
			}
			added := today
			switch v := row["added"]; string(v) {
			case "", "null", "false":
			default:
				if json.Unmarshal(v, &added) != nil || strings.ContainsAny(added, "\x00\t\r\n") {
					return nil, errInvalid
				}
			}
			if err := apply(name, added); err != nil {
				return nil, err
			}
		}
	} else if trimmed != "false" && trimmed != "null" && json.Valid([]byte(trimmed)) {
		// Historically jq -e selected the JSON path for a single truthy
		// scalar. It has no package entries. false and null were text.
		return nil, nil
	} else {
		seen := make(map[string]bool)
		for line := range strings.Lines(text) {
			name, _, _ := strings.Cut(strings.TrimRight(line, "\r\n"), "|")
			name = strings.Trim(name, " ")
			if name == "" || seen[name] {
				continue
			}
			seen[name] = true
			if err := apply(name, today); err != nil {
				return nil, err
			}
		}
	}
	return skipped, nil
}
