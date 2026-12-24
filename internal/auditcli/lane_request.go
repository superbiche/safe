package auditcli

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/strictjson"
)

// LaneRow contains the exact identity supplied by the caller. The auditor
// still decides which hosts and records apply. Keep order and duplicates.
type LaneRow struct {
	// Ecosystem is the request's, npm's when it names none.
	Ecosystem           string
	Name, Version, Host string
	Advisories          []string
	OwnCleared          bool
}

var errLaneRequest = errors.New("invalid lane request")

// ParseLaneRequest validates the entire batch before returning any row.
// Decode by exact key. In particular, JSON null is neither false nor "".
func ParseLaneRequest(verb string, raw []byte) ([]LaneRow, error) {
	var key string
	switch verb {
	case "lane-acceptances":
		key = "candidates"
	case "lane-revoke":
		key = "identities"
	default:
		return nil, errLaneRequest
	}
	doc, ok := requestObject(raw)
	if !ok {
		return nil, errLaneRequest
	}
	items, ok := doc[key].([]any)
	if !ok {
		return nil, errLaneRequest
	}
	ecosystem := "npm"
	if value, given := doc["ecosystem"]; given {
		if ecosystem, ok = value.(string); !ok || ecosystem == "" {
			return nil, errLaneRequest
		}
	}
	rows := make([]LaneRow, len(items))
	for i, item := range items {
		fields, ok := item.(map[string]any)
		if !ok {
			return nil, errLaneRequest
		}
		row := &rows[i]
		name, n := fields["name"].(string)
		version, v := fields["version"].(string)
		host, h := fields["host"].(string)
		// A NUL splits shell fields. A trailing newline would be lost
		// in command substitution. Never pass a shortened identity.
		const forbidden = "\x00\r\n"
		if !n || !v || !h || strings.ContainsAny(name, forbidden) || strings.ContainsAny(version, forbidden) || strings.ContainsAny(host, forbidden) {
			return nil, errLaneRequest
		}
		row.Ecosystem, row.Name, row.Version, row.Host = ecosystem, name, version, host
		if verb == "lane-revoke" {
			if own, present := fields["own_cleared"]; present {
				if row.OwnCleared, ok = own.(bool); !ok {
					return nil, errLaneRequest
				}
			}
			continue
		}
		ids, ok := fields["blocking_advisories"].([]any)
		if !ok {
			return nil, errLaneRequest
		}
		row.Advisories = make([]string, len(ids))
		for j, id := range ids {
			if row.Advisories[j], ok = id.(string); !ok {
				return nil, errLaneRequest
			}
		}
	}
	return rows, nil
}

// requestObject is shared by the batch and lane request parsers.
func requestObject(raw []byte) (map[string]any, bool) {
	if !utf8.Valid(raw) || strictjson.ExactDocument(raw) != nil || !pairedEscapes(raw) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if dec.Decode(&doc) != nil || doc == nil {
		return nil, false
	}
	return doc, true
}

// encoding/json silently replaces unpaired UTF-16 escapes with U+FFFD.
// Reject those before decoding identities. ExactDocument has already
// checked the syntax and length of every escape.
func pairedEscapes(raw []byte) bool {
	for {
		i := bytes.IndexByte(raw, '\\')
		if i < 0 {
			return true
		}
		raw = raw[i+1:]
		if raw[0] != 'u' {
			raw = raw[1:]
			continue
		}
		unit, _ := strconv.ParseUint(string(raw[1:5]), 16, 16)
		raw = raw[5:]
		if unit < 0xd800 || unit > 0xdfff {
			continue
		}
		if unit >= 0xdc00 || !bytes.HasPrefix(raw, []byte(`\u`)) {
			return false
		}
		low, _ := strconv.ParseUint(string(raw[2:6]), 16, 16)
		if low < 0xdc00 || low > 0xdfff {
			return false
		}
		raw = raw[6:]
	}
}
