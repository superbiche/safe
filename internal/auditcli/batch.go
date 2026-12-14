package auditcli

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// BatchMode preserves the positional CLI. Unrecognised words are ignored.
// Only the original argv supplies a state directory, never a parser reply.
func BatchMode(argv []string) string {
	if len(argv) == 0 || argv[0] != "--evidence" {
		return "verdict"
	}
	if len(argv) >= 3 && argv[1] == "--state-dir" && strings.HasPrefix(argv[2], "/") {
		return "evidence-state"
	}
	return "evidence"
}

type BatchPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// These limits apply only to evidence input. Count Unicode code points,
// as jq length does, including the scope of a scoped name.
const (
	batchNameLimit    = 214
	batchVersionLimit = 256
)

func batchWord(value any) (string, bool) {
	s, ok := value.(string)
	return s, ok && s != "" && !strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	})
}

// ParseBatch projects the exact name/version pairs in jq unique order.
// A malformed field anywhere takes precedence over a length diagnostic.
func ParseBatch(raw []byte, evidence bool) ([]BatchPackage, string) {
	doc, ok := requestObject(raw)
	if !ok {
		return nil, "invalid"
	}
	items, ok := doc["packages"].([]any)
	if !ok || (!evidence && len(items) == 0) {
		return nil, "invalid"
	}
	long := false
	packages := make([]BatchPackage, 0, len(items))
	for _, item := range items {
		fields, _ := item.(map[string]any)
		name, n := batchWord(fields["name"])
		version, v := batchWord(fields["version"])
		if !n || !v {
			return nil, "invalid"
		}
		if evidence && (utf8.RuneCountInString(name) > batchNameLimit || utf8.RuneCountInString(version) > batchVersionLimit) {
			long = true
		}
		packages = append(packages, BatchPackage{name, version})
	}
	// The original .blocklist_names // [] treats null and false as absent.
	if extra := doc["blocklist_names"]; evidence && extra != nil && extra != false {
		names, ok := extra.([]any)
		if !ok {
			return nil, "invalid"
		}
		for _, x := range names {
			name, ok := batchWord(x)
			if !ok {
				return nil, "invalid"
			}
			if utf8.RuneCountInString(name) > batchNameLimit {
				long = true
			}
		}
	}
	if long {
		return nil, "too-long"
	}
	slices.SortFunc(packages, func(a, b BatchPackage) int {
		if a.Name != b.Name {
			return strings.Compare(a.Name, b.Name)
		}
		return strings.Compare(a.Version, b.Version)
	})
	return slices.Compact(packages), "ok"
}
