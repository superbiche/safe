package runstore

import "testing"

// The auditor refuses a blocked.json that names a member twice (ticket 3599). The run lane does the same: a second, empty
// "packages" must not read as an empty blocklist in either of them.
func TestBlockedRefusesARepeatedMember(t *testing.T) {
	for name, tc := range map[string]struct {
		document string
		blocked  bool
		refused  bool
	}{
		"one list":                       {document: `{"packages":{"evil":{}}}`, blocked: true},
		"names that differ only by case": {document: `{"Packages":{},"packages":{"Evil":{},"evil":{}}}`, blocked: true},
		"a second packages":              {document: `{"packages":{"evil":{}},"packages":{}}`, refused: true},
		"a second packages, escaped":     {document: `{"packages":{"evil":{}},"pack\u0061ges":{}}`, refused: true},
		"an entry twice":                 {document: `{"packages":{"evil":{},"evil":{}}}`, refused: true},
		"a member twice in an entry":     {document: `{"packages":{"evil":{"reason":"a","reason":"b"}}}`, refused: true},
		"a member twice elsewhere":       {document: `{"packages":{"evil":{}},"x":1e400,"meta":[{"a":1,"a":2}]}`, refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			blocked, err := Blocked([]byte(tc.document), "evil")
			if blocked != tc.blocked || (err != nil) != tc.refused {
				t.Fatalf("Blocked() = %v, %v; want %v, refused %v", blocked, err, tc.blocked, tc.refused)
			}
		})
	}
}
