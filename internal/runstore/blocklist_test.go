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
			blocked, err := Blocked([]byte(tc.document), "evil", false)
			if blocked != tc.blocked || (err != nil) != tc.refused {
				t.Fatalf("Blocked() = %v, %v; want %v, refused %v", blocked, err, tc.blocked, tc.refused)
			}
		})
	}
}

// PyPI serves one package under each of these spellings.
func TestBlockedPythonNames(t *testing.T) {
	document := []byte(`{"packages":{"evil-pkg":{}}}`)
	for name, want := range map[string]bool{"evil-pkg": true, "Evil_Pkg": true, "evil.pkg": true, "evil--pkg": true, "evilpkg": false} {
		if got, err := Blocked(document, name, true); err != nil || got != want {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
	if got, err := Blocked(document, "evil_pkg", false); err != nil || got {
		t.Errorf("npm has another package of that name: %v %v", got, err)
	}
}
