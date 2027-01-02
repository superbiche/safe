package strictjson

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func TestFoldedDocument(t *testing.T) {
	exact := func(path []any) bool {
		return len(path) == 3 && path[0] == "items" && path[1] == 0 && path[2] == "data"
	}
	for _, tc := range []struct {
		raw string
		ok  bool
	}{
		{`{"items":[{"data":{"A":1e400,"a":2}}]}`, true},
		{`{"items":[{"data":{"A":1,"\u0041":2}}]}`, false},
		{`{"items":[{"data":{"A":1,"a":2},"Data":{}}]}`, false},
		{`{"items":[{},{"data":{"A":1,"a":2}}]}`, false},
		{`{"items.0.data":{"A":1,"a":2}}`, false},
		{`{"items":[{"data":{},"key":1,"\u212aey":2}]}`, false},
		{`{"items":[{"data":{"A":1,"a":2}}]} {}`, false},
		{`{"items":[{"data":{"A":1,"a":2}`, false},
	} {
		if err := FoldedDocument([]byte(tc.raw), exact); (err == nil) != tc.ok {
			t.Errorf("FoldedDocument(%s) = %v, want valid=%t", tc.raw, err, tc.ok)
		}
	}
	if FoldedDocument([]byte(`{"Key":1,"key":2}`), nil) == nil {
		t.Fatal("nil predicate must still fold")
	}
}

func TestRejectRepeatedMembers(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		wantSub string // "" means the document is accepted
	}{
		{
			name: "flat duplicate",
			raw:  `{"a":1,"a":2}`,
			// path is the bare key at the top level
			wantSub: `"a" is given more than once`,
		},
		{
			name:    "nested duplicate reports the dotted path",
			raw:     `{"outer":{"inner":1,"inner":2}}`,
			wantSub: `"outer.inner" is given more than once`,
		},
		{
			name:    "duplicate inside an array element",
			raw:     `{"list":[{"k":1,"k":2}]}`,
			wantSub: `"list.k" is given more than once`,
		},
		{
			// encoding/json binds both to the same field case-insensitively, so
			// they are a repeat the exact-string compare would have missed.
			name:    "case-folded duplicate (matches the decoder's field folding)",
			raw:     `{"blocklist":1,"Blocklist":2}`,
			wantSub: `"Blocklist" is given more than once`,
		},
		{
			name:    "case-folded duplicate, alias first",
			raw:     `{"Blocklist":1,"blocklist":2}`,
			wantSub: `"blocklist" is given more than once`,
		},
		{
			// The long s is its own lowercase, so a lowercase compare read two names
			// where the decoder reads one (ticket 1646).
			name:    "long s (U+017F) folds to s",
			raw:     `{"block_severities":["critical"],"block_\u017feverities":[]}`,
			wantSub: "\"block_\u017feverities\" is given more than once",
		},
		{
			name:    "long s first, written as raw UTF-8",
			raw:     "{\"block_\u017feverities\":[],\"block_severities\":[\"critical\"]}",
			wantSub: `"block_severities" is given more than once`,
		},
		{
			name:    "Kelvin sign (U+212A) folds to k",
			raw:     `{"blocklist":1,"bloc\u212alist":2}`,
			wantSub: "\"bloc\u212alist\" is given more than once",
		},
		{
			name:    "Kelvin sign nested in an array element",
			raw:     "{\"list\":[{\"\u212aey\":1,\"key\":2}]}",
			wantSub: `"list.key" is given more than once`,
		},
		{
			name: "a dotless i is not an i for the decoder",
			raw:  `{"id":1,"\u0131d":2}`,
		},
		{
			name: "same key in sibling array elements is not a repeat",
			raw:  `{"list":[{"k":1},{"k":2}]}`,
		},
		{
			name: "same key at different depths is not a repeat",
			raw:  `{"k":{"k":1}}`,
		},
		{
			name: "deeply nested but duplicate-free",
			raw:  `{"a":{"b":{"c":[1,2,{"d":3}]}},"e":4}`,
		},
		{
			name: "malformed JSON is tolerated (caller's decode refuses it)",
			raw:  `{"a":`,
		},
		{
			name: "empty input is tolerated",
			raw:  ``,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := RejectRepeatedMembers([]byte(tc.raw))
			if tc.wantSub == "" {
				if err != nil {
					t.Fatalf("RejectRepeatedMembers(%s) = %v; want nil", tc.raw, err)
				}
				return
			}
			if err == nil {
				t.Fatalf("RejectRepeatedMembers(%s) = nil; want error containing %q", tc.raw, tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("RejectRepeatedMembers(%s) = %q; want substring %q", tc.raw, err.Error(), tc.wantSub)
			}
		})
	}
}

// FoldName must be the decoder's equivalence, no narrower (a hidden repeat) and
// no wider (a refused document): every rune shares the canonical form of its
// whole folding orbit, and the canonical form is in that orbit.
func TestFoldNameIsEqualFold(t *testing.T) {
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if !utf8.ValidRune(r) {
			continue
		}
		name, next := string(r), string(unicode.SimpleFold(r))
		folded := FoldName(name)
		if folded != FoldName(next) {
			t.Fatalf("%U and %q are one member to the decoder and two here", r, next)
		}
		if !strings.EqualFold(name, folded) {
			t.Fatalf("%U folds to %q, which the decoder does not match to it", r, folded)
		}
	}
}

// The rule is held against the decoder itself, not only against its
// description: for each spelling, encoding/json binds the member to the field
// exactly when the guard calls it a repeat of the field's name.
func TestRepeatRuleMatchesTheDecoder(t *testing.T) {
	for _, spelling := range []string{"risks", "RISKS", "ri\u017fks", "ris\u212as", "RI\u017f\u212a\u017f", "r\u0131sks", "r\u0130sks", "risk", "ri\u00dfks"} {
		raw, err := json.Marshal(map[string]int{spelling: 1})
		if err != nil {
			t.Fatal(err)
		}
		var into struct {
			Risks int `json:"risks"`
		}
		if err := json.Unmarshal(raw, &into); err != nil {
			t.Fatal(err)
		}
		binds := into.Risks == 1
		repeat := RejectRepeatedMembers([]byte(`{"risks":0,`+string(raw[1:]))) != nil
		if binds != repeat {
			t.Errorf("%q: the decoder binds it: %v, the guard calls it a repeat: %v", spelling, binds, repeat)
		}
	}
}

func TestRepeatedMemberPaths(t *testing.T) {
	cases := []struct {
		name     string
		document string
		want     string // JSON of the paths, or "" for an error
	}{
		{"clean", `{"a":[{"b":1}],"c":2}`, `[]`},
		{"top-level scalar", `7`, `[]`},
		{"repeated scalar", `{"id":"A","id":"B"}`, `[["id"]]`},
		{"repeated container beside a populated one", `{"results":[{"vulns":[{"id":"A"}]},{"vulns":[],"vulns":[]}]}`, `[["results",1,"vulns"]]`},
		{"repeated in the envelope", `{"results":[],"results":[]}`, `[["results"]]`},
		{"several, in document order", `{"x":{"y":1,"y":2},"z":[{"q":1,"q":2}],"x":3}`, `[["x","y"],["z",0,"q"],["x"]]`},
		{"names differing only by case are two names", `{"case":1,"Case":2}`, `[]`},
		{"an escaped spelling is the same name", `{"a":1,"a":2}`, `[["a"]]`},
		{"a number no float64 holds is still a number", `{"extra":1e400,"results":[{"v":1,"v":2}]}`, `[["results",0,"v"]]`},
		{"NaN is not JSON", `{"extra":NaN,"results":[]}`, ``},
		{"Infinity is not JSON", `[Infinity]`, ``},
		{"truncated", `{"a":1,"a":`, ``},
		{"empty", ``, ``},
		{"two documents", `{} {}`, ``},
		{"trailing garbage", `{"a":1} x`, ``},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			paths, err := RepeatedMemberPaths([]byte(tc.document))
			if tc.want == "" {
				if err == nil {
					t.Fatalf("RepeatedMemberPaths() = %v, want an error", paths)
				}
				return
			}
			if err != nil {
				t.Fatalf("RepeatedMemberPaths() error = %v", err)
			}
			got, _ := json.Marshal(paths)
			if string(got) != tc.want {
				t.Fatalf("RepeatedMemberPaths() = %s, want %s", got, tc.want)
			}
		})
	}
}
