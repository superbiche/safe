package auditcli

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestRecordArgs(t *testing.T) {
	args := []string{"--result", "--", "--source-id", "end", "--result", "a\xff\n", "--verdict", ""}
	got, err := ParseRecordArgs("record-installed", args)
	if err != nil || !slices.Equal(got, []string{"--result", "--source-id", "--result", "--verdict"}) {
		t.Fatalf("%q, %v", got, err)
	}
	for _, word := range []string{"--result", "--source-id", "--verdict", "", "--", "--gate", "x"} {
		want := "unknown record-installed flag: " + word
		if word == "--result" || word == "--source-id" || word == "--verdict" {
			want = word + " requires a value"
		}
		if _, err := ParseRecordArgs("record-installed", []string{word}); err == nil || err.Error() != want {
			t.Fatalf("%q: %v", word, err)
		}
	}
}

func TestLaneRequest(t *testing.T) {
	const common = `"name":"x","host":"end","version":"1"`
	const id = `{` + common + `}`
	const candidate = `{` + common + `,"blocking_advisories":["a","a","\n"]}`
	for _, tc := range []struct {
		verb, input string
		want        []LaneRow
	}{
		{"lane-acceptances", `{"extra":true,"candidates":[` + candidate + `,{"name":"","version":"","host":"","blocking_advisories":[]}]}`,
			[]LaneRow{{"npm", "x", "1", "end", []string{"a", "a", "\n"}, false}, {Ecosystem: "npm", Advisories: []string{}}}},
		{"lane-revoke", `{"identities":[` + id + `,{` + common + `,"own_cleared":true},{` + common + `,"other":0,"own_cleared":false}]}`,
			[]LaneRow{{"npm", "x", "1", "end", nil, false}, {"npm", "x", "1", "end", nil, true}, {"npm", "x", "1", "end", nil, false}}},
		{"lane-acceptances", `{"candidates":[]}`, []LaneRow{}},
		{"lane-revoke", `{"identities":[{"name":"\ud83d\ude00","version":"\\udc00","host":"h"}]}`, []LaneRow{{"npm", "😀", `\udc00`, "h", nil, false}}},
		{"lane-revoke", `{"identities":[]}`, []LaneRow{}},
		{"lane-revoke", `{"ecosystem":"composer","identities":[` + id + `]}`, []LaneRow{{"composer", "x", "1", "end", nil, false}}},
	} {
		got, err := ParseLaneRequest(tc.verb, []byte(tc.input))
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("%q: %+v, %v", tc.input, got, err)
		}
	}
	for _, tc := range []struct{ verb, key, good, extra string }{
		{"lane-revoke", "identities", id, `"own_cleared":true`},
		{"lane-acceptances", "candidates", candidate, `"blocking_advisories":[]`},
	} {
		prefix := `{"` + tc.key + `":[` + tc.good + `,`
		for _, bad := range []string{
			"null", "[]", "{}", "", `{"` + tc.key + `":null}`, `{"` + tc.key + `":[],"` + tc.key + `":[]}`,
			prefix + `{}]}`, prefix + `null]}`, prefix + tc.good + `]} {}`, prefix + tc.good + `]}]`,
			prefix + `{` + common + `,` + tc.extra + `,"name":"x"}]}`,
			prefix + `{` + common + `,` + strings.Split(tc.extra, ":")[0] + `:null}]}`,
			prefix + `{` + common + `,` + strings.Split(tc.extra, ":")[0] + `:[null]}]}`,
		} {
			if got, err := ParseLaneRequest(tc.verb, []byte(bad)); err == nil || got != nil {
				t.Fatalf("accepted %q: %+v", bad, got)
			}
		}
		for _, replacement := range []string{`"Name":"x"`, `"name":null`, `"name":1`, `"name":"\uD800"`, `"name":"\udc00"`, `"name":"\ud800\u0012"`, `"name":"x\n"`, `"name":"x\u0000y"`, "\"name\":\"\xff\""} {
			raw := prefix + strings.Replace(tc.good, `"name":"x"`, replacement, 1) + `]}`
			if got, err := ParseLaneRequest(tc.verb, []byte(raw)); err == nil || got != nil {
				t.Fatalf("accepted last row %q: %+v", raw, got)
			}
		}
	}
	raw := `{"identities":[` + strings.Repeat(id+",", 5000) + id + `]}`
	if got, err := ParseLaneRequest("lane-revoke", []byte(raw)); err != nil || len(got) != 5001 {
		t.Fatalf("large request: %d rows, %v", len(got), err)
	}
}
