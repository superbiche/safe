package auditcli

import (
	"slices"
	"strings"
	"testing"
)

func TestBatchMode(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, "verdict"},
		{[]string{"x", "--evidence"}, "verdict"},
		{[]string{"--state-dir", "/tmp"}, "verdict"},
		{[]string{"--evidence"}, "evidence"},
		{[]string{"--evidence", "--state-dir"}, "evidence"},
		{[]string{"--evidence", "--state-dir", "relative", "--state-dir", "/x"}, "evidence"},
		{[]string{"--evidence", "--other", "--state-dir", "/x"}, "evidence"},
		{[]string{"--evidence", "--state-dir", "/x\xff\n", "ignored"}, "evidence-state"},
	} {
		if got := BatchMode(tc.args); got != tc.want {
			t.Fatalf("%q: %s", tc.args, got)
		}
	}
}

func TestBatchRequest(t *testing.T) {
	const one = `{"name":"a","version":"1"}`
	const list = `{"packages":[` + one + `]}`
	const empty = `{"packages":[]}`
	bad := []string{
		"", "null", "false", "{}", "[]", "not-json", list + list, list + "x",
		`{"packages":[],"packages":[]}`, `{"packages":null}`, `{"Packages":[]}`,
		`{"packages":[` + one + `,1]}`, `{"packages":[{"Name":"a","version":"1"}]}`,
		`{"packages":[{"name":"a","version":1}]}`, `{"packages":[{"name":null,"version":"1"}]}`,
		`{"packages":[{"name":"a","name":"b","version":"1"}]}`,
	}
	for _, word := range []string{"", " ", "a 1", `\n`, `\u0000`, `\t`, `\ud800`, "\xff", "\x7f", "\u0085", "\u00a0", "\u3000"} {
		bad = append(bad, strings.Replace(list, `"a"`, `"`+word+`"`, 1), strings.Replace(list, `"1"`, `"`+word+`"`, 1))
	}
	for _, data := range bad {
		for _, evidence := range []bool{false, true} {
			if got, status := ParseBatch([]byte(data), evidence); status != "invalid" || got.Packages != nil {
				t.Fatalf("%q (%t): %#v %s", data, evidence, got, status)
			}
		}
	}
	for _, tc := range []struct{ data, verdict, evidence string }{
		{empty, "invalid", "ok"},
		{list, "ok", "ok"},
		{`{"packages":[],"blocklist_names":["abc"]}`, "invalid", "ok"},
		{`{"packages":[` + one + `],"blocklist_names":false}`, "ok", "ok"},
		{`{"packages":[` + one + `],"blocklist_names":null}`, "ok", "ok"},
		{`{"packages":[` + one + `],"blocklist_names":true}`, "ok", "invalid"},
		{`{"packages":[` + one + `],"blocklist_names":[null]}`, "ok", "invalid"},
		{`{"packages":[` + one + `],"blocklist_names":["a b"]}`, "ok", "invalid"},
		{`{"packages":[` + one + `],"blocklist_names":["` + strings.Repeat("x", 215) + `"]}`, "ok", "too-long"},
		{`{"packages":[{"name":"` + strings.Repeat("x", 215) + `","version":"1"},null]}`, "invalid", "invalid"},
	} {
		for evidence, want := range map[bool]string{true: tc.evidence, false: tc.verdict} {
			got, status := ParseBatch([]byte(tc.data), evidence)
			if status != want || (got.Packages != nil) != (want == "ok") {
				t.Fatalf("%s (%t): %s, want %s", tc.data, evidence, status, want)
			}
		}
	}
}

func TestBatchBounds(t *testing.T) {
	for _, field := range []string{"name", "version"} {
		limit := 214
		if field == "version" {
			limit = 256
		}
		for _, n := range []int{limit, limit + 1, 140000} {
			word := strings.Repeat("é", n)
			name, version := "a", "v"
			if field == "name" {
				name = word
			} else {
				version = word
			}
			raw := []byte(`{"packages":[{"name":"` + name + `","version":"` + version + `"}]}`)
			want := "ok"
			if n > limit {
				want = "too-long"
			}
			if _, got := ParseBatch(raw, true); got != want {
				t.Fatalf("%s length %d: %s", field, n, got)
			}
			if _, got := ParseBatch(raw, false); got != "ok" {
				t.Fatalf("verdict %s length %d: %s", field, n, got)
			}
		}
	}
}

func TestBatchProjection(t *testing.T) {
	const one = `{"version":"2","name":"z","extra":false}`
	raw := []byte(`{"packages":[` + strings.Repeat(one+",", 5000) + `{"name":"a","version":"2"},{"name":"z","version":"10"},` + one + `]}`)
	want := []BatchPackage{{"a", "2"}, {"z", "10"}, {"z", "2"}}
	for _, evidence := range []bool{false, true} {
		got, status := ParseBatch(raw, evidence)
		if status != "ok" || !slices.Equal(got.Packages, want) {
			t.Fatalf("%t: %#v %s", evidence, got, status)
		}
	}
}
