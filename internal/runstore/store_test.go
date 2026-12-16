package runstore

import (
	"fmt"
	"strings"
	"testing"
)

const store = `{"packages":{"Z":{},"z":{"note":3},"other":{"added":"old"}},"extra":9007199254740993}`

func TestPrepareBlock(t *testing.T) {
	for _, tc := range []struct {
		op, key, input, normalized, rows, skipped string
		count                                     int
	}{
		{"add", " Z ", "", "z", `{"Z":{},"z":{"added":"today"},"other":{"added":"old"}}`, "", 3},
		{"remove", "Z", "", "Z", `{"z":{"note":3},"other":{"added":"old"}}`, "", 2},
		{"remove", " OTHER ", "", "other", `{"Z":{},"z":{"note":3}}`, "", 2},
		{"remove", "absent", "", "absent", `{"Z":{},"z":{"note":3},"other":{"added":"old"}}`, "", 3},
		{"import", "", " Foo | legacy\r\n\n@ORG/*\r\nfoo\nbad name\nbad name\n@ORG/item\nx@2", "", `{"Z":{},"z":{"note":3},"other":{"added":"old"},"foo":{"added":"today"},"@org/*":{"added":"today"},"@org/item":{"added":"today"}}`, "bad name,x@2", 6},
		{"import", "", ` {"packages":{"A":{"added":"one"},"OTHER":{"added":false},"B":{"added":null},"a":{"added":"two","reason":"ignored"}}}`, "", `{"Z":{},"z":{"note":3},"other":{"added":"today"},"a":{"added":"two"},"b":{"added":"today"}}`, "", 5},
	} {
		e, err := PrepareBlock([]byte(store), tc.op, tc.key, "today", []byte(tc.input))
		if err != nil || e.Count != tc.count || e.Key != tc.normalized || string(e.Document["packages"]) != tc.rows || string(e.Document["extra"]) != "9007199254740993" || strings.Join(e.Skipped, ",") != tc.skipped {
			t.Errorf("%v: %s %s %d %q %v", tc, e.Document["packages"], e.Key, e.Count, e.Skipped, err)
		}
	}
}

func TestBlockRejectsIncompleteDocuments(t *testing.T) {
	for _, bad := range []string{`{`, `[]`, `{}`, store + store, `{"packages":null}`, `{"packages":[]}`, `{"packages":{"a":1}}`, `{"packages":{"a":{},"\u0061":{}}}`, `{"packages":{"\u0000":{}}}`, "\xff"} {
		if _, err := PrepareBlock([]byte(bad), "add", "x", "today", nil); err == nil {
			t.Errorf("accepted store %q", bad)
		}
		if _, err := PrepareBlock([]byte(store), "import", "", "today", []byte(bad)); err == nil {
			t.Errorf("accepted import %q", bad)
		}
	}
	for _, bad := range []string{"a\x00b", `{"packages":{"a":{},"b":{"added":12}}}`, `{"packages":{"a":{"added":"x\n"}}}`} {
		if e, err := PrepareBlock([]byte(store), "import", "", "today", []byte(bad)); err == nil || e.Document != nil {
			t.Errorf("partial import %q", bad)
		}
	}
}

func TestBlockBulk(t *testing.T) {
	var b strings.Builder
	for i := range 5000 {
		fmt.Fprintf(&b, "P%d\np%d\n", i, i)
	}
	e, err := PrepareBlock([]byte(store), "import", "", "today", []byte(b.String()))
	if err != nil || e.Count != 5003 || len(e.Skipped) != 0 {
		t.Fatal(err, e.Count)
	}
}

func TestBlockImportDetection(t *testing.T) {
	for body, want := range map[string]string{
		"\ufeff  " + `{"packages":{"BOM":{}}}`: "bom",
		"\ufeffFirst\r\n":                      "first",
		"null":                                 "null", "false\n": "false", "true": "", " 5\n": "", "0": "", `"foo"`: "",
	} {
		e, err := PrepareBlock([]byte(`{"packages":{}}`), "import", "", "today", []byte(body))
		if err != nil || len(e.Skipped) != 0 || (want == "" && e.Count != 0) || (want != "" && (e.Count != 1 || !strings.Contains(string(e.Document["packages"]), `"`+want+`"`))) {
			t.Errorf("%q => %s, %q, %v", body, e.Document["packages"], e.Skipped, err)
		}
	}
}
