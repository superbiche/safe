package runstore

import (
	"strings"
	"testing"
)

func TestFollowReport(t *testing.T) {
	before := []byte(`{"origins":{"alpha":{"block_overrides":{"z":["D"],"b":["B"]},"installed":["old"],"closure_allowances":{"x":{"a":1,"b":2}}}}}`)
	after := []byte(`{"origins":{"alpha":{"block_overrides":{"b":["B"],"a":["C","A"]},"installed":["new"],"closure_allowances":{"y":{}}}}}`)
	preview := `  would-set-block-override a from alpha: C,A
  would-drop-block-override z from alpha
  would-follow-installs from alpha: 1 allowance(s) (1 before)
  would-follow-closure-confirmations from alpha: 1 closure confirmation(s) (1 before; used by the project lane only)
`
	committed := "followed 1 closure confirmation(s) from alpha (1 before; used by the project lane only)\n"
	for mode, want := range map[bool]string{true: preview, false: committed} {
		if got, err := FollowReport("alpha", before, after, mode); err != nil || got != want {
			t.Fatalf("%q %v", got, err)
		}
		same := []byte(strings.Replace(string(before), `"a":1,"b":2`, `"b":2,"a":1`, 1))
		if got, err := FollowReport("alpha", before, same, mode); err != nil || got != "" {
			t.Fatalf("reorder: %q %v", got, err)
		}
		if got, err := FollowReport("peer", before, after, mode); err != nil || got != "" {
			t.Fatalf("peer: %q %v", got, err)
		}
	}
	empty := []byte(`{"origins":{}}`)
	legacy := []byte(`{"origins":{"alpha":{"block_overrides":false,"installed":null,"closure_allowances":false}}}`)
	if got, err := FollowReport("alpha", empty, legacy, true); err != nil || got != "" {
		t.Fatalf("defaults: %q %v", got, err)
	}
	large := strings.Repeat("x", 160000)
	doc := []byte(`{"origins":{"alpha":{"block_overrides":{"a":["` + large + `"]}}}}`)
	if got, err := FollowReport("alpha", empty, doc, true); err != nil || got != "  would-set-block-override a from alpha: "+large+"\n" {
		t.Fatalf("large: %d %v", len(got), err)
	}
	for _, bad := range []string{`{}`, `{"origins":null}`, `{"origins":{},"origins":{}}`, `{"origins":{"alpha":null}}`, `{"origins":{"alpha":{"installed":{}}}}`, `{"origins":{"alpha":{"closure_allowances":[]}}}`, `{"origins":{"alpha":{"block_overrides":{"a":["\u0000"]}}}}`} {
		if got, err := FollowReport("alpha", empty, []byte(bad), true); err == nil || got != "" {
			t.Fatalf("accepted %q", bad)
		}
	}
}
