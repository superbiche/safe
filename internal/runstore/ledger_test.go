package runstore

import (
	"fmt"
	"strings"
	"testing"
)

const ledgerStamp = "2026-03-01T00:00:00Z"
const ledgerRow = `{"accepted":"2026-03-01T02:00:00+02:00","applied":["x@1"],"statement_sha256":"old","extension":9007199254740993}`
const ledgerDoc = `{"origins":{"alpha":` + ledgerRow + `}}`

func TestLedgerSelection(t *testing.T) {
	for _, tc := range []struct {
		stamp, digest, want string
	}{
		{"2026-02-28T18:59:59-05:00", "other", "older"},
		{"2026-02-28T19:00:00-05:00", "old", "current"},
		{ledgerStamp, "", "current"},
		{ledgerStamp, "other", "collision"},
		{"2026-03-01T00:00:01Z", "other", "new"},
		{"2026-03-01T01:00:00+00:60", "old", "current"},
		{"2026-03-02T00:00:00+24:00", "old", "current"},
	} {
		got, _, err := readGeneration([]byte(ledgerDoc), "alpha", tc.stamp, tc.digest)
		if err != nil || got.Action != tc.want || got.Prior != "2026-03-01T02:00:00+02:00" {
			t.Errorf("%+v: %+v %v", tc, got, err)
		}
	}
	for _, raw := range []string{ledgerDoc, `{"origins":{}}`} {
		g, _, err := readGeneration([]byte(raw), "Alpha", ledgerStamp, "old")
		if err != nil || g != (Generation{Action: "new"}) {
			t.Fatal(g, err)
		}
	}
	legacy := `{"origins":{"alpha":{"accepted":"2026-03-01T00:00:00Z","applied":[],"replaced":null,"refused":[]}}}`
	g, _, err := readGeneration([]byte(legacy), "alpha", ledgerStamp, "new")
	if err != nil || g.Action != "current" {
		t.Fatal(g, err)
	}
}

func TestLedgerMalformed(t *testing.T) {
	for _, raw := range []string{
		"", "{}", "null", ledgerDoc + ledgerDoc, `{"origins":null}`, `{"origins":[]}`,
		`{"origins":{"alpha":null}}`, `{"origins":{"alpha":"2026-03-01T00:00:00Z"}}`,
		strings.Replace(ledgerDoc, "alpha", "\xff", 1),
		strings.Replace(ledgerDoc, `"alpha":`, `"\u0061lpha":{},"alpha":`, 1),
		strings.Replace(ledgerDoc, "accepted", "Accepted", 1),
		strings.Replace(ledgerDoc, `"old"`, `[]`, 1),
		strings.Replace(ledgerDoc, `["x@1"]`, `null`, 1),
		strings.Replace(ledgerDoc, `["x@1"]`, `[null]`, 1),
		strings.Replace(ledgerDoc, `["x@1"]`, `[""]`, 1),
		strings.Replace(ledgerDoc, `"extension"`, `"replaced"`, 1),
		strings.Replace(ledgerDoc, `"extension"`, `"refused"`, 1),
		fmt.Sprintf(`{"origins":{"alpha":%s,"other":{"accepted":"2026-02-29T00:00:00Z","applied":[]}}}`, ledgerRow),
	} {
		if g, _, err := readGeneration([]byte(raw), "alpha", ledgerStamp, ""); err == nil || g != (Generation{}) {
			t.Errorf("accepted %q: %+v", raw, g)
		}
	}
	for _, stamp := range []string{"2026-02-29T00:00:00Z", ledgerStamp + "\n", "2026-03-01T24:00:00Z", "2026-03-01T00:00:00+24:01", "2026-03-01T00:00:00", "2026-03-01T00:00:00.1Z"} {
		if _, _, err := readGeneration([]byte(ledgerDoc), "alpha", stamp, ""); err == nil {
			t.Errorf("accepted %q", stamp)
		}
	}
}

func TestLedgerLarge(t *testing.T) {
	entries := strings.Repeat(`"npm:pkg@1",`, 20000) + `"npm:tail@2"`
	raw := strings.Replace(ledgerDoc, `"x@1"`, entries, 1)
	g, _, err := readGeneration([]byte(raw), "alpha", ledgerStamp, "old")
	if err != nil || g.Action != "current" {
		t.Fatal(g, err)
	}
}
