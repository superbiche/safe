package runstore

import (
	"strings"
	"testing"
)

func TestLedgerEdits(t *testing.T) {
	doc := strings.Replace(ledgerDoc, `"extension"`, `"refused":["z@1","a@1","z@1"],"replaced":["x@0->1"],"extension"`, 1)
	for _, tc := range []struct {
		op   string
		args []string
		want string
	}{
		{"apply", []string{"z", "1", "0"}, `{"applied":["x@1","z@1"],"refused":["a@1"],"replaced":["x@0-\u003e1","z@0-\u003e1"]}`},
		{"apply", []string{"@scope/y", "2", ""}, `{"applied":["x@1","@scope/y@2"],"refused":["z@1","a@1","z@1"]}`},
		{"refuse", []string{"b", "2"}, `{"refused":["a@1","b@2","z@1"]}`},
		{"refuse", []string{"a", "1"}, `{"refused":["a@1","z@1"]}`},
		{"snapshot", []string{"KEY", `["npm:z@1","python:x@1","python:x@1"]`, `{"npm:z@1":["Z"],"python:x@1":["B","A"],"npm:x@1":["X"]}`, `["npm:z@1","npm:a@1","npm:a@1"]`, `{"npm:q@2":{"wait":true,"advisories":[]}}`},
			`{"signer":"KEY","granted":["python:x@1"],"installed":["npm:a@1","npm:z@1"],"closure_allowances":{"npm:q@2":{"wait":true,"advisories":[]}},"block_overrides":{"python:x@1":["B","A"]},"statement_sha256":"old"}`},
		{"snapshot", []string{"KEY", "[]", "{}", "[]", "{}"}, `{"signer":"KEY","granted":[],"installed":[],"closure_allowances":{},"block_overrides":{},"statement_sha256":"old"}`},
	} {
		got, err := PrepareLedgerEdit([]byte(doc), "alpha", ledgerStamp, "old", tc.op, tc.args)
		if err != nil || string(got) != tc.want {
			t.Errorf("%s: %s %v", tc.op, got, err)
		}
	}
	got, err := PrepareLedgerEdit([]byte(doc), "alpha", "2026-03-01T00:00:01Z", "new", "reset", nil)
	if err != nil || string(got) != `{"accepted":"2026-03-01T00:00:01Z","applied":[],"replaced":[],"refused":[]}` {
		t.Fatal(string(got), err)
	}
	got, err = PrepareLedgerEdit([]byte(ledgerDoc), "alpha", ledgerStamp, "", "apply", []string{"x", "2", "1"})
	if err != nil || string(got) != `{"applied":["x@1","x@2"],"refused":[],"replaced":["x@1-\u003e2"]}` {
		t.Fatal(string(got), err)
	}
}

func TestLedgerInvalidEdit(t *testing.T) {
	for _, tc := range []struct {
		op   string
		args []string
	}{
		{"reset", nil}, {"apply", nil}, {"apply", []string{"", "1", ""}}, {"apply", []string{"x", "1", ""}},
		{"refuse", []string{"x", "1"}}, {"refuse", []string{"bad\xff", "1"}}, {"other", nil},
		{"snapshot", []string{"KEY", "[]", "{}", "[]"}},
		{"snapshot", []string{"", "[]", "{}", "[]", "{}"}},
		{"snapshot", []string{"KEY", `["x@1"]`, "{}", "[]", "{}"}},
		{"snapshot", []string{"KEY", `["npm:x@1"]`, `{"npm:x@1":[null]}`, "[]", "{}"}},
		{"snapshot", []string{"KEY", "[]", "{}", "null", "{}"}},
		{"snapshot", []string{"KEY", "[]", "{}", "[]", `{"x":{},"x":{}}`}},
	} {
		if got, err := PrepareLedgerEdit([]byte(ledgerDoc), "alpha", ledgerStamp, "old", tc.op, tc.args); err == nil || got != nil {
			t.Errorf("accepted %+v", tc)
		}
	}
	for _, stamp := range []string{"2026-03-01T00:00:01Z", "2026-02-28T23:59:59Z", ledgerStamp} {
		if got, err := PrepareLedgerEdit([]byte(ledgerDoc), "alpha", stamp, "other", "apply", []string{"y", "1", ""}); err == nil || got != nil {
			t.Errorf("accepted wrong generation %s", stamp)
		}
	}
}

func TestLedgerSnapshotLarge(t *testing.T) {
	ids := "[" + strings.Repeat(`"npm:x@1",`, 20000) + `"npm:tail@2"]`
	got, err := PrepareLedgerEdit([]byte(ledgerDoc), "alpha", ledgerStamp, "", "snapshot", []string{"KEY", ids, "{}", ids, "{}"})
	if err != nil || string(got) != `{"signer":"KEY","granted":["npm:x@1"],"installed":["npm:tail@2","npm:x@1"],"closure_allowances":{},"block_overrides":{}}` {
		t.Fatal(string(got), err)
	}
}
