package runstore

import (
	"encoding/json"
	"strings"
	"testing"
)

const pinLedger = `{"origins":{"alpha":{"accepted":"2026-03-01T00:00:00Z","applied":[]},"beta":{"accepted":"2026-03-01T01:00:00+01:00","applied":["x@1"]}}}`
const pinDay = "2026-03-01"

func pinCandidate(mode string) followCandidate {
	return followCandidate{Name: "x", Version: "2", SHA: "verified", Ecosystem: "npm", Generation: ledgerStamp, Disposition: mode}
}

func pinDecision(t *testing.T, ledger, local string, c followCandidate) FollowPinPlan {
	t.Helper()
	candidate, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	got, err := PrepareFollowPin("alpha", ledgerStamp, pinDay, []byte(ledger), candidate, []byte(local))
	if err != nil || got.Identity != "x@2" {
		t.Fatal(got, err)
	}
	return got
}

func TestFollowPinConflicts(t *testing.T) {
	for _, tc := range []struct {
		mode, local, want string
		refused           bool
	}{
		{"verified", "{}", "add", false},
		{"present", "{}", "keep", false},
		{"present", `{"version":"2"}`, "keep", true},
		{"replace", `{"version":"2","followed_from":"beta"}`, "keep", false},
		{"verified", `{"version":"1"}`, "conflict", false},
		{"replace", `{"version":"invalid"}`, "conflict", false},
		{"replace", `{"version":"2","ecosystem":"py"}`, "ecosystem", false},
		{"replace", `{"version":"1","ecosystem":"bun"}`, "replace", false},
		{"replace", `{"version":"1"}`, "skip", true},
		{"verified", "{}", "skip", true},
		{"replace", `{"version":"1","followed_from":"beta"}`, "refuse", false},
		{"replace", `{"version":"3","followed_from":"beta"}`, "replace", false},
		{"replace", `{"version":"1","followed_generation":"bad"}`, "malformed", false},
		{"replace", `{"version":"1","followed_generation":"2026-02-28T19:00:01-05:00"}`, "refuse", false},
		{"replace", `{"version":"1","followed_generation":"2026-03-01T01:59:59+02:00"}`, "replace", true},
	} {
		ledger := pinLedger
		if tc.refused {
			ledger = strings.Replace(ledger, `"applied":[]`, `"applied":[],"refused":["x@2"]`, 1)
		}
		got := pinDecision(t, ledger, tc.local, pinCandidate(tc.mode))
		if got.Action != tc.want || got.Refused != tc.refused {
			t.Errorf("%+v: %+v", tc, got)
		}
		if tc.want == "add" || tc.want == "replace" {
			if string(got.Row) != `{"version":"2","sha":"verified","ecosystem":"npm","added":"2026-03-01","followed_from":"alpha","followed_generation":"2026-03-01T00:00:00Z"}` {
				t.Fatal(string(got.Row))
			}
		} else if got.Row != nil {
			t.Fatal("unexpected pin", tc)
		}
	}
}

func TestFollowPinOverride(t *testing.T) {
	const local = `{"version":"2","sha":"retained","followed_from":"alpha"}`
	c := pinCandidate("present")
	c.Added = "2025-02-01"
	c.Override = `{"advisories":["STUB:1"],"accepted":"2026-02-30"}` // signed dates are shape-only
	got := pinDecision(t, pinLedger, local, c)
	if got.Action != "refresh" || string(got.Row) != `{"version":"2","sha":"retained","ecosystem":"npm","added":"2025-02-01","followed_from":"alpha","followed_generation":"2026-03-01T00:00:00Z","block_override":`+c.Override+"}" {
		t.Fatal(got.Action, string(got.Row))
	}
	for _, row := range []string{string(got.Row), `{"version":"2"}`, strings.Replace(local, "alpha", "beta", 1)} {
		if p := pinDecision(t, pinLedger, row, c); p.Action != "keep" || p.Row != nil {
			t.Fatal(p)
		}
	}
	// The statement is written with indentation, the store without.
	spaced := c
	spaced.Override = "{\n  \"advisories\": [\n    \"STUB:1\"\n  ],\n  \"accepted\": \"2026-02-30\"\n}"
	if p := pinDecision(t, pinLedger, string(got.Row), spaced); p.Action != "keep" {
		t.Fatal(p)
	}
	c.Override = ""
	drop := pinDecision(t, pinLedger, string(got.Row), c)
	if drop.Action != "refresh" || strings.Contains(string(drop.Row), "block_override") {
		t.Fatal(drop)
	}
	c.Disposition = "replace"
	if p := pinDecision(t, pinLedger, string(got.Row), c); !strings.Contains(string(p.Row), `"sha":"verified"`) {
		t.Fatal(p)
	}
}

func TestFollowPinInvalid(t *testing.T) {
	c := pinCandidate("verified")
	raw, _ := json.Marshal(c)
	for _, bad := range []string{"null", string(raw) + "{}", strings.Replace(string(raw), "verified", "", 1), strings.Replace(string(raw), "npm", "unknown", 1), strings.Replace(string(raw), ledgerStamp, "other", 1), strings.Replace(string(raw), `"name":`, `"name":"x","name":`, 1)} {
		if p, err := PrepareFollowPin("alpha", ledgerStamp, pinDay, []byte(pinLedger), []byte(bad), []byte("{}")); err == nil || p.Row != nil {
			t.Fatal(bad)
		}
	}
	for _, ledger := range []string{"{}", strings.Replace(pinLedger, `"applied":[]`, `"applied":["x@2"]`, 1), strings.Replace(pinLedger, ledgerStamp, "2026-03-01T00:00:01Z", 1)} {
		if _, err := PrepareFollowPin("alpha", ledgerStamp, pinDay, []byte(ledger), raw, []byte("{}")); err == nil {
			t.Fatal(ledger)
		}
	}
}
