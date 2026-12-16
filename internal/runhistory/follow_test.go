package runhistory

import (
	"strings"
	"testing"
)

func TestFollowSummary(t *testing.T) {
	for _, tc := range []struct {
		kind, events string
		status       int
		message      string
	}{
		{"host-allow", "current current", 0, "follow: already at the current generation (2 files)"},
		{"host-allow", "applied current", 0, "follow complete: 2 verified, 0 signature skips, 0 freshness skips, 0 files with validation errors or conflicts"},
		{"host-allow", "stale current failed signature applied failed", 1, "follow complete: 5 verified, 1 signature skips, 1 freshness skips, 2 files with validation errors or conflicts"},
		{"host-allow", "signature", 1, "follow complete: 0 verified, 1 signature skips, 0 freshness skips, 0 files with validation errors or conflicts"},
		{"private-registry", "current", 0, "private-registry follow: already at the current generation (1 files)"},
		{"private-registry", "applied current", 0, ""},
		{"private-registry", "failed current", 1, ""},
		{"private-registry", "signature applied", 1, ""},
	} {
		got, rc, err := FollowSummary(tc.kind, strings.Fields(tc.events))
		if err != nil || rc != tc.status || got != tc.message {
			t.Fatalf("%v: got %q rc %d err %v", tc, got, rc, err)
		}
	}
	for _, args := range [][]string{{"other", "current"}, {"host-allow"}, {"host-allow", "applied", "end"}, {"private-registry", "stale"}} {
		if got, _, err := FollowSummary(args[0], args[1:]); err == nil || got != "" {
			t.Fatalf("accepted %v", args)
		}
	}
}
