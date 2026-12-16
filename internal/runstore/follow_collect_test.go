package runstore

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestCollectFollow(t *testing.T) {
	const override = `{"advisories":["STUB:2","STUB:1","STUB:1"],"accepted":"2026-02-30"}`
	rows := []FollowObservation{
		{Name: "end", Version: "1", Ecosystem: "bun", Local: "skip", Override: override},
		{Name: "Py", Version: "1!2", Ecosystem: "uv", Local: "present", SHA: "kept", Override: override},
		{Name: "missing", Version: "1", Ecosystem: "python", Local: "absent"},
		{Name: "changed", Version: "2", Ecosystem: "py", Local: "different", SHA: "expected", RegistrySHA: "other"},
		{Name: "new", Version: "3", Ecosystem: "pipx", Local: "absent", RegistrySHA: "from-registry", Added: "2024-02-29"},
		{Name: "@scope/tool", Version: "1", Ecosystem: "npm", Local: "different", SHA: "same", RegistrySHA: "same"},
		{Name: "end", Version: "1", Ecosystem: "npm", Local: "skip"},
	}
	doc, err := CollectFollow("alpha", ledgerStamp, rows)
	var got followCollection
	if err != nil || json.Unmarshal(doc, &got) != nil {
		t.Fatal(err, string(doc))
	}
	if !slices.Equal(got.IDs, []string{"npm:end@1", "python:Py@1!2", "python:missing@1", "python:changed@2", "python:new@3", "npm:@scope/tool@1", "npm:end@1"}) ||
		len(got.Overrides) != 2 || !slices.Equal(got.Overrides["npm:end@1"], []string{"STUB:1", "STUB:2"}) ||
		!slices.Equal(got.Overrides["python:Py@1!2"], got.Overrides["npm:end@1"]) {
		t.Fatal(string(doc))
	}
	want := []followCandidate{
		{"Py", "1!2", "kept", "uv", "", ledgerStamp, "present", override},
		{"new", "3", "from-registry", "pipx", "2024-02-29", ledgerStamp, "verified", ""},
		{"@scope/tool", "1", "same", "npm", "", ledgerStamp, "replace", ""},
	}
	if !slices.Equal(got.Candidates, want) {
		t.Fatal(string(doc))
	}
	rows[6].Override = `{"accepted":"2026-03-03","advisories":["OTHER"]}`
	doc, err = CollectFollow("alpha", ledgerStamp, rows)
	if err != nil || json.Unmarshal(doc, &got) != nil || !slices.Equal(got.Overrides["npm:end@1"], []string{"OTHER"}) {
		t.Fatal(err, string(doc))
	}
}

func TestCollectFollowInvalid(t *testing.T) {
	good := FollowObservation{Name: "a", Version: "1", Ecosystem: "npm", Local: "present"}
	for _, change := range []func(*FollowObservation){
		func(r *FollowObservation) { r.Name = "A" },
		func(r *FollowObservation) { r.Version = "latest" },
		func(r *FollowObservation) { r.Ecosystem = "unknown" },
		func(r *FollowObservation) { r.Added = "2026-02-29" },
		func(r *FollowObservation) { r.Local = "verified" },
		func(r *FollowObservation) { r.RegistrySHA = "unexpected" },
		func(r *FollowObservation) { r.SHA = "bad\xff" },
		func(r *FollowObservation) { r.Override = "null" },
		func(r *FollowObservation) { r.Override = `{"accepted":"2025-01-01","advisories":[]}` },
		func(r *FollowObservation) {
			r.Override = `{"accepted":"2025-01-01","advisories":["A"],"advisories":["B"]}`
		},
	} {
		bad := good
		change(&bad)
		if doc, err := CollectFollow("alpha", ledgerStamp, []FollowObservation{good, bad}); err == nil || doc != nil {
			t.Fatal(bad, string(doc))
		}
	}
}

func TestCollectFollowLarge(t *testing.T) {
	rows := make([]FollowObservation, 5000)
	for i := range rows {
		rows[i] = FollowObservation{Name: "a", Version: "1", Ecosystem: "npm", Local: "absent", RegistrySHA: "from-registry"}
	}
	rows[0].RegistrySHA = strings.Repeat("x", 160000)
	doc, err := CollectFollow("alpha", ledgerStamp, rows)
	var got followCollection
	if err != nil || json.Unmarshal(doc, &got) != nil || len(got.Candidates) != len(rows) || len(got.IDs) != len(rows) || got.Candidates[0].SHA != rows[0].RegistrySHA {
		t.Fatal(err, len(doc))
	}
}
