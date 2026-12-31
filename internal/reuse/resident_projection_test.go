package reuse

import (
	"maps"
	"strings"
	"testing"
)

func TestProjectionFollowsNewRequiredEdgesThroughOptionalCycles(t *testing.T) {
	old := `{"packages":{
		"":{"optionalDependencies":{"a":"1","b":"1"}},
		"node_modules/a":{"optional":true,"dependencies":{"b":"1"}},
		"node_modules/b":{"devOptional":true,"dependencies":{"a":"1"}},
		"node_modules/other":{"optional":true}
	}}`
	absent := map[string]bool{"node_modules/a": true, "node_modules/b": true, "node_modules/other": true}
	// The package entry for b has different whitespace only.
	same := strings.Replace(old, `"devOptional":true`, `"devOptional": true`, 1)
	for _, profile := range []string{"", Production, ProductionLegacyPeers} {
		got, err := ProjectNPMOmissions([]byte(old), []byte(same), profile, absent)
		if err != nil || !maps.Equal(got, absent) {
			t.Fatalf("profile %q: %v, %v", profile, got, err)
		}
		head := strings.Replace(same, `"optionalDependencies":{"a":"1","b":"1"}`, `"dependencies":{"a":"1"}`, 1)
		got, err = ProjectNPMOmissions([]byte(old), []byte(head), profile, absent)
		if err != nil || len(got) != 1 || !got["node_modules/other"] || len(absent) != 3 {
			t.Fatalf("profile %q: %v, %v, original %v", profile, got, err, absent)
		}
	}
}

func TestProjectionDistinguishesPeersFromRegularDependencies(t *testing.T) {
	lock := `{"packages":{"":{"devDependencies":{"a":"1"},"peerDependencies":{"a":"1"}},"node_modules/a":{"dev":true}}}`
	for _, tc := range []struct {
		profile, lock string
		consistent    bool
	}{
		{Production, lock, false},
		{ProductionLegacyPeers, lock, true},
		{ProductionLegacyPeers, strings.Replace(lock, "peerDependencies", "dependencies", 1), false},
		{ProductionLegacyPeers, `{"packages":{"":{"dependencies":{"a":"1"}}}}`, false},
		{Production, strings.Replace(lock, `"peerDependencies"`, `"peerDependenciesMeta":{"a":{"optional":true}},"peerDependencies"`, 1), true},
	} {
		if _, err := ProjectNPMOmissions(nil, []byte(tc.lock), tc.profile, nil); (err == nil) != tc.consistent {
			t.Errorf("%+v: %v", tc, err)
		}
	}
	if ValidProfile("composer", ProductionLegacyPeers) || ValidProfile("npm", "legacy") {
		t.Fatal("accepted out-of-scope inventory profile")
	}
}

func TestProjectedChildRejoinsThePlanWhenItsParentIsRequired(t *testing.T) {
	old := `{"packages":{
		"":{"optionalDependencies":{"a":"1"}},
		"node_modules/a":{"optional":true,"optionalDependencies":{"b":"1"}},
		"node_modules/a/node_modules/b":{"optional":true,"version":"1.0.0"}
	}}`
	absent := map[string]bool{"node_modules/a": true, "node_modules/a/node_modules/b": true}
	head := strings.Replace(old, "1.0.0", "1.1.0", 1)
	got, err := ProjectNPMOmissions([]byte(old), []byte(head), "", absent)
	if err != nil || !maps.Equal(got, absent) {
		t.Fatalf("unrelated change: %v %v", got, err)
	}
	head = strings.Replace(head, "optionalDependencies", "dependencies", 1)
	got, err = ProjectNPMOmissions([]byte(old), []byte(head), "", absent)
	if err != nil || len(got) != 0 {
		t.Fatalf("missed activated subtree: %v %v", got, err)
	}
}
