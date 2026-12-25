package projectlane

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// Ticket 2755: the decision judges the extraneous entries of the lockfile like every entry, and says which artifacts stand on
// nothing else, so that the line of a finding can say npm will not install what it names.

// extraneousLock is the shape npm writes: the root needs cli, whose optional peer on yaml 5 is what alone reaches yaml 5 and,
// through it, arg. members are added to it (nil deletes nothing: an entry is replaced).
func extraneousLock(members map[string]map[string]any) map[string]map[string]any {
	packages := map[string]map[string]any{
		"":                  {"name": "root", "version": "1.0.0", "dependencies": map[string]any{"cli": "1.0.0", "old": "1.0.0"}},
		"node_modules/cli":  with(entry("cli", "1.0.0"), optionalPeer("yaml", "^5.0.0")),
		"node_modules/old":  entry("old", "1.0.0"),
		"node_modules/yaml": with(entry("yaml", "5.0.0"), extraEntry(map[string]any{"dependencies": map[string]any{"arg": "^3.0.0"}})),
		"node_modules/arg":  with(entry("arg", "3.0.0"), extraEntry(nil)),
	}
	for path, e := range members {
		packages[path] = e
	}
	return packages
}

func markedGraph(t *testing.T, packages map[string]map[string]any, hosts Hosts) Graph {
	return markedGraphAs(t, packages, hosts, false)
}

func markedGraphAs(t *testing.T, packages map[string]map[string]any, hosts Hosts, legacyPeers bool) Graph {
	t.Helper()
	file := writeLock(t, packages)
	graph, err := LoadGraph(file, hosts)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	graph.MarkExtraneous(raw, legacyPeers)
	return graph
}

func identities(pairs ...string) []Identity {
	var out []Identity
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, Identity{Name: pairs[i], Version: pairs[i+1]})
	}
	return out
}

func TestTheDecisionNamesTheArtifactsOnlyExtraneousEntriesHold(t *testing.T) {
	needsYAML := map[string]any{"dependencies": map[string]any{"yaml": "^5.0.0"}}
	for name, tc := range map[string]struct {
		members map[string]map[string]any
		hosts   Hosts
		want    []Identity
	}{
		"both entries are extraneous": {want: identities("arg", "3.0.0", "yaml", "5.0.0")},
		"a second copy the project installs": {members: map[string]map[string]any{
			"node_modules/old":                   with(entry("old", "1.0.0"), needsYAML),
			"node_modules/old/node_modules/yaml": entry("yaml", "5.0.0"),
		}, want: identities("arg", "3.0.0")},
		"a second copy at another version is another artifact": {members: map[string]map[string]any{
			"node_modules/old":                   with(entry("old", "1.0.0"), map[string]any{"dependencies": map[string]any{"yaml": "^3.0.0"}}),
			"node_modules/old/node_modules/yaml": entry("yaml", "3.0.0"),
		}, want: identities("arg", "3.0.0", "yaml", "5.0.0")},
		"the flag on an entry the project needs proves nothing": {members: map[string]map[string]any{
			"node_modules/old": with(entry("old", "1.0.0"), needsYAML),
		}},
		"an entry nothing needs and that does not say so proves nothing": {members: map[string]map[string]any{
			"node_modules/arg": entry("arg", "3.0.0"),
		}, want: identities("yaml", "5.0.0")},
		"a workspace member needs one of them": {members: map[string]map[string]any{
			"packages/one":     {"name": "one", "version": "1.0.0", "dependencies": map[string]any{"arg": "^3.0.0"}},
			"node_modules/one": {"resolved": "packages/one", "link": true},
		}, want: identities("yaml", "5.0.0")},
		"an extraneous alias is named by the package and by its directory": {members: map[string]map[string]any{
			"node_modules/yaml": with(entry("other", "5.0.0"), extraEntry(map[string]any{"name": "other"})),
		}, want: identities("arg", "3.0.0", "other", "5.0.0", "yaml", "5.0.0")},
		"an alias of the project's on the same package is another entry of it": {members: map[string]map[string]any{
			"":                     {"name": "root", "version": "1.0.0", "dependencies": map[string]any{"cli": "1.0.0", "old": "1.0.0", "second": "npm:yaml@5.0.0"}},
			"node_modules/second":  with(entry("yaml", "5.0.0"), map[string]any{"name": "yaml"}),
			"node_modules/unasked": with(entry("unasked", "1.0.0"), extraEntry(nil)),
		}, want: identities("arg", "3.0.0", "unasked", "1.0.0")},
	} {
		t.Run(name, func(t *testing.T) {
			graph := markedGraph(t, extraneousLock(tc.members), tc.hosts)
			report := Decide(Input{Target: graph, Evidence: evidenceOf()})
			if len(report.ExtraneousOnly)+len(tc.want) != 0 && !reflect.DeepEqual(report.ExtraneousOnly, tc.want) {
				t.Fatalf("extraneous only = %+v, want %+v", report.ExtraneousOnly, tc.want)
			}
		})
	}
}

// With legacy-peer-deps npm reads no peer dependency: what one alone holds is not installed.
func TestAPeerHoldsNothingWithLegacyPeerDeps(t *testing.T) {
	packages := extraneousLock(map[string]map[string]any{
		"node_modules/old": with(entry("old", "1.0.0"), map[string]any{"peerDependencies": map[string]any{"yaml": "^5.0.0"}}),
	})
	for legacy, want := range map[bool][]Identity{false: nil, true: identities("arg", "3.0.0", "yaml", "5.0.0")} {
		got := Decide(Input{Target: markedGraphAs(t, packages, Hosts{}, legacy), Evidence: evidenceOf()}).ExtraneousOnly
		if len(got)+len(want) != 0 && !reflect.DeepEqual(got, want) {
			t.Errorf("legacy-peer-deps %v: extraneous only = %+v, want %+v", legacy, got, want)
		}
	}
}

// The judgement is the one the same graph gets without the marks: the marks are said, and decide nothing.
func TestTheExtraneousMarksChangeNoJudgement(t *testing.T) {
	packages := extraneousLock(nil)
	evidence := evidenceOf(read("cli", "1.0.0"), read("old", "1.0.0"), read("arg", "3.0.0", mal("MAL-1")), read("yaml", "5.0.0", hit("GHSA-y", "critical")))
	for name, judged := range map[string]Evidence{
		"malice": evidence,
		"a blocking advisory": evidenceOf(read("cli", "1.0.0"), read("old", "1.0.0"), read("arg", "3.0.0"),
			read("yaml", "5.0.0", hit("GHSA-y", "critical"))),
		"missing evidence": evidenceOf(read("cli", "1.0.0"), read("old", "1.0.0"), gap("arg", "3.0.0")),
	} {
		t.Run(name, func(t *testing.T) {
			plain := Decide(Input{Target: graphOf(t, packages), Evidence: judged})
			marked := Decide(Input{Target: markedGraph(t, packages, Hosts{}), Evidence: judged})
			if marked.Outcome.Status != "stopped" || len(marked.ExtraneousOnly) != 2 || len(plain.ExtraneousOnly) != 0 {
				t.Fatalf("outcome = %+v, extraneous only = %+v and %+v without the marks", marked.Outcome, marked.ExtraneousOnly, plain.ExtraneousOnly)
			}
			marked.ExtraneousOnly = nil
			got, want := mustJSON(t, marked), mustJSON(t, plain)
			if got != want {
				t.Fatalf("the marks changed the decision:\n%s\n%s", got, want)
			}
			if strings.Contains(want, "extraneous") {
				t.Fatalf("a decision with nothing to say names the member: %s", want)
			}
		})
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	out, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}
