package lane

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/projectlane"
)

// planned is what a package outside a project resolves to: it needs one other.
const planned = `{"lockfileVersion":3,"packages":{"":{"dependencies":{"tool":"1.0.0"}},
	"node_modules/tool":{"version":"1.0.0","resolved":"https://registry.npmjs.org/tool/-/tool-1.0.0.tgz","integrity":"sha512-YQ==","dependencies":{"below":"^2.0.0"}},
	"node_modules/below":{"version":"2.1.0","resolved":"https://registry.npmjs.org/below/-/below-2.1.0.tgz","integrity":"sha512-Yg=="}}}`

func TestWhatAPackageBringsIsJudgedForMaliceAlone(t *testing.T) {
	malware := projectlane.AdvisoryHit{ID: "MAL-2026-1", Severity: "critical", Malware: true}
	critical := projectlane.AdvisoryHit{ID: "GHSA-aaaa-bbbb-cccc", Severity: "critical"}
	for _, c := range []struct {
		what        string
		tool, below []projectlane.AdvisoryHit
		blocked     []projectlane.BlocklistHit
		reader      string // instead of the evidence
		plan        *Stop
		code        int
		says        []string
	}{
		{what: "nothing found", says: []string{"safe: npm install -g tool@1.0.0: it brings 1 other package(s), read for malware and blocklist entries\n"}},
		{what: "a critical advisory below", below: []projectlane.AdvisoryHit{critical},
			says: []string{"; advisories in them, which stop nothing here: 1 critical, 0 high (below@2.1.0 GHSA-aaaa-bbbb-cccc)\n"}},
		{what: "malware below", below: []projectlane.AdvisoryHit{malware}, code: host.Blocked,
			says: []string{"safe: BLOCKED npm install -g tool@1.0.0 — in what it brings with it, known-malware record on below@2.1.0 (MAL-2026-1", "at an operator terminal"}},
		{what: "a blocklist entry below", blocked: []projectlane.BlocklistHit{{Name: "below", Reason: "r"}}, code: host.Blocked, says: []string{"blocklist entry on below@2.1.0 (r)"}},
		{what: "the named package, which the gate judged", tool: []projectlane.AdvisoryHit{malware, critical}, says: []string{"read for malware and blocklist entries\n"}},
		{what: "both", tool: []projectlane.AdvisoryHit{malware}, below: []projectlane.AdvisoryHit{malware}, code: host.Blocked, says: []string{"known-malware record on below@2.1.0"}},
		{what: "no evidence", reader: "exit 3", says: []string{"what it brings with it is not judged: the advisory reader failed (exit 3)"}},
		{what: "no plan", plan: Refuse(100, "npm cannot resolve it", "x"), says: []string{"what it brings with it is not judged: npm cannot resolve it\n"}},
	} {
		run, said := newRun(t, tool{})
		g := run.Gate
		evidence, _ := json.Marshal(projectlane.Evidence{SchemaVersion: projectlane.EvidenceSchema, Policy: projectlane.Policy{BlockSeverities: []string{"critical"}},
			Identities: []projectlane.IdentityEvidence{
				{Name: "below", Version: "2.1.0", Coverage: "complete", Advisories: nonNil(c.below)}, {Name: "tool", Version: "1.0.0", Coverage: "complete", Advisories: nonNil(c.tool)}},
			Blocklist: nonNil(c.blocked)})
		write(t, run.Scratch+"/evidence", string(evidence))
		if c.reader == "" {
			c.reader = "cat '" + run.Scratch + "/evidence'"
		}
		write(t, g.Host.Dir+"/safe-audit", "#!/bin/sh\ncat >/dev/null\ncase \"$1 $*\" in scanner-batch*) "+c.reader+
			" ;; *) echo '{\"schema_version\":1,\"roots\":[],\"cached_blocks\":[],\"cache_gap\":\"\"}' ;; esac\n")
		if err := os.Chmod(g.Host.Dir+"/safe-audit", 0o700); err != nil {
			t.Fatal(err)
		}
		code := Closure(g, tool{}, "npm install -g tool@1.0.0", func(r *Run) ([]string, *Stop) {
			if c.plan != nil {
				return nil, c.plan
			}
			if stop := r.Prepare(); stop != nil {
				t.Fatalf("%+v", stop)
			}
			r.Scratch = t.TempDir()
			r.Plan.Roots = []projectlane.NamedRoot{{Name: "tool", Version: "1.0.0"}}
			write(t, r.Scratch+"/lock", planned)
			return []string{r.Scratch + "/lock"}, nil
		})
		text := said()
		if code != c.code {
			t.Errorf("%s: exit %d\n%s", c.what, code, text)
		}
		for _, want := range c.says {
			if !strings.Contains(text, want) {
				t.Errorf("%s: no %q in\n%s", c.what, want, text)
			}
		}
		if lines := strings.Count(text, "\n"); lines != 1 && (lines != 2 || c.code == 0) {
			t.Errorf("%s: %d lines\n%s", c.what, lines, text)
		}
	}
}
