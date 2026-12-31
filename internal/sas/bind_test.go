package sas

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/projectlane"
)

func noBlock(string, string) (bool, error) { return false, nil }

func TestBindStagedComposerChecksBytesWithoutChangingTheLock(t *testing.T) {
	v, before, after := observed(t, "composer", "acme/lib")
	dir := t.TempDir()
	path := filepath.Join(dir, before.SHA256+".zip")
	before.Integrity, after.Integrity = "", ""
	base, head := lock(before), lock(after)
	bind := func() (Binding, error) { return v.BindStaged(base, head, instant, "", noBlock, dir) }
	if _, err := bind(); err == nil || err.Error() != "unverified_staged_archive" {
		t.Fatal("missing staged evidence", err)
	}
	if err := os.WriteFile(path, []byte(before.Source), 0600); err != nil {
		t.Fatal(err)
	}
	b, err := bind()
	if err != nil || b.Delta.Status != cidelta.StatusObserved || b.Staged != 2 || len(b.Delta.Introduced) != 1 ||
		b.Delta.Introduced[0].Integrity != "sha256:"+after.SHA256 || b.Delta.BaseSHA256 != Digest(base) || b.Delta.HeadSHA256 != Digest(head) {
		t.Fatal("staged observation did not bind the exact raw locks", err, b.Delta)
	}
	raw, err := cidelta.Observe(cidelta.Options{BaseBytes: base, HeadBytes: head, BaseProvided: true, HeadProvided: true,
		Format: "composer", EvaluatedAt: timestamp(instant), Evidence: &b.Evidence, EvidenceProvided: true})
	if err != nil || raw.Status != cidelta.StatusUnmeasured || !strings.Contains(strings.Join(raw.Reasons, ","), "missing_integrity") {
		t.Fatal("standalone observer gained authority", err, raw)
	}
	after.Integrity = "shasum:" + strings.Repeat("d", 40)
	head = lock(after)
	if _, err := bind(); err == nil || err.Error() != "artifact_source_or_integrity_mismatch" {
		t.Fatal("ignored conflicting shasum", err)
	}
	if err := os.WriteFile(path, []byte("different"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := bind(); err == nil || err.Error() != "unverified_staged_archive" {
		t.Fatal("accepted different bytes", err)
	}
}

func observed(t *testing.T, eco, name string) (Verified, Artifact, Artifact) {
	t.Helper()
	w := Watch{SchemaVersion: 1, Platform: platform, Ecosystem: eco, Public: []Target{{Name: name, Version: "1.0.0"}, {Name: name, Priority: true}, {Name: name, Version: "1.2.0"}}}
	o := testOrigin()
	o.Signals = func(_ context.Context, _ string, rows []cidelta.IdentityReading) ([]cidelta.SignalReadings, error) {
		out := make([]cidelta.SignalReadings, len(rows))
		for i, r := range rows {
			out[i] = clearSignals()
			if r.Version == "1.0.0" {
				out[i].OSV.Advisories = []cidelta.AdvisoryHit{{ID: "GHSA-example", Aliases: []string{"CVE-2026-0011"}, Severity: "critical"}}
			}
		}
		return out, nil
	}
	s, err := o.Collect(t.Context(), w)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv := testKey(t)
	raw, err := Sign(s, w, priv, instant, allowed)
	if err != nil {
		t.Fatal(err)
	}
	v, err := Verify(raw, pub, platform, instant, allowed)
	if err != nil {
		t.Fatal(err)
	}
	return v, *s.Results[0].Artifact, *s.Results[1].Artifact
}

func lock(a Artifact) []byte {
	if a.Ecosystem == "composer" {
		return fmt.Appendf(nil, `{"packages":[{"name":%q,"version":%q,"dist":{"type":"zip","url":%q,"reference":%q,"shasum":%q},"source":{"type":"git","url":"https://github.com/%s.git","reference":%q}}],"packages-dev":[]}`, a.Name, a.Version, a.Source, strings.Repeat("a", 40), strings.TrimPrefix(a.Integrity, "shasum:"), a.Name, strings.Repeat("a", 40))
	}
	return fmt.Appendf(nil, `{"lockfileVersion":3,"packages":{"":{"name":"example"},"node_modules/%s":{"version":%q,"resolved":%q,"integrity":%q}}}`, a.Name, a.Version, a.Source, a.Integrity)
}

func TestBindSameSignedFactsToDistinctLocalProjects(t *testing.T) {
	for eco, name := range map[string]string{"npm": "@acme/lib", "composer": "acme/lib"} {
		t.Run(eco, func(t *testing.T) {
			v, prev, next := observed(t, eco, name)
			base, head := lock(prev), lock(next)
			now := instant.Add(5 * time.Minute)
			b, err := v.Bind(base, head, now, timestamp(instant), noBlock)
			if err != nil {
				t.Fatal(err)
			}
			if len(b.Evidence.Identities) != 2 || b.Delta.Status != cidelta.StatusObserved || len(b.Delta.Introduced) != 1 || len(b.Delta.Introduced[0].Fixed) == 0 {
				t.Fatalf("unbound project %+v", b.Delta)
			}
			second, err := v.Bind(head, head, now, "", noBlock)
			if err != nil || len(second.Delta.Introduced) != 0 || second.Delta.BaseSHA256 == b.Delta.BaseSHA256 || len(second.Evidence.Identities) != 1 || second.Evidence.Producer != b.Evidence.Producer {
				t.Fatal("second project inherited the comparison", err)
			}
			local, err := v.Bind(base, head, now, "", func(string, string) (bool, error) { return true, nil })
			if err != nil || !local.Evidence.Identities[0].Signals.Blocklist.Matched || local.Delta.Finding == cidelta.FindingClear {
				t.Fatal("local blocklist lost", err)
			}
			for _, days := range []int{3, 7} {
				report, err := v.Report(projectlane.ReleasePolicy{CooldownDays: days}, noBlock)
				if err != nil || report.Candidates[0].Checks != "findings" || report.Candidates[1].Checks != "complete" || report.Candidates[1].EligibleAt != timestamp(instant.Add(-time.Hour).AddDate(0, 0, days)) {
					t.Fatal("normal age conflated with priority", err)
				}
			}
			for why, change := range map[string]func(*Artifact){
				"missing integrity": func(a *Artifact) { a.Integrity = "" },
				"wrong source":      func(a *Artifact) { a.Source = "https://example.org/a" },
				"wrong digest":      func(a *Artifact) { a.Integrity = "shasum:" + strings.Repeat("c", 40) },
				"different package": func(a *Artifact) { a.Name = "absent" },
			} {
				t.Run(why, func(t *testing.T) {
					altered := next
					change(&altered)
					if _, err := v.Bind(base, lock(altered), now, "", noBlock); err == nil {
						t.Fatal("bad candidate accepted")
					}
					if _, err := v.Bind(lock(altered), head, now, "", noBlock); err == nil {
						t.Fatal("bad baseline accepted")
					}
				})
			}
			if _, err := v.Bind(base, head, now, timestamp(instant.Add(time.Second)), noBlock); err == nil {
				t.Fatal("pre-disclosure results reused")
			}
			if _, err := v.Bind(base, head, instant.Add(Lifetime), "", noBlock); err == nil {
				t.Fatal("expired while held")
			}
		})
	}
}

func TestBindChecksUnchangedCopiesAndComposerFallback(t *testing.T) {
	v, prev, next := observed(t, "npm", "lib")
	withCopy := func(raw []byte) []byte {
		var data struct {
			Version  int            `json:"lockfileVersion"`
			Packages map[string]any `json:"packages"`
		}
		if err := json.Unmarshal(raw, &data); err != nil {
			t.Fatal(err)
		}
		data.Packages["node_modules/root/node_modules/lib"] = map[string]string{"version": prev.Version, "resolved": "https://registry.npmjs.org/other/-/other-1.0.0.tgz", "integrity": prev.Integrity}
		full, _ := json.Marshal(data)
		return full
	}
	if _, err := v.Bind(withCopy(lock(prev)), withCopy(lock(next)), instant, "", noBlock); err == nil {
		t.Fatal("deduplicated away a source mismatch")
	}
	v, prev, next = observed(t, "composer", "acme/lib")
	bad := strings.Replace(string(lock(next)), "https://github.com/acme", "https://github.com/other", 1)
	if _, err := v.Bind(lock(prev), []byte(bad), instant, "", noBlock); err == nil {
		t.Fatal("fallback points elsewhere")
	}
}
