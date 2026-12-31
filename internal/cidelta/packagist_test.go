package cidelta

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestSupplementaryComposerSource(t *testing.T) {
	base, head := composerLock(composerEntry("1.0.0"), ""), composerLock(composerEntry("1.0.1"), "")
	measured := map[Archive]string{}
	for _, lock := range [][]byte{base, head} {
		entries, err := Archives(lock, EcosystemComposer)
		if err != nil {
			t.Fatal(err)
		}
		measured[entries[0]] = strings.Repeat("a", 64)
	}
	old := clearReading(EcosystemComposer, "example/helper", "1.0.0", deployTime)
	next := clearReading(EcosystemComposer, "example/helper", "1.0.1", deployTime)
	hit := AdvisoryHit{ID: "PKSA-test-demo-test", Aliases: []string{"GHSA-test-demo-test"}, Severity: "high"}
	old.Signals.Packagist = &AdvisorySignal{Status: CoverageComplete, Advisories: []AdvisoryHit{hit}}
	next.Signals.Packagist = &AdvisorySignal{Status: CoverageComplete, Advisories: []AdvisoryHit{}}
	options := deployOptions(EcosystemComposer, base, head, old, next)
	observe := func() IntroducedRow {
		t.Helper()
		data, err := json.Marshal(options.Evidence)
		if err != nil {
			t.Fatal(err)
		}
		ev, err := ParseEvidence(data)
		if err != nil {
			t.Fatal(err)
		}
		o := options
		o.Evidence = &ev
		report := mustDeploy(t, o, measured, Deployment{})
		if len(report.Introduced) != 1 {
			t.Fatal(report)
		}
		return report.Introduced[0]
	}
	if r := observe(); r.Coverage[SignalPackagist] != CoverageComplete || len(r.Fixed) != 1 {
		t.Fatal(r)
	}
	next.Signals.Packagist.Status, next.Signals.Packagist.Reason = CoverageMissing, "advisory_feed_offline"
	if r := observe(); len(r.Fixed) != 0 || r.Coverage[SignalPackagist] != CoverageMissing || !slices.Contains(r.FindingReasons, "signal_missing:packagist") {
		t.Fatal(r)
	}
	next.Signals.Packagist.Advisories = []AdvisoryHit{{ID: "MAL-2026-001", Aliases: []string{}, Severity: "critical", Malware: true}}
	if r := observe(); r.Finding != FindingAdverse || !slices.Contains(r.FindingReasons, "malware_advisory") {
		t.Fatal(r)
	}
	// A name present under another alias cannot count as a fix.
	next.Signals.Packagist = &AdvisorySignal{Status: CoverageComplete, Advisories: []AdvisoryHit{}}
	options.Evidence.Identities[1].Signals.Packagist = next.Signals.Packagist
	options.Evidence.Identities[1].Signals.Grype.Advisories = []AdvisoryHit{{ID: hit.Aliases[0], Aliases: []string{}, Severity: "high"}}
	if r := observe(); len(r.Fixed) != 0 || len(r.RemainingAdvisories) != 1 {
		t.Fatal(r)
	}
	raw, _ := json.Marshal(options.Evidence)
	for _, malformed := range []string{
		strings.Replace(string(raw), `"packagist":{`, `"packagist":null,"other":{`, 1),
		strings.Replace(string(raw), `"packagist":{`, `"Packagist":{`, 1),
		strings.Replace(string(raw), `"packagist":{`, `"packagist":{"unknown":true,`, 1),
	} {
		if _, err := ParseEvidence([]byte(malformed)); err == nil {
			t.Fatal("invalid extension accepted")
		}
	}
	options.Evidence.Identities[0].Signals.Packagist = nil
	if _, err := ParseEvidence(mustEvidenceJSON(t, options.Evidence)); err == nil {
		t.Fatal("one-sided signal accepted")
	}
	npm := clearReading(EcosystemNPM, "demo", "1.0.0", deployTime)
	npm.Signals.Packagist = next.Signals.Packagist
	if ValidateReadings(EcosystemNPM, []IdentityReading{npm}) == nil {
		t.Fatal("npm accepted Packagist evidence")
	}
}

func mustEvidenceJSON(t *testing.T, e *Evidence) []byte {
	t.Helper()
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
