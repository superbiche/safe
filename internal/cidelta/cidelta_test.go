package cidelta

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func loadFixture(t *testing.T, rel string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", rel))
	if err != nil {
		t.Fatalf("read fixture %s: %v", rel, err)
	}
	return raw
}

func TestObserveNPMv2PMTFixture(t *testing.T) {
	base := loadFixture(t, "npm-v2-pmt/before.json")
	head := loadFixture(t, "npm-v2-pmt/after.json")
	evRaw := loadFixture(t, "npm-v2-pmt/evidence.json")
	ev, err := ParseEvidence(evRaw)
	if err != nil {
		t.Fatalf("ParseEvidence: %v", err)
	}

	opts := Options{
		BaseBytes:        base,
		HeadBytes:        head,
		BaseProvided:     true,
		HeadProvided:     true,
		BaseStatus:       BaseStatusCompared,
		EvaluatedAt:      "2026-01-08T12:00:00Z",
		Evidence:         &ev,
		EvidenceProvided: true,
	}

	rep1, err := Observe(opts)
	if err != nil {
		t.Fatalf("Observe: %v", err)
	}
	rep2, err := Observe(opts)
	if err != nil {
		t.Fatalf("Observe repeat: %v", err)
	}
	b1, _ := json.Marshal(rep1)
	b2, _ := json.Marshal(rep2)
	if string(b1) != string(b2) {
		t.Fatalf("non-deterministic output:\n%s\nvs\n%s", b1, b2)
	}

	if rep1.SchemaVersion != 1 || rep1.Status != StatusObserved || rep1.Finding != FindingClear || rep1.Format != FormatNPMv2 || rep1.Ecosystem != EcosystemNPM {
		t.Fatalf("unexpected header: %+v", rep1)
	}
	if rep1.BaseSHA256 != "68205d9daad790ed739ed3ef5e9ce25b06e7b631e3b8c8305f5a13c1de2d1a71" {
		t.Fatalf("base_sha256 = %s", rep1.BaseSHA256)
	}
	if rep1.HeadSHA256 != "fdb8f5cb2ea4b27217b2aed47f7cb2706bde4adf72d37830ceef022eca34fd08" {
		t.Fatalf("head_sha256 = %s", rep1.HeadSHA256)
	}
	if len(rep1.Introduced) != 2 {
		t.Fatalf("introduced len = %d, want 2", len(rep1.Introduced))
	}

	// Deterministic path order: demo-child before demo-parent.
	child := rep1.Introduced[0]
	parent := rep1.Introduced[1]

	if child.Path != "node_modules/demo-child" || child.Name != "demo-child" || child.Version != "2.0.1" {
		t.Fatalf("unexpected child: %+v", child)
	}
	if child.Previous == nil || *child.Previous != "2.0.0" {
		t.Fatalf("child previous = %v, want 2.0.0", child.Previous)
	}
	if child.AgeSeconds == nil || *child.AgeSeconds != 86400 {
		t.Fatalf("child age_seconds = %v, want 86400", child.AgeSeconds)
	}
	if len(child.Fixed) != 0 || len(child.IntroducedAdvisories) != 0 || child.Finding != FindingClear {
		t.Fatalf("child should not be credited with parent fix: %+v", child)
	}

	if parent.Path != "node_modules/demo-parent" || parent.Name != "demo-parent" || parent.Version != "1.0.1" {
		t.Fatalf("unexpected parent: %+v", parent)
	}
	if parent.Previous == nil || *parent.Previous != "1.0.0" {
		t.Fatalf("parent previous = %v, want 1.0.0", parent.Previous)
	}
	if parent.AgeSeconds == nil || *parent.AgeSeconds != 172800 {
		t.Fatalf("parent age_seconds = %v, want 172800", parent.AgeSeconds)
	}
	if !reflect.DeepEqual(parent.Fixed, []string{"DEMO-001"}) || len(parent.IntroducedAdvisories) != 0 || parent.Finding != FindingClear {
		t.Fatalf("unexpected parent delta: %+v", parent)
	}
	for _, sig := range AllSignals {
		if parent.Coverage[sig] != CoverageComplete || child.Coverage[sig] != CoverageComplete {
			t.Fatalf("expected complete coverage for %s", sig)
		}
	}
}

func TestObserveNPMv3FixtureScopedNestedAndAlias(t *testing.T) {
	base := loadFixture(t, "npm-v3/before.json")
	head := loadFixture(t, "npm-v3/after.json")
	ev, err := ParseEvidence(loadFixture(t, "npm-v3/evidence.json"))
	if err != nil {
		t.Fatalf("ParseEvidence: %v", err)
	}

	rep, err := Observe(Options{
		BaseBytes:        base,
		HeadBytes:        head,
		BaseProvided:     true,
		HeadProvided:     true,
		EvaluatedAt:      "2026-01-08T12:00:00Z",
		Evidence:         &ev,
		EvidenceProvided: true,
	})
	if err != nil {
		t.Fatalf("Observe: %v", err)
	}
	if rep.Status != StatusObserved || rep.Finding != FindingClear || rep.Format != FormatNPMv3 {
		t.Fatalf("status=%s finding=%s format=%s reasons=%v", rep.Status, rep.Finding, rep.Format, rep.Reasons)
	}
	if len(rep.Introduced) != 2 {
		t.Fatalf("introduced len = %d, want 2 (unchanged nested leaf omitted)", len(rep.Introduced))
	}

	core := rep.Introduced[0]
	util := rep.Introduced[1]
	if core.Path != "node_modules/@demo/core" || core.Name != "@demo/core" || !reflect.DeepEqual(core.Fixed, []string{"GHSA-demo-core-0001"}) {
		t.Fatalf("unexpected @demo/core row: %+v", core)
	}
	if util.Path != "node_modules/util-alias" || util.Name != "demo-util" || util.Alias != "util-alias" {
		t.Fatalf("alias resolution failed: %+v", util)
	}
	// Exactly 7 days (604800 seconds).
	if util.AgeSeconds == nil || *util.AgeSeconds != 604800 {
		t.Fatalf("util age_seconds = %v, want 604800", util.AgeSeconds)
	}
}

func TestObserveComposerFixtureCompleteAndUnsupportedSocket(t *testing.T) {
	base := loadFixture(t, "composer/before.lock")
	head := loadFixture(t, "composer/after.lock")

	t.Run("all signals complete", func(t *testing.T) {
		ev, err := ParseEvidence(loadFixture(t, "composer/evidence-complete.json"))
		if err != nil {
			t.Fatalf("ParseEvidence: %v", err)
		}
		rep, err := Observe(Options{
			BaseBytes:        base,
			HeadBytes:        head,
			BaseProvided:     true,
			HeadProvided:     true,
			EvaluatedAt:      "2026-01-08T12:00:00Z",
			Evidence:         &ev,
			EvidenceProvided: true,
		})
		if err != nil {
			t.Fatalf("Observe: %v", err)
		}
		if rep.Status != StatusObserved || rep.Finding != FindingClear || rep.Format != FormatComposer || rep.Ecosystem != EcosystemComposer {
			t.Fatalf("unexpected header: status=%s finding=%s format=%s reasons=%v", rep.Status, rep.Finding, rep.Format, rep.Reasons)
		}
		if len(rep.Introduced) != 2 {
			t.Fatalf("introduced len = %d, want 2 (packages + packages-dev)", len(rep.Introduced))
		}
		devRow := rep.Introduced[0]
		prodRow := rep.Introduced[1]
		if devRow.Path != "packages-dev/example/test-kit" || !devRow.Dev || devRow.Section != "packages-dev" {
			t.Fatalf("unexpected packages-dev row: %+v", devRow)
		}
		// Must use evidence published_at (2026-01-07 -> 86400s), NEVER forged composer.lock "time" (2020-01-01).
		if devRow.AgeSeconds == nil || *devRow.AgeSeconds != 86400 {
			t.Fatalf("dev age_seconds = %v, want 86400 (must ignore untrusted composer.lock time)", devRow.AgeSeconds)
		}
		if devRow.Integrity != "shasum:dddddddddddddddddddddddddddddddddddddddd" {
			t.Fatalf("dev integrity = %q", devRow.Integrity)
		}
		if prodRow.Path != "packages/example/app-lib" || prodRow.Dev || prodRow.Section != "packages" {
			t.Fatalf("unexpected packages row: %+v", prodRow)
		}
		if !reflect.DeepEqual(prodRow.Fixed, []string{"DEMO-PHP-001"}) {
			t.Fatalf("prod fixed = %v, want [DEMO-PHP-001]", prodRow.Fixed)
		}
		if prodRow.AgeSeconds == nil || *prodRow.AgeSeconds != 172800 {
			t.Fatalf("prod age_seconds = %v, want 172800", prodRow.AgeSeconds)
		}
		if prodRow.Integrity != "shasum:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
			t.Fatalf("prod integrity = %q", prodRow.Integrity)
		}
	})

	t.Run("socket unsupported reads unmeasured never clear", func(t *testing.T) {
		ev, err := ParseEvidence(loadFixture(t, "composer/evidence-socket-unsupported.json"))
		if err != nil {
			t.Fatalf("ParseEvidence: %v", err)
		}
		rep, err := Observe(Options{
			BaseBytes:        base,
			HeadBytes:        head,
			BaseProvided:     true,
			HeadProvided:     true,
			EvaluatedAt:      "2026-01-08T12:00:00Z",
			Evidence:         &ev,
			EvidenceProvided: true,
		})
		if err != nil {
			t.Fatalf("Observe: %v", err)
		}
		if rep.Status != StatusUnmeasured {
			t.Fatalf("status = %s, want unmeasured", rep.Status)
		}
		if !containsString(rep.Reasons, "signal_unsupported:socket") {
			t.Fatalf("reasons = %v, want signal_unsupported:socket", rep.Reasons)
		}
		prodRow := rep.Introduced[1]
		if prodRow.Coverage[SignalSocket] != CoverageUnsupported {
			t.Fatalf("socket coverage = %q, want unsupported", prodRow.Coverage[SignalSocket])
		}
		if prodRow.CoverageReasons[SignalSocket] != "socket_unsupported_for_composer" {
			t.Fatalf("socket coverage reason = %q", prodRow.CoverageReasons[SignalSocket])
		}
		if prodRow.Finding != FindingUnmeasured {
			t.Fatalf("finding = %q, want unmeasured", prodRow.Finding)
		}
		// Comparable OSV+Grype still computes fixed accurately even though Socket is unsupported.
		if !reflect.DeepEqual(prodRow.Fixed, []string{"DEMO-PHP-001"}) {
			t.Fatalf("prod fixed = %v, want [DEMO-PHP-001]", prodRow.Fixed)
		}
	})
}

func TestObserveComposerSectionPromotion(t *testing.T) {
	base := []byte(`{
  "content-hash": "01",
  "packages": [],
  "packages-dev": [
    {
      "name": "example/helper",
      "version": "1.0.0",
      "dist": {
        "type": "zip",
        "url": "https://dist.invalid/example/helper-1.0.0.zip",
        "reference": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "shasum": "1111111111111111111111111111111111111111"
      },
      "type": "library"
    }
  ]
}`)
	head := []byte(`{
  "content-hash": "02",
  "packages": [
    {
      "name": "example/helper",
      "version": "1.0.0",
      "dist": {
        "type": "zip",
        "url": "https://dist.invalid/example/helper-1.0.0.zip",
        "reference": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "shasum": "1111111111111111111111111111111111111111"
      },
      "type": "library"
    }
  ],
  "packages-dev": []
}`)
	ev := makeEvidence(EcosystemComposer, base, head, "2026-01-08T12:00:00Z", "snap-1", "snap-1", []IdentityReading{
		clearReading(EcosystemComposer, "example/helper", "1.0.0", "2026-01-01T00:00:00Z"),
	})
	rep, err := Observe(Options{
		BaseBytes:        base,
		HeadBytes:        head,
		BaseProvided:     true,
		HeadProvided:     true,
		EvaluatedAt:      "2026-01-08T12:00:00Z",
		Evidence:         &ev,
		EvidenceProvided: true,
	})
	if err != nil {
		t.Fatalf("Observe: %v", err)
	}
	if rep.Status != StatusObserved || rep.Finding != FindingClear || len(rep.Introduced) != 1 || len(rep.Removed) != 0 {
		t.Fatalf("unexpected report: status=%s finding=%s intro=%d removed=%d", rep.Status, rep.Finding, len(rep.Introduced), len(rep.Removed))
	}
	row := rep.Introduced[0]
	if row.Path != "packages/example/helper" || row.PreviousPath != "packages-dev/example/helper" || row.ChangeReason != ChangeSection || row.Dev {
		t.Fatalf("unexpected promoted row: %+v", row)
	}
}

func TestObserveNPMv2ToV3MixedAndRemoved(t *testing.T) {
	base := []byte(`{
  "lockfileVersion": 2,
  "packages": {
    "": {"name": "app", "version": "1.0.0"},
    "node_modules/a": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
      "integrity": "sha512-a100"
    },
    "node_modules/old": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/old/-/old-1.0.0.tgz",
      "integrity": "sha512-old100"
    }
  }
}`)
	head := []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.0"},
    "node_modules/a": {
      "version": "1.0.1",
      "resolved": "https://registry.npmjs.org/a/-/a-1.0.1.tgz",
      "integrity": "sha512-a101"
    }
  }
}`)
	ev := makeEvidence(EcosystemNPM, base, head, "2026-01-08T12:00:00Z", "snap-1", "snap-1", []IdentityReading{
		clearReading(EcosystemNPM, "a", "1.0.0", "2025-12-01T00:00:00Z"),
		clearReading(EcosystemNPM, "a", "1.0.1", "2026-01-05T12:00:00Z"),
	})
	rep, err := Observe(Options{
		BaseBytes:        base,
		HeadBytes:        head,
		BaseProvided:     true,
		HeadProvided:     true,
		EvaluatedAt:      "2026-01-08T12:00:00Z",
		Evidence:         &ev,
		EvidenceProvided: true,
	})
	if err != nil {
		t.Fatalf("Observe: %v", err)
	}
	if rep.Status != StatusObserved || rep.Finding != FindingClear || rep.Format != FormatNPMMixed || rep.BaseFormat != FormatNPMv2 || rep.HeadFormat != FormatNPMv3 {
		t.Fatalf("unexpected mixed header: %+v", rep)
	}
	if len(rep.Introduced) != 1 || len(rep.Removed) != 1 || rep.Removed[0].Path != "node_modules/old" {
		t.Fatalf("unexpected diff: intro=%+v removed=%+v", rep.Introduced, rep.Removed)
	}
}

func TestObserveNoChangesRequiresBoundEvidenceForClear(t *testing.T) {
	lock := loadFixture(t, "npm-v2-pmt/before.json")

	repNoEv, err := Observe(Options{
		BaseBytes:    lock,
		HeadBytes:    lock,
		BaseProvided: true,
		HeadProvided: true,
		EvaluatedAt:  "2026-01-08T12:00:00Z",
	})
	if err != nil {
		t.Fatalf("Observe no evidence: %v", err)
	}
	if repNoEv.Status != StatusUnmeasured || !containsString(repNoEv.Reasons, "missing_evidence") {
		t.Fatalf("no evidence must be unmeasured, got status=%s reasons=%v", repNoEv.Status, repNoEv.Reasons)
	}

	ev := makeEvidence(EcosystemNPM, lock, lock, "2026-01-08T12:00:00Z", "snap-1", "snap-1", []IdentityReading{})
	repWithEv, err := Observe(Options{
		BaseBytes:        lock,
		HeadBytes:        lock,
		BaseProvided:     true,
		HeadProvided:     true,
		EvaluatedAt:      "2026-01-08T12:00:00Z",
		Evidence:         &ev,
		EvidenceProvided: true,
	})
	if err != nil {
		t.Fatalf("Observe with evidence: %v", err)
	}
	if repWithEv.Status != StatusObserved || repWithEv.Finding != FindingClear || len(repWithEv.Introduced) != 0 {
		t.Fatalf("identical with bound evidence should be observed/clear: status=%s finding=%s reasons=%v", repWithEv.Status, repWithEv.Finding, repWithEv.Reasons)
	}
}

// --- Shared test builders --------------------------------------------------

func strPtr(s string) *string { return &s }

func clearReading(eco, name, version, publishedAt string) IdentityReading {
	var pub *string
	if publishedAt != "" {
		pub = strPtr(publishedAt)
	}
	return IdentityReading{
		Ecosystem:   eco,
		Name:        name,
		Version:     version,
		PublishedAt: pub,
		Signals: SignalReadings{
			OSV:       AdvisorySignal{Status: CoverageComplete, Advisories: []AdvisoryHit{}},
			Grype:     AdvisorySignal{Status: CoverageComplete, Advisories: []AdvisoryHit{}},
			Socket:    SocketSignal{Status: CoverageComplete, Finding: SocketFindingClear, Reasons: []string{}},
			Blocklist: BlocklistSignal{Status: CoverageComplete, Matched: false, Reasons: []string{}},
		},
	}
}

func makeEvidence(eco string, base, head []byte, evaluatedAt, baseSnap, headSnap string, ids []IdentityReading) Evidence {
	return Evidence{
		SchemaVersion: EvidenceSchemaVersion,
		Ecosystem:     eco,
		BaseSHA256:    sha256Hex(base),
		HeadSHA256:    sha256Hex(head),
		EvaluatedAt:   evaluatedAt,
		Producer: Producer{
			Name:  "synthetic-ci-adapter",
			RunID: "run-test-1",
		},
		AdvisorySnapshot: AdvisorySnapshot{
			BaseID:     baseSnap,
			HeadID:     headSnap,
			CapturedAt: evaluatedAt,
		},
		Identities: ids,
	}
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
