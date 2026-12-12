package cidelta

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/projectlane"
)

func TestAdversarialBaseStatusAndEmptyLockfileNeverFallBack(t *testing.T) {
	head := loadFixture(t, "npm-v2-pmt/after.json")

	for _, status := range []string{BaseStatusMissing, BaseStatusFailed, BaseStatusInapplicable} {
		t.Run("base_status="+status, func(t *testing.T) {
			rep, err := Observe(Options{
				HeadBytes:    head,
				HeadProvided: true,
				BaseStatus:   status,
				EvaluatedAt:  "2026-01-08T12:00:00Z",
			})
			if err != nil {
				t.Fatalf("Observe: %v", err)
			}
			if rep.Status != StatusUnmeasured || rep.BaseStatus != status || len(rep.Introduced) != 0 {
				t.Fatalf("got status=%s base_status=%s intro=%d", rep.Status, rep.BaseStatus, len(rep.Introduced))
			}
			if !containsString(rep.Reasons, "base_"+status) {
				t.Fatalf("reasons = %v", rep.Reasons)
			}
		})
	}

	t.Run("empty base bytes", func(t *testing.T) {
		rep, err := Observe(Options{
			BaseBytes:    []byte(""),
			HeadBytes:    head,
			BaseProvided: true,
			HeadProvided: true,
			EvaluatedAt:  "2026-01-08T12:00:00Z",
		})
		if err != nil {
			t.Fatalf("Observe: %v", err)
		}
		if rep.Status != StatusUnmeasured || !containsString(rep.Reasons, "base_lockfile_empty") {
			t.Fatalf("empty base must be unmeasured: status=%s reasons=%v", rep.Status, rep.Reasons)
		}
	})
}

func TestAdversarialUnsupportedAndMalformedLockfiles(t *testing.T) {
	validV2 := loadFixture(t, "npm-v2-pmt/after.json")
	validComposer := loadFixture(t, "composer/after.lock")

	cases := []struct {
		name       string
		base       []byte
		head       []byte
		reqFormat  string
		wantReason string
		wantFormat string
	}{
		{
			name:       "npm lockfileVersion 1 unsupported",
			base:       []byte(`{"lockfileVersion":1,"dependencies":{}}`),
			head:       []byte(`{"lockfileVersion":1,"dependencies":{}}`),
			wantReason: "base_unsupported_lockfile_version",
			wantFormat: FormatNPMv1,
		},
		{
			name:       "unknown yarn text lockfile",
			base:       []byte("# yarn lockfile v1\nfoo@^1.0.0:\n  version \"1.0.0\"\n"),
			head:       validV2,
			wantReason: "base_lockfile_invalid_json",
			wantFormat: FormatUnsupported,
		},
		{
			name:       "npm vs composer mismatch",
			base:       validV2,
			head:       validComposer,
			wantReason: "incompatible_lockfile_formats",
			wantFormat: FormatUnsupported,
		},
		{
			name:       "requested format mismatch",
			base:       validV2,
			head:       validV2,
			reqFormat:  EcosystemComposer,
			wantReason: "base_format_mismatch",
			wantFormat: FormatUnsupported,
		},
		{
			name:       "duplicate JSON keys in lockfile",
			base:       validV2,
			head:       []byte(`{"lockfileVersion":2,"lockfileVersion":3,"packages":{}}`),
			wantReason: "head_lockfile_invalid_json",
			wantFormat: FormatUnsupported,
		},
		{
			name:       "merge conflict markers in lockfile",
			base:       validV2,
			head:       []byte("<<<<<<< HEAD\n{}\n=======\n{}\n>>>>>>> branch\n"),
			wantReason: "head_lockfile_conflict_markers",
			wantFormat: FormatUnsupported,
		},
		{
			name:       "case-folded field variant in npm entry",
			base:       validV2,
			head:       []byte(`{"lockfileVersion":2,"packages":{"":{"name":"x"},"node_modules/a":{"version":"1.0.0","Resolved":"https://registry.invalid/a.tgz","integrity":"sha512-x"}}}`),
			wantReason: "head_lockfile_invalid_schema",
			wantFormat: FormatNPMv2,
		},
		{
			name:       "null identity member in npm entry",
			base:       validV2,
			head:       []byte(`{"lockfileVersion":2,"packages":{"":{"name":"x"},"node_modules/a":{"version":"1.0.0","resolved":"https://registry.invalid/a.tgz","integrity":null}}}`),
			wantReason: "head_lockfile_invalid_schema",
			wantFormat: FormatNPMv2,
		},
		{
			name:       "duplicate composer package across packages and packages-dev case-insensitive",
			base:       validComposer,
			head:       []byte(`{"content-hash":"1","packages":[{"name":"example/pkg","version":"1.0.0","dist":{"type":"zip","url":"https://dist.invalid/a.zip","reference":"aaa","shasum":""}}],"packages-dev":[{"name":"Example/Pkg","version":"1.0.0","dist":{"type":"zip","url":"https://dist.invalid/a.zip","reference":"aaa","shasum":""}}]}`),
			wantReason: "head_duplicate_composer_package",
			wantFormat: FormatComposer,
		},
		{
			name:       "composer missing packages-dev section",
			base:       validComposer,
			head:       []byte(`{"content-hash":"1","packages":[]}`),
			wantReason: "head_composer_missing_packages_sections",
			wantFormat: FormatComposer,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := Observe(Options{
				BaseBytes:    tc.base,
				HeadBytes:    tc.head,
				BaseProvided: true,
				HeadProvided: true,
				Format:       tc.reqFormat,
				EvaluatedAt:  "2026-01-08T12:00:00Z",
			})
			if err != nil {
				t.Fatalf("Observe: %v", err)
			}
			if rep.Status != StatusUnmeasured {
				t.Fatalf("status = %s, want unmeasured", rep.Status)
			}
			if tc.wantFormat != "" && rep.Format != tc.wantFormat {
				t.Fatalf("format = %s, want %s", rep.Format, tc.wantFormat)
			}
			if !containsString(rep.Reasons, tc.wantReason) {
				t.Fatalf("reasons = %v, want %q", rep.Reasons, tc.wantReason)
			}
		})
	}
}

func TestAdversarialEvidenceStrictParsing(t *testing.T) {
	validJSON := loadFixture(t, "npm-v2-pmt/evidence.json")
	if _, err := ParseEvidence(validJSON); err != nil {
		t.Fatalf("baseline valid fixture failed: %v", err)
	}

	mutate := func(t *testing.T, fn func(map[string]any)) []byte {
		t.Helper()
		var doc map[string]any
		if err := json.Unmarshal(validJSON, &doc); err != nil {
			t.Fatal(err)
		}
		fn(doc)
		out, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	cases := []struct {
		name string
		raw  []byte
	}{
		{
			name: "smuggled precomputed fixed claim on identity",
			raw: mutate(t, func(doc map[string]any) {
				ids := doc["identities"].([]any)
				ids[0].(map[string]any)["fixed"] = []string{"DEMO-001"}
			}),
		},
		{
			name: "unknown top-level field",
			raw: mutate(t, func(doc map[string]any) {
				doc["fixed"] = []string{"DEMO-001"}
			}),
		},
		{
			name: "duplicate case-folded key",
			raw:  []byte(`{"schema_version":1,"Schema_Version":1}`),
		},
		{
			name: "trailing JSON document",
			raw:  append(append([]byte(nil), validJSON...), []byte("\n{}")...),
		},
		{
			name: "unsupported schema_version",
			raw: mutate(t, func(doc map[string]any) {
				doc["schema_version"] = 2
			}),
		},
		{
			name: "MAL advisory claiming malware=false",
			raw: mutate(t, func(doc map[string]any) {
				ids := doc["identities"].([]any)
				osv := ids[0].(map[string]any)["signals"].(map[string]any)["osv"].(map[string]any)
				osv["advisories"] = []any{
					map[string]any{"id": "MAL-2026-0001", "aliases": []any{}, "severity": "critical", "malware": false},
				}
			}),
		},
		{
			name: "complete signal carrying non-empty reason",
			raw: mutate(t, func(doc map[string]any) {
				ids := doc["identities"].([]any)
				osv := ids[0].(map[string]any)["signals"].(map[string]any)["osv"].(map[string]any)
				osv["reason"] = "unexpected"
			}),
		},
		{
			name: "skipped signal missing reason",
			raw: mutate(t, func(doc map[string]any) {
				ids := doc["identities"].([]any)
				osv := ids[0].(map[string]any)["signals"].(map[string]any)["osv"].(map[string]any)
				osv["status"] = "skipped"
				osv["reason"] = ""
			}),
		},
		{
			name: "socket clear when skipped",
			raw: mutate(t, func(doc map[string]any) {
				ids := doc["identities"].([]any)
				sock := ids[0].(map[string]any)["signals"].(map[string]any)["socket"].(map[string]any)
				sock["status"] = "skipped"
				sock["reason"] = "skipped_in_ci"
				sock["finding"] = "clear"
			}),
		},
		{
			name: "duplicate identity in evidence",
			raw: mutate(t, func(doc map[string]any) {
				ids := doc["identities"].([]any)
				doc["identities"] = append(ids, ids[0])
			}),
		},
		{
			name: "secret token in producer run_id rejected without echoing secret",
			raw: mutate(t, func(doc map[string]any) {
				doc["producer"].(map[string]any)["run_id"] = "ghp_SuperSecretTokenValue123456"
			}),
		},
		{
			name: "authorization header secret in signal reason rejected without echoing secret",
			raw: mutate(t, func(doc map[string]any) {
				ids := doc["identities"].([]any)
				sock := ids[0].(map[string]any)["signals"].(map[string]any)["socket"].(map[string]any)
				sock["status"] = "missing"
				sock["finding"] = "none"
				sock["reason"] = "Authorization: Bearer TopSecretBearerToken999"
			}),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseEvidence(tc.raw)
			if err == nil {
				t.Fatalf("expected ParseEvidence to reject %s", tc.name)
			}
			if strings.Contains(err.Error(), "SuperSecret") || strings.Contains(err.Error(), "TopSecret") {
				t.Fatalf("error leaked secret: %v", err)
			}
		})
	}
}

func TestAdversarialEvidenceBindingMismatches(t *testing.T) {
	base := loadFixture(t, "npm-v2-pmt/before.json")
	head := loadFixture(t, "npm-v2-pmt/after.json")
	validEv, err := ParseEvidence(loadFixture(t, "npm-v2-pmt/evidence.json"))
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name       string
		mutate     func(*Evidence)
		wantReason string
		wantEvStat string
	}{
		{
			name: "base_sha256 mismatch",
			mutate: func(e *Evidence) {
				e.BaseSHA256 = strings.Repeat("0", 64)
			},
			wantReason: "evidence_base_sha256_mismatch",
			wantEvStat: EvidenceStatusUnbound,
		},
		{
			name: "head_sha256 mismatch",
			mutate: func(e *Evidence) {
				e.HeadSHA256 = strings.Repeat("f", 64)
			},
			wantReason: "evidence_head_sha256_mismatch",
			wantEvStat: EvidenceStatusUnbound,
		},
		{
			name: "evaluated_at mismatch",
			mutate: func(e *Evidence) {
				e.EvaluatedAt = "2026-01-08T12:00:01Z"
			},
			wantReason: "evidence_evaluated_at_mismatch",
			wantEvStat: EvidenceStatusUnbound,
		},
		{
			name: "ecosystem mismatch",
			mutate: func(e *Evidence) {
				e.Ecosystem = EcosystemComposer
				for i := range e.Identities {
					e.Identities[i].Ecosystem = EcosystemComposer
				}
			},
			wantReason: "evidence_ecosystem_mismatch",
			wantEvStat: EvidenceStatusUnbound,
		},
		{
			name: "snapshot captured_at after evaluated_at",
			mutate: func(e *Evidence) {
				e.AdvisorySnapshot.CapturedAt = "2026-01-08T12:05:00Z"
			},
			wantReason: "advisory_snapshot_captured_after_evaluated_at",
			wantEvStat: EvidenceStatusUnbound,
		},
		{
			name: "foreign identity not in base or head",
			mutate: func(e *Evidence) {
				e.Identities = append(e.Identities, clearReading(EcosystemNPM, "phantom-pkg", "9.9.9", "2026-01-01T00:00:00Z"))
			},
			wantReason: "evidence_foreign_identity",
			wantEvStat: EvidenceStatusUnbound,
		},
		{
			name: "advisory snapshot mismatch base_id != head_id",
			mutate: func(e *Evidence) {
				e.AdvisorySnapshot.BaseID = "snap-2026-01-01"
				e.AdvisorySnapshot.HeadID = "snap-2026-01-08"
			},
			wantReason: "advisory_snapshot_mismatch",
			wantEvStat: EvidenceStatusBound,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			evCopy := validEv
			evCopy.Identities = append([]IdentityReading(nil), validEv.Identities...)
			tc.mutate(&evCopy)

			rep, err := Observe(Options{
				BaseBytes:        base,
				HeadBytes:        head,
				BaseProvided:     true,
				HeadProvided:     true,
				EvaluatedAt:      "2026-01-08T12:00:00Z",
				Evidence:         &evCopy,
				EvidenceProvided: true,
			})
			if err != nil {
				t.Fatalf("Observe: %v", err)
			}
			if rep.Status != StatusUnmeasured {
				t.Fatalf("status = %s, want unmeasured", rep.Status)
			}
			if rep.Evidence.Status != tc.wantEvStat {
				t.Fatalf("evidence.status = %s, want %s", rep.Evidence.Status, tc.wantEvStat)
			}
			if !containsString(rep.Reasons, tc.wantReason) {
				t.Fatalf("reasons = %v, want %q", rep.Reasons, tc.wantReason)
			}
			for _, row := range rep.Introduced {
				if len(row.Fixed) != 0 {
					t.Fatalf("unbound/non-comparable evidence must never claim fixes: %+v", row)
				}
				if row.Finding == FindingClear {
					t.Fatalf("row must never be clear under %s: %+v", tc.name, row)
				}
			}
		})
	}
}

func TestAdversarialAdvisoryAliasesNotCountedAsFixedOrIntroduced(t *testing.T) {
	base := loadFixture(t, "npm-v2-pmt/before.json")
	head := loadFixture(t, "npm-v2-pmt/after.json")

	cases := []struct {
		name     string
		oldHits  []AdvisoryHit
		newHits  []AdvisoryHit
		wantRem  []string
		wantFix  []string
		wantIntr []string
	}{
		{
			name: "direct alias rename GHSA to CVE",
			oldHits: []AdvisoryHit{
				{ID: "GHSA-demo-1111-2222", Aliases: []string{"CVE-2026-1111"}, Severity: projectlane.SeverityHigh},
			},
			newHits: []AdvisoryHit{
				{ID: "CVE-2026-1111", Aliases: []string{}, Severity: projectlane.SeverityHigh},
			},
			wantRem:  []string{"CVE-2026-1111"},
			wantFix:  []string{},
			wantIntr: []string{},
		},
		{
			name: "transitive alias chain OSV <-> GHSA <-> CVE",
			oldHits: []AdvisoryHit{
				{ID: "OSV-2026-100", Aliases: []string{"GHSA-link-0001"}, Severity: projectlane.SeverityHigh},
			},
			newHits: []AdvisoryHit{
				{ID: "CVE-2026-9000", Aliases: []string{"GHSA-link-0001"}, Severity: projectlane.SeverityHigh},
			},
			wantRem:  []string{"CVE-2026-9000"},
			wantFix:  []string{},
			wantIntr: []string{},
		},
		{
			name: "case-variant alias",
			oldHits: []AdvisoryHit{
				{ID: "ghsa-case-0001", Aliases: []string{}, Severity: projectlane.SeverityHigh},
			},
			newHits: []AdvisoryHit{
				{ID: "GHSA-CASE-0001", Aliases: []string{}, Severity: projectlane.SeverityHigh},
			},
			wantRem:  []string{"GHSA-CASE-0001"},
			wantFix:  []string{},
			wantIntr: []string{},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pOld := clearReading(EcosystemNPM, "demo-parent", "1.0.0", "2025-12-01T00:00:00Z")
			pOld.Signals.OSV.Advisories = tc.oldHits
			pNew := clearReading(EcosystemNPM, "demo-parent", "1.0.1", "2026-01-06T12:00:00Z")
			pNew.Signals.OSV.Advisories = tc.newHits

			ev := makeEvidence(EcosystemNPM, base, head, "2026-01-08T12:00:00Z", "snap-1", "snap-1", []IdentityReading{
				pOld,
				pNew,
				clearReading(EcosystemNPM, "demo-child", "2.0.0", "2025-12-01T00:00:00Z"),
				clearReading(EcosystemNPM, "demo-child", "2.0.1", "2026-01-07T12:00:00Z"),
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
			parent := rep.Introduced[1]
			if !reflect.DeepEqual(parent.Fixed, tc.wantFix) ||
				!reflect.DeepEqual(parent.IntroducedAdvisories, tc.wantIntr) ||
				!reflect.DeepEqual(parent.RemainingAdvisories, tc.wantRem) {
				t.Fatalf("fixed=%v intro=%v rem=%v", parent.Fixed, parent.IntroducedAdvisories, parent.RemainingAdvisories)
			}
			if parent.Finding != FindingAdverse || rep.Status != StatusObserved || rep.Finding != FindingAdverse {
				t.Fatalf("expected observed/adverse, got row=%s report=%s/%s", parent.Finding, rep.Status, rep.Finding)
			}
		})
	}
}

func TestAdversarialIncompleteBaselineOrCandidateNeverClaimsFix(t *testing.T) {
	base := loadFixture(t, "npm-v2-pmt/before.json")
	head := loadFixture(t, "npm-v2-pmt/after.json")

	t.Run("incomplete baseline grype skipped", func(t *testing.T) {
		pOld := clearReading(EcosystemNPM, "demo-parent", "1.0.0", "2025-12-01T00:00:00Z")
		pOld.Signals.OSV.Advisories = []AdvisoryHit{{ID: "DEMO-001", Aliases: []string{}, Severity: projectlane.SeverityHigh}}
		pOld.Signals.Grype = AdvisorySignal{Status: CoverageSkipped, Reason: "grype_skipped_on_base", Advisories: []AdvisoryHit{}}

		ev := makeEvidence(EcosystemNPM, base, head, "2026-01-08T12:00:00Z", "snap-1", "snap-1", []IdentityReading{
			pOld,
			clearReading(EcosystemNPM, "demo-parent", "1.0.1", "2026-01-06T12:00:00Z"),
			clearReading(EcosystemNPM, "demo-child", "2.0.0", "2025-12-01T00:00:00Z"),
			clearReading(EcosystemNPM, "demo-child", "2.0.1", "2026-01-07T12:00:00Z"),
		})
		rep, err := Observe(Options{
			BaseBytes: base, HeadBytes: head, BaseProvided: true, HeadProvided: true,
			EvaluatedAt: "2026-01-08T12:00:00Z", Evidence: &ev, EvidenceProvided: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		parent := rep.Introduced[1]
		if len(parent.Fixed) != 0 || parent.Coverage[SignalGrype] != CoverageSkipped || rep.Status != StatusUnmeasured {
			t.Fatalf("unexpected result: status=%s fixed=%v cov=%v", rep.Status, parent.Fixed, parent.Coverage)
		}
	})

	t.Run("incomplete candidate grype missing", func(t *testing.T) {
		pOld := clearReading(EcosystemNPM, "demo-parent", "1.0.0", "2025-12-01T00:00:00Z")
		pOld.Signals.Grype.Advisories = []AdvisoryHit{{ID: "DEMO-001", Aliases: []string{}, Severity: projectlane.SeverityHigh}}
		pNew := clearReading(EcosystemNPM, "demo-parent", "1.0.1", "2026-01-06T12:00:00Z")
		pNew.Signals.Grype = AdvisorySignal{Status: CoverageMissing, Reason: "grype_timed_out", Advisories: []AdvisoryHit{}}

		ev := makeEvidence(EcosystemNPM, base, head, "2026-01-08T12:00:00Z", "snap-1", "snap-1", []IdentityReading{
			pOld, pNew,
			clearReading(EcosystemNPM, "demo-child", "2.0.0", "2025-12-01T00:00:00Z"),
			clearReading(EcosystemNPM, "demo-child", "2.0.1", "2026-01-07T12:00:00Z"),
		})
		rep, err := Observe(Options{
			BaseBytes: base, HeadBytes: head, BaseProvided: true, HeadProvided: true,
			EvaluatedAt: "2026-01-08T12:00:00Z", Evidence: &ev, EvidenceProvided: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		parent := rep.Introduced[1]
		if len(parent.Fixed) != 0 || parent.Coverage[SignalGrype] != CoverageMissing || rep.Status != StatusUnmeasured {
			t.Fatalf("unexpected result: status=%s fixed=%v cov=%v", rep.Status, parent.Fixed, parent.Coverage)
		}
	})

	t.Run("fixed in OSV but still reported by Grype", func(t *testing.T) {
		pOld := clearReading(EcosystemNPM, "demo-parent", "1.0.0", "2025-12-01T00:00:00Z")
		pOld.Signals.OSV.Advisories = []AdvisoryHit{{ID: "DEMO-001", Aliases: []string{}, Severity: projectlane.SeverityHigh}}
		pNew := clearReading(EcosystemNPM, "demo-parent", "1.0.1", "2026-01-06T12:00:00Z")
		pNew.Signals.Grype.Advisories = []AdvisoryHit{{ID: "DEMO-001", Aliases: []string{}, Severity: projectlane.SeverityHigh}}

		ev := makeEvidence(EcosystemNPM, base, head, "2026-01-08T12:00:00Z", "snap-1", "snap-1", []IdentityReading{
			pOld, pNew,
			clearReading(EcosystemNPM, "demo-child", "2.0.0", "2025-12-01T00:00:00Z"),
			clearReading(EcosystemNPM, "demo-child", "2.0.1", "2026-01-07T12:00:00Z"),
		})
		rep, err := Observe(Options{
			BaseBytes: base, HeadBytes: head, BaseProvided: true, HeadProvided: true,
			EvaluatedAt: "2026-01-08T12:00:00Z", Evidence: &ev, EvidenceProvided: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		parent := rep.Introduced[1]
		if len(parent.Fixed) != 0 || !reflect.DeepEqual(parent.RemainingAdvisories, []string{"DEMO-001"}) || parent.Finding != FindingAdverse {
			t.Fatalf("unexpected result: %+v", parent)
		}
	})
}

func TestAdversarialOtherAffectedOccurrencesPreventFixClaim(t *testing.T) {
	t.Run("nested occurrence of same package still vulnerable", func(t *testing.T) {
		base := []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app"},
    "node_modules/demo-lib": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/demo-lib/-/demo-lib-1.0.0.tgz",
      "integrity": "sha512-lib100"
    },
    "node_modules/holder/node_modules/demo-lib": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/demo-lib/-/demo-lib-1.0.0.tgz",
      "integrity": "sha512-lib100"
    }
  }
}`)
		head := []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app"},
    "node_modules/demo-lib": {
      "version": "1.0.1",
      "resolved": "https://registry.npmjs.org/demo-lib/-/demo-lib-1.0.1.tgz",
      "integrity": "sha512-lib101"
    },
    "node_modules/holder/node_modules/demo-lib": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/demo-lib/-/demo-lib-1.0.0.tgz",
      "integrity": "sha512-lib100"
    }
  }
}`)
		oldR := clearReading(EcosystemNPM, "demo-lib", "1.0.0", "2025-12-01T00:00:00Z")
		oldR.Signals.OSV.Advisories = []AdvisoryHit{{ID: "DEMO-001", Aliases: []string{}, Severity: projectlane.SeverityHigh}}
		ev := makeEvidence(EcosystemNPM, base, head, "2026-01-08T12:00:00Z", "snap-1", "snap-1", []IdentityReading{
			oldR,
			clearReading(EcosystemNPM, "demo-lib", "1.0.1", "2026-01-06T12:00:00Z"),
		})

		rep, err := Observe(Options{
			BaseBytes: base, HeadBytes: head, BaseProvided: true, HeadProvided: true,
			EvaluatedAt: "2026-01-08T12:00:00Z", Evidence: &ev, EvidenceProvided: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Introduced) != 1 {
			t.Fatalf("intro len = %d", len(rep.Introduced))
		}
		row := rep.Introduced[0]
		if len(row.Fixed) != 0 || !containsString(row.FindingReasons, "other_occurrence_still_affected") {
			t.Fatalf("must not claim fix while nested copy stays vulnerable: %+v", row)
		}
	})

	t.Run("npm alias occurrence of same package still vulnerable", func(t *testing.T) {
		base := []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app"},
    "node_modules/demo-lib": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/demo-lib/-/demo-lib-1.0.0.tgz",
      "integrity": "sha512-lib100"
    },
    "node_modules/demo-lib-legacy": {
      "name": "demo-lib",
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/demo-lib/-/demo-lib-1.0.0.tgz",
      "integrity": "sha512-lib100"
    }
  }
}`)
		head := []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app"},
    "node_modules/demo-lib": {
      "version": "1.0.1",
      "resolved": "https://registry.npmjs.org/demo-lib/-/demo-lib-1.0.1.tgz",
      "integrity": "sha512-lib101"
    },
    "node_modules/demo-lib-legacy": {
      "name": "demo-lib",
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/demo-lib/-/demo-lib-1.0.0.tgz",
      "integrity": "sha512-lib100"
    }
  }
}`)
		oldR := clearReading(EcosystemNPM, "demo-lib", "1.0.0", "2025-12-01T00:00:00Z")
		oldR.Signals.OSV.Advisories = []AdvisoryHit{{ID: "DEMO-001", Aliases: []string{}, Severity: projectlane.SeverityHigh}}
		ev := makeEvidence(EcosystemNPM, base, head, "2026-01-08T12:00:00Z", "snap-1", "snap-1", []IdentityReading{
			oldR,
			clearReading(EcosystemNPM, "demo-lib", "1.0.1", "2026-01-06T12:00:00Z"),
		})
		rep, err := Observe(Options{
			BaseBytes: base, HeadBytes: head, BaseProvided: true, HeadProvided: true,
			EvaluatedAt: "2026-01-08T12:00:00Z", Evidence: &ev, EvidenceProvided: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Introduced[0].Fixed) != 0 {
			t.Fatalf("alias copy still affected, must not claim fix: %+v", rep.Introduced[0])
		}
	})

	t.Run("other occurrence of same package missing from evidence", func(t *testing.T) {
		base := []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app"},
    "node_modules/demo-lib": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/demo-lib/-/demo-lib-1.0.0.tgz",
      "integrity": "sha512-lib100"
    },
    "node_modules/holder/node_modules/demo-lib": {
      "version": "1.0.2",
      "resolved": "https://registry.npmjs.org/demo-lib/-/demo-lib-1.0.2.tgz",
      "integrity": "sha512-lib102"
    }
  }
}`)
		head := []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app"},
    "node_modules/demo-lib": {
      "version": "1.0.1",
      "resolved": "https://registry.npmjs.org/demo-lib/-/demo-lib-1.0.1.tgz",
      "integrity": "sha512-lib101"
    },
    "node_modules/holder/node_modules/demo-lib": {
      "version": "1.0.2",
      "resolved": "https://registry.npmjs.org/demo-lib/-/demo-lib-1.0.2.tgz",
      "integrity": "sha512-lib102"
    }
  }
}`)
		oldR := clearReading(EcosystemNPM, "demo-lib", "1.0.0", "2025-12-01T00:00:00Z")
		oldR.Signals.OSV.Advisories = []AdvisoryHit{{ID: "DEMO-001", Aliases: []string{}, Severity: projectlane.SeverityHigh}}
		ev := makeEvidence(EcosystemNPM, base, head, "2026-01-08T12:00:00Z", "snap-1", "snap-1", []IdentityReading{
			oldR,
			clearReading(EcosystemNPM, "demo-lib", "1.0.1", "2026-01-06T12:00:00Z"),
		})
		rep, err := Observe(Options{
			BaseBytes: base, HeadBytes: head, BaseProvided: true, HeadProvided: true,
			EvaluatedAt: "2026-01-08T12:00:00Z", Evidence: &ev, EvidenceProvided: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		row := rep.Introduced[0]
		if len(row.Fixed) != 0 || row.Coverage[SignalOSV] != CoverageMissing || rep.Status != StatusUnmeasured {
			t.Fatalf("unmeasured sibling occurrence must block fix and read unmeasured: status=%s row=%+v", rep.Status, row)
		}
	})

	t.Run("package replaced at same path via alias gets no fix credit", func(t *testing.T) {
		base := []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app"},
    "node_modules/slot": {
      "name": "old-pkg",
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/old-pkg/-/old-pkg-1.0.0.tgz",
      "integrity": "sha512-old100"
    }
  }
}`)
		head := []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app"},
    "node_modules/slot": {
      "name": "new-pkg",
      "version": "2.0.0",
      "resolved": "https://registry.npmjs.org/new-pkg/-/new-pkg-2.0.0.tgz",
      "integrity": "sha512-new200"
    }
  }
}`)
		oldR := clearReading(EcosystemNPM, "old-pkg", "1.0.0", "2025-12-01T00:00:00Z")
		oldR.Signals.OSV.Advisories = []AdvisoryHit{{ID: "DEMO-001", Aliases: []string{}, Severity: projectlane.SeverityHigh}}
		ev := makeEvidence(EcosystemNPM, base, head, "2026-01-08T12:00:00Z", "snap-1", "snap-1", []IdentityReading{
			oldR,
			clearReading(EcosystemNPM, "new-pkg", "2.0.0", "2026-01-06T12:00:00Z"),
		})
		rep, err := Observe(Options{
			BaseBytes: base, HeadBytes: head, BaseProvided: true, HeadProvided: true,
			EvaluatedAt: "2026-01-08T12:00:00Z", Evidence: &ev, EvidenceProvided: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		row := rep.Introduced[0]
		if row.ChangeReason != ChangePackageReplaced || row.PreviousName != "old-pkg" || len(row.Fixed) != 0 {
			t.Fatalf("package swap must not credit fix: %+v", row)
		}
	})
}

func TestAdversarialSameVersionSourceAndIntegrityChanges(t *testing.T) {
	base := []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app"},
    "node_modules/demo-a": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/demo-a/-/demo-a-1.0.0.tgz",
      "integrity": "sha512-original-hash"
    },
    "node_modules/demo-b": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/demo-b/-/demo-b-1.0.0.tgz",
      "integrity": "sha512-same-hash"
    }
  }
}`)
	head := []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app"},
    "node_modules/demo-a": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/demo-a/-/demo-a-1.0.0.tgz",
      "integrity": "sha512-mutated-hash"
    },
    "node_modules/demo-b": {
      "version": "1.0.0",
      "resolved": "https://mirror.invalid/demo-b/-/demo-b-1.0.0.tgz",
      "integrity": "sha512-same-hash"
    }
  }
}`)
	ev := makeEvidence(EcosystemNPM, base, head, "2026-01-08T12:00:00Z", "snap-1", "snap-1", []IdentityReading{
		clearReading(EcosystemNPM, "demo-a", "1.0.0", "2025-12-01T00:00:00Z"),
		clearReading(EcosystemNPM, "demo-b", "1.0.0", "2025-12-01T00:00:00Z"),
	})
	rep, err := Observe(Options{
		BaseBytes: base, HeadBytes: head, BaseProvided: true, HeadProvided: true,
		EvaluatedAt: "2026-01-08T12:00:00Z", Evidence: &ev, EvidenceProvided: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Status != StatusObserved || rep.Finding != FindingAdverse || len(rep.Introduced) != 2 {
		t.Fatalf("expected observed/adverse with 2 rows: status=%s finding=%s len=%d", rep.Status, rep.Finding, len(rep.Introduced))
	}
	if rep.Introduced[0].ChangeReason != ChangeIntegrity || rep.Introduced[0].Finding != FindingAdverse || len(rep.Introduced[0].Fixed) != 0 {
		t.Fatalf("demo-a integrity mutation: %+v", rep.Introduced[0])
	}
	if rep.Introduced[1].ChangeReason != ChangeSource || rep.Introduced[1].Finding != FindingAdverse || len(rep.Introduced[1].Fixed) != 0 {
		t.Fatalf("demo-b source mutation: %+v", rep.Introduced[1])
	}
}

func TestAdversarialUnsafeSourceURLsNeverEchoed(t *testing.T) {
	base := []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app"}
  }
}`)

	unsafeURLs := []struct {
		name   string
		url    string
		secret string
	}{
		{name: "userinfo credentials", url: "https://ciuser:SuperSecretPass99@registry.invalid/demo-1.0.0.tgz", secret: "SuperSecretPass99"},
		{name: "query token", url: "https://registry.invalid/demo-1.0.0.tgz?token=QuerySecretToken99", secret: "QuerySecretToken99"},
		{name: "fragment secret", url: "https://registry.invalid/demo-1.0.0.tgz#FragSecretToken99", secret: "FragSecretToken99"},
		{name: "plaintext http", url: "http://registry.invalid/demo-1.0.0.tgz", secret: "http://registry.invalid"},
		{name: "git ssh scheme", url: "git+ssh://git@private.invalid/org/secret-repo.git", secret: "secret-repo.git"},
		{name: "file path", url: "file:../private-local-secret", secret: "private-local-secret"},
		{name: "inline github pat in path", url: "https://registry.invalid/ghp_InlineSecretToken999/demo-1.0.0.tgz", secret: "ghp_InlineSecretToken999"},
		{name: "inline token setting in path", url: "https://registry.invalid/token=InlineKeySecret99/demo-1.0.0.tgz", secret: "InlineKeySecret99"},
	}

	for _, tc := range unsafeURLs {
		t.Run(tc.name, func(t *testing.T) {
			head := []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app"},
    "node_modules/demo": {
      "version": "1.0.0",
      "resolved": ` + mustJSON(t, tc.url) + `,
      "integrity": "sha512-abc"
    }
  }
}`)
			ev := makeEvidence(EcosystemNPM, base, head, "2026-01-08T12:00:00Z", "snap-1", "snap-1", []IdentityReading{
				clearReading(EcosystemNPM, "demo", "1.0.0", "2026-01-01T00:00:00Z"),
			})
			rep, err := Observe(Options{
				BaseBytes: base, HeadBytes: head, BaseProvided: true, HeadProvided: true,
				EvaluatedAt: "2026-01-08T12:00:00Z", Evidence: &ev, EvidenceProvided: true,
			})
			if err != nil {
				t.Fatalf("Observe: %v", err)
			}
			out, err := json.Marshal(rep)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(out), tc.secret) {
				t.Fatalf("unsafe URL or secret %q leaked into report: %s", tc.secret, out)
			}
			if rep.Status != StatusUnmeasured || rep.Introduced[0].Source != "" || rep.Introduced[0].SourceStatus != SourceUnsafe {
				t.Fatalf("expected unmeasured with empty unsafe source: status=%s row=%+v", rep.Status, rep.Introduced[0])
			}
		})
	}
}

func TestAdversarialSignalDistinctionAndAdverseWithGap(t *testing.T) {
	base := loadFixture(t, "npm-v2-pmt/before.json")
	head := loadFixture(t, "npm-v2-pmt/after.json")

	pNew := clearReading(EcosystemNPM, "demo-parent", "1.0.1", "2026-01-06T12:00:00Z")
	pNew.Signals.OSV.Advisories = []AdvisoryHit{
		{ID: "MAL-2026-0099", Aliases: []string{}, Severity: projectlane.SeverityCritical, Malware: true},
	}
	pNew.Signals.Socket = SocketSignal{Status: CoverageSkipped, Reason: "socket_skipped_policy", Finding: SocketFindingNone, Reasons: []string{}}
	pNew.Signals.Grype = AdvisorySignal{Status: CoverageUnsupported, Reason: "grype_unsupported_here", Advisories: []AdvisoryHit{}}
	pNew.Signals.Blocklist = BlocklistSignal{Status: CoverageComplete, Matched: true, Reasons: []string{"operator_blocklist"}}

	cNew := clearReading(EcosystemNPM, "demo-child", "2.0.1", "") // null published_at
	cNew.Signals.Socket = SocketSignal{Status: CoverageComplete, Finding: SocketFindingAdverse, Reasons: []string{"low_supply_chain_score"}}

	ev := makeEvidence(EcosystemNPM, base, head, "2026-01-08T12:00:00Z", "snap-1", "snap-1", []IdentityReading{
		clearReading(EcosystemNPM, "demo-parent", "1.0.0", "2025-12-01T00:00:00Z"),
		pNew,
		clearReading(EcosystemNPM, "demo-child", "2.0.0", "2025-12-01T00:00:00Z"),
		cNew,
	})
	rep, err := Observe(Options{
		BaseBytes: base, HeadBytes: head, BaseProvided: true, HeadProvided: true,
		EvaluatedAt: "2026-01-08T12:00:00Z", Evidence: &ev, EvidenceProvided: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Top-level must be unmeasured because of gaps, while every adverse finding remains preserved.
	if rep.Status != StatusUnmeasured {
		t.Fatalf("status = %s, want unmeasured", rep.Status)
	}
	child := rep.Introduced[0]
	parent := rep.Introduced[1]
	if parent.Finding != FindingAdverse || !containsString(parent.FindingReasons, "malware_advisory") || !containsString(parent.FindingReasons, "blocklist_matched") {
		t.Fatalf("parent adverse findings lost: %+v", parent)
	}
	if parent.Coverage[SignalOSV] != CoverageComplete ||
		parent.Coverage[SignalSocket] != CoverageSkipped ||
		parent.Coverage[SignalGrype] != CoverageUnsupported ||
		parent.Coverage[SignalBlocklist] != CoverageComplete {
		t.Fatalf("coverage states not distinctly preserved: %+v", parent.Coverage)
	}
	if child.PublishedAt != nil || child.AgeSeconds != nil || child.Finding != FindingAdverse || !containsString(child.FindingReasons, "missing_published_at") || !containsString(child.FindingReasons, "socket_adverse") {
		t.Fatalf("child missing published_at + socket adverse: %+v", child)
	}
}

func TestAdversarialUnsupportedEntryLayoutsAndFuturePublishedAt(t *testing.T) {
	base := []byte(`{"lockfileVersion":3,"packages":{"":{"name":"app"}}}`)
	head := []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app"},
    "node_modules/linked": {"link": true, "resolved": "packages/local-ws"},
    "packages/local-ws": {"name": "local-ws", "version": "1.0.0"},
    "node_modules/bundled": {"version": "1.0.0", "inBundle": true},
    "node_modules/shrunk": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/shrunk/-/shrunk-1.0.0.tgz",
      "integrity": "sha512-shrunk",
      "hasShrinkwrap": true
    },
    "node_modules/future": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/future/-/future-1.0.0.tgz",
      "integrity": "sha512-future"
    }
  }
}`)
	ev := makeEvidence(EcosystemNPM, base, head, "2026-01-08T12:00:00Z", "snap-1", "snap-1", []IdentityReading{
		clearReading(EcosystemNPM, "bundled", "1.0.0", "2026-01-01T00:00:00Z"),
		clearReading(EcosystemNPM, "shrunk", "1.0.0", "2026-01-01T00:00:00Z"),
		clearReading(EcosystemNPM, "future", "1.0.0", "2026-01-09T00:00:00Z"),
	})
	rep, err := Observe(Options{
		BaseBytes: base, HeadBytes: head, BaseProvided: true, HeadProvided: true,
		EvaluatedAt: "2026-01-08T12:00:00Z", Evidence: &ev, EvidenceProvided: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Status != StatusUnmeasured {
		t.Fatalf("status = %s, want unmeasured", rep.Status)
	}
	for _, want := range []string{
		"unsupported_workspace_local_change",
		"unsupported_link_entry",
		"unsupported_bundled_entry",
		"unsupported_shrinkwrap_entry",
		"published_at_after_evaluated_at",
	} {
		if !containsString(rep.Reasons, want) {
			t.Fatalf("reasons = %v, missing %q", rep.Reasons, want)
		}
	}
}

func TestAdversarialComposerMetapackageAndPathRepo(t *testing.T) {
	base := []byte(`{"content-hash":"1","packages":[],"packages-dev":[]}`)
	head := []byte(`{
  "content-hash": "2",
  "packages": [
    {"name": "example/meta", "version": "1.0.0", "type": "metapackage"},
    {
      "name": "example/local",
      "version": "1.0.0",
      "type": "library",
      "dist": {"type": "path", "url": "../secret-local-path", "reference": "abc", "shasum": ""}
    }
  ],
  "packages-dev": []
}`)
	rep, err := Observe(Options{
		BaseBytes: base, HeadBytes: head, BaseProvided: true, HeadProvided: true,
		EvaluatedAt: "2026-01-08T12:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(rep)
	if strings.Contains(string(out), "secret-local-path") {
		t.Fatalf("path repo URL leaked: %s", out)
	}
	if rep.Status != StatusUnmeasured ||
		!containsString(rep.Reasons, "unsupported_composer_metapackage") ||
		!containsString(rep.Reasons, "unsupported_composer_path_source") {
		t.Fatalf("status=%s reasons=%v", rep.Status, rep.Reasons)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestStructuralSupportBeforeFiltering(t *testing.T) {
	const instant = "2026-01-08T12:00:00Z"
	observe := func(t *testing.T, base, head []byte, fixture string, flagsOnly bool) Report {
		t.Helper()
		ev, err := ParseEvidence(loadFixture(t, fixture))
		if err != nil {
			t.Fatal(err)
		}
		if flagsOnly {
			// No version bump in this pair. Drop the two candidate-only readings.
			var retained []IdentityReading
			for _, r := range ev.Identities {
				if r.Version == "1.0.0" || r.Version == "2.0.0" {
					retained = append(retained, r)
				}
			}
			ev.Identities = retained
		}
		ev.BaseSHA256, ev.HeadSHA256 = sha256Hex(base), sha256Hex(head)
		rep, err := Observe(Options{BaseBytes: base, HeadBytes: head, BaseProvided: true, HeadProvided: true,
			EvaluatedAt: instant, Evidence: &ev, EvidenceProvided: true})
		if err != nil {
			t.Fatal(err)
		}
		if rep.Status != StatusUnmeasured || rep.Finding == FindingClear || rep.Evidence.Status != EvidenceStatusBound {
			t.Fatalf("unexpected result: status=%s finding=%s evidence=%s reasons=%v", rep.Status, rep.Finding, rep.Evidence.Status, rep.Reasons)
		}
		return rep
	}
	const fixture = "npm-v2-pmt/evidence.json"
	before := string(loadFixture(t, "npm-v2-pmt/before.json"))
	after := string(loadFixture(t, "npm-v2-pmt/after.json"))
	link := func(s string) []byte {
		return []byte(strings.Replace(s, `"packages": {`, `"packages": {"node_modules/linked":{"link":true,"resolved":"packages/demo"},"packages/demo":{"name":"demo","version":"1.0.0"},`, 1))
	}
	for name, head := range map[string][]byte{"resident": link(after), "removed": []byte(after)} {
		t.Run(name, func(t *testing.T) {
			r := observe(t, link(before), head, fixture, false)
			if !containsString(r.Reasons, "unsupported_link_entry") || len(r.Introduced) != 2 {
				t.Fatalf("unexpected delta: %+v", r)
			}
		})
	}
	for flag, reason := range map[string]string{"inBundle": ChangeBundled, "hasShrinkwrap": ChangeShrinkwrap} {
		t.Run(flag, func(t *testing.T) {
			head := strings.Replace(before, `"node_modules/demo-parent": {`, `"node_modules/demo-parent": {"`+flag+`":true,`, 1)
			r := observe(t, []byte(before), []byte(head), fixture, true)
			if len(r.Introduced) != 1 || r.Introduced[0].ChangeReason != reason {
				t.Fatalf("missing structural transition: %+v", r)
			}
		})
	}
	t.Run("composer reference without archive digest", func(t *testing.T) {
		base := loadFixture(t, "composer/before.lock")
		head := strings.Replace(string(loadFixture(t, "composer/after.lock")), strings.Repeat("b", 40), "", 1)
		r := observe(t, base, []byte(head), "composer/evidence-complete.json", false)
		if !containsString(r.Reasons, "missing_integrity") {
			t.Fatalf("reasons: %v", r.Reasons)
		}
		for _, row := range r.Introduced {
			if row.Name == "example/app-lib" && (row.Integrity != "" || len(row.Fixed) != 0) {
				t.Fatalf("unbound fix: %+v", row)
			}
		}
	})
}
