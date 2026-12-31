package packagist

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/projectlane"
)

func assertValidSignalContract(t *testing.T, name, version string, sig cidelta.AdvisorySignal) {
	t.Helper()
	if sig.Advisories == nil {
		t.Fatalf("Advisories slice is nil, want non-nil []")
	}
	for i, hit := range sig.Advisories {
		if hit.Aliases == nil {
			t.Fatalf("Advisories[%d].Aliases is nil, want non-nil []", i)
		}
	}
	// Verify JSON marshaling never produces null for advisories or aliases.
	encoded, err := json.Marshal(sig)
	if err != nil {
		t.Fatalf("json.Marshal(sig): %v", err)
	}
	if strings.Contains(string(encoded), `"advisories":null`) || strings.Contains(string(encoded), `"aliases":null`) {
		t.Fatalf("signal marshaled null slice: %s", encoded)
	}

	// Validate against cidelta.ValidateReadings using a valid placeholder identity
	// when the test itself passed an invalid name/version.
	checkName, checkVersion := name, version
	eco, _ := projectlane.EcosystemOf(cidelta.EcosystemComposer)
	if !eco.ValidName(checkName) {
		checkName = "vendor/pkg"
	}
	if _, ok := parseStableRelease(checkVersion); !ok {
		checkVersion = "1.0.0"
	}
	pub := "2026-01-01T00:00:00Z"
	reading := cidelta.IdentityReading{
		Ecosystem:   cidelta.EcosystemComposer,
		Name:        checkName,
		Version:     checkVersion,
		PublishedAt: &pub,
		Signals: cidelta.SignalReadings{
			OSV:       sig,
			Grype:     cidelta.AdvisorySignal{Status: cidelta.CoverageComplete, Advisories: []cidelta.AdvisoryHit{}},
			Socket:    cidelta.SocketSignal{Status: cidelta.CoverageSkipped, Reason: "skipped", Finding: cidelta.SocketFindingNone, Reasons: []string{}},
			Blocklist: cidelta.BlocklistSignal{Status: cidelta.CoverageComplete, Reasons: []string{}},
		},
	}
	if err := cidelta.ValidateReadings(cidelta.EcosystemComposer, []cidelta.IdentityReading{reading}); err != nil {
		t.Fatalf("signal fails cidelta.ValidateReadings: %v (sig=%+v)", err, sig)
	}
}

func TestReadGuzzleMultiBranchInterval(t *testing.T) {
	raw := []byte(`{
		"advisories": {
			"guzzlehttp/guzzle": [
				{
					"advisoryId": "PKSA-guzz-1111-2222",
					"packageName": "guzzlehttp/guzzle",
					"remoteId": "GHSA-aaaa-bbbb-cccc",
					"title": "SECRET_FREE_TEXT_DO_NOT_LEAK ghp_1234567890abcdef",
					"link": "https://github.com/guzzle/guzzle/security/advisories/GHSA-aaaa-bbbb-cccc",
					"cve": "CVE-2026-44444",
					"affectedVersions": ">=8.0.0,<8.8.1|>=7.0.0,<7.19.1",
					"source": "GitHub",
					"reportedAt": "2026-12-01T00:00:00+00:00",
					"composerRepository": "https://packagist.org",
					"severity": "medium",
					"sources": [
						{"name": "GitHubRepository", "remoteId": "GHSA-aaaa-bbbb-cccc"},
						{"name": "GitHub", "remoteId": "GHSA-aaaa-bbbb-cccc"},
						{"name": "FriendsOfPHP/security-advisories", "remoteId": "guzzlehttp/guzzle/CVE-2026-44444.yaml"}
					]
				}
			]
		}
	}`)

	wantHit := cidelta.AdvisoryHit{
		ID:       "PKSA-guzz-1111-2222",
		Aliases:  []string{"CVE-2026-44444", "GHSA-aaaa-bbbb-cccc"},
		Severity: projectlane.SeverityModerate,
		Malware:  false,
	}

	cases := []struct {
		version  string
		affected bool
	}{
		{"6.9.9", false},
		{"7.0.0", true},
		{"7.16.3", true},
		{"v7.16.3", true},
		{"7.19.0", true},
		{"7.19.0.9", true},
		{"7.19.1", false},
		{"v7.19.1", false},
		{"7.20.0", false},
		{"8.0.0", true},
		{"8.8.0", true},
		{"8.8.1", false},
		{"9.0.0", false},
	}

	for _, tc := range cases {
		t.Run(tc.version, func(t *testing.T) {
			sig := Read(raw, "guzzlehttp/guzzle", tc.version)
			assertValidSignalContract(t, "guzzlehttp/guzzle", tc.version, sig)
			if sig.Status != cidelta.CoverageComplete || sig.Reason != "" {
				t.Fatalf("got status=%q reason=%q, want complete with empty reason", sig.Status, sig.Reason)
			}
			want := []cidelta.AdvisoryHit{}
			if tc.affected {
				want = []cidelta.AdvisoryHit{wantHit}
			}
			if !reflect.DeepEqual(sig.Advisories, want) {
				t.Fatalf("got advisories=%+v, want %+v", sig.Advisories, want)
			}
			encoded, _ := json.Marshal(sig)
			if strings.Contains(string(encoded), "SECRET_FREE_TEXT") || strings.Contains(string(encoded), "FriendsOfPHP") || strings.Contains(string(encoded), "ghp_") {
				t.Fatalf("remote free text leaked into signal: %s", encoded)
			}
		})
	}
}

func TestReadPredisPreReleaseLowerBound(t *testing.T) {
	raw := []byte(`{
		"advisories": {
			"predis/predis": [
				{
					"advisoryId": "PKSA-pred-3333-4444",
					"packageName": "predis/predis",
					"title": "Predis advisory free text",
					"cve": null,
					"affectedVersions": ">=3.0.0-alpha1,<3.8.1",
					"severity": "high",
					"sources": [
						{"name": "GitHub", "remoteId": "GHSA-xxxx-yyyy-zzzz"}
					]
				}
			]
		}
	}`)

	wantHit := cidelta.AdvisoryHit{
		ID:       "PKSA-pred-3333-4444",
		Aliases:  []string{"GHSA-xxxx-yyyy-zzzz"},
		Severity: projectlane.SeverityHigh,
		Malware:  false,
	}

	cases := []struct {
		version  string
		affected bool
	}{
		{"v2.4.1", false},
		{"2.4.1", false},
		{"v2.9.9", false},
		{"v3.0.0", true},
		{"3.0", true},
		{"v3.8.0", true},
		{"3.8.0.1", true},
		{"v3.8.1", false},
		{"3.8.1", false},
		{"v3.9.0", false},
	}

	for _, tc := range cases {
		t.Run(tc.version, func(t *testing.T) {
			sig := Read(raw, "predis/predis", tc.version)
			assertValidSignalContract(t, "predis/predis", tc.version, sig)
			if sig.Status != cidelta.CoverageComplete || sig.Reason != "" {
				t.Fatalf("got status=%q reason=%q, want complete", sig.Status, sig.Reason)
			}
			want := []cidelta.AdvisoryHit{}
			if tc.affected {
				want = []cidelta.AdvisoryHit{wantHit}
			}
			if !reflect.DeepEqual(sig.Advisories, want) {
				t.Fatalf("got advisories=%+v, want %+v", sig.Advisories, want)
			}
		})
	}
}

func TestReadOperatorsAndPreReleaseBoundBoundaries(t *testing.T) {
	cases := []struct {
		name       string
		constraint string
		version    string
		affected   bool
	}{
		// Operators: >, >=, <, <=, =, ==, bare equality
		{"gt false on equal", ">2.0.0", "2.0.0", false},
		{"gt true on 4th component", ">2.0.0", "2.0.0.1", true},
		{"ge true on 2-component equal", ">=2.0", "v2.0.0.0", true},
		{"ge true on 1-component", ">=2", "2.0", true},
		{"lt false on equal", "<2.0.0", "2", false},
		{"lt true below", "<2.0.0", "1.9.9.9", true},
		{"le true on equal", "<=2.0", "2.0.0", true},
		{"le false above", "<=2.0", "2.0.0.1", false},
		{"single eq", "=2.0.0", "v2.0", true},
		{"double eq", "==v2.0", "2.0.0.0", true},
		{"bare eq", "2.0.0.1", "v2.0.0.1", true},
		{"bare eq mismatch", "2.0.0.1", "2.0.0", false},
		{"double pipe OR with spaces", ">=1.0.0, <1.2.0 || >=2.0.0, <=2.1.0", "2.1.0", true},
		{"double pipe OR miss", ">=1.0.0, <1.2.0 || >=2.0.0, <=2.1.0", "1.2.0", false},
		{"space after operator", ">= 1.0, < 2.0", "1.5", true},
		{"space AND first branch", ">=3.0.0 <3.8.4|<2.72.6", "3.8.3", true},
		{"space AND upper boundary", ">=3.0.0 <3.8.4|<2.72.6", "3.8.4", false},
		{"space AND gap", ">=3.0.0 <3.8.4|<2.72.6", "2.72.6", false},
		{"space AND second branch", ">=3.0.0 <3.8.4|<2.72.6", "2.72.5", true},
		{"mixed separators", ">= 1.0   < 4.0, <= 2.0", "2.1", false},
		{"impossible interval", ">=2.0.0,<1.0.0", "1.5.0", false},

		// Pre-release bounds against stable releases
		{"beta dot bound ge on same stable", ">=3.0.0-beta.1,<3.1.0", "3.0.0", true},
		{"beta dot bound ge below", ">=3.0.0-beta.1,<3.1.0", "2.9.9", false},
		{"RC bound ge on same stable", ">=3.0.0-RC1,<3.1.0", "v3.0.0", true},
		{"lowercase rc bound", ">=3.0.0-rc.2,<3.1.0", "3.0.0", true},
		{"bare alpha bound", ">=3.0.0-alpha,<3.1.0", "3.0.0", true},
		{"pre-release only range excludes stable fix", ">=3.0.0-alpha1,<3.0.0", "3.0.0", false},
		{"pre-release upper bound excludes same stable", "<=3.0.0-RC1", "3.0.0", false},
		{"pre-release upper bound includes lower stable", "<=3.0.0-RC1", "2.9.9", true},
		{"pre-release strict lt excludes same stable", "<3.0.0-beta.1", "3.0.0", false},
		{"pre-release strict lt includes lower stable", "<3.0.0-beta.1", "2.9.9", true},
		{"pre-release eq never matches stable", "=3.0.0-alpha1", "3.0.0", false},
		{"pre-release gt matches same stable", ">3.0.0-RC1", "3.0.0", true},
		{"v-prefixed pre-release bound", ">=v3.0-beta.1,<v3.2", "3.0", true},
		{"4-component pre-release bound", ">=3.0.0.0-RC.1,<3.0.0.2", "3.0.0.1", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(map[string]any{
				"advisories": map[string]any{
					"vendor/pkg": []map[string]any{
						{
							"advisoryId":       "PKSA-test-0001-0002",
							"packageName":      "vendor/pkg",
							"affectedVersions": tc.constraint,
							"severity":         "low",
							"cve":              nil,
							"sources":          []any{},
						},
					},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			sig := Read(raw, "vendor/pkg", tc.version)
			assertValidSignalContract(t, "vendor/pkg", tc.version, sig)
			if sig.Status != cidelta.CoverageComplete {
				t.Fatalf("got status=%q reason=%q, want complete", sig.Status, sig.Reason)
			}
			if got := len(sig.Advisories) == 1; got != tc.affected {
				t.Fatalf("constraint %q vs %q: affected=%v, want %v", tc.constraint, tc.version, got, tc.affected)
			}
		})
	}
}

func TestReadPositiveCoverageEmptyArrayAndSharedResponse(t *testing.T) {
	raw := []byte(`{
		"advisories": {
			"monolog/monolog": [],
			"other/broken": [
				{
					"advisoryId": "BAD",
					"packageName": "other/broken",
					"affectedVersions": "^1.0",
					"severity": "extreme"
				}
			]
		}
	}`)

	sig := Read(raw, "monolog/monolog", "3.5.0")
	assertValidSignalContract(t, "monolog/monolog", "3.5.0", sig)
	if sig.Status != cidelta.CoverageComplete || sig.Reason != "" {
		t.Fatalf("got status=%q reason=%q, want complete", sig.Status, sig.Reason)
	}
	if len(sig.Advisories) != 0 {
		t.Fatalf("got %d advisories, want 0", len(sig.Advisories))
	}

	// Absent package must NEVER be CoverageComplete.
	absent := Read(raw, "psr/log", "3.0.0")
	assertValidSignalContract(t, "psr/log", "3.0.0", absent)
	if absent.Status != cidelta.CoverageMissing || absent.Reason != reasonPackageNotCovered {
		t.Fatalf("got status=%q reason=%q, want missing/%s", absent.Status, absent.Reason, reasonPackageNotCovered)
	}
}

func TestReadPreservesMultipleAffectingPKSAsAndNormalizesAliasesAndSeverity(t *testing.T) {
	raw := []byte(`{
		"advisories": {
			"vendor/pkg": [
				{
					"advisoryId": "PKSA-zzzz-0002",
					"packageName": "vendor/pkg",
					"affectedVersions": ">=1.0.0,<2.0.0",
					"severity": "critical",
					"cve": "CVE-2026-2000",
					"sources": [
						{"name": "GitHub", "remoteId": "GHSA-zzzz-0002-0002"},
						{"name": "GitHubRepository", "remoteId": "GHSA-aaaa-0001-0001"},
						{"name": "GitHub", "remoteId": "GHSA-AAAA-0001-0001"}
					]
				},
				{
					"advisoryId": "PKSA-aaaa-0001",
					"packageName": "vendor/pkg",
					"affectedVersions": ">=1.0.0,<2.0.0",
					"severity": null,
					"cve": null,
					"sources": [
						{"name": "FriendsOfPHP/security-advisories", "remoteId": "vendor/pkg/2026-01-01.yaml"}
					]
				},
				{
					"advisoryId": "PKSA-mmmm-0003",
					"packageName": "vendor/pkg",
					"affectedVersions": ">=1.0.0,<2.0.0",
					"severity": "medium",
					"cve": null
				}
			]
		}
	}`)

	sig := Read(raw, "vendor/pkg", "1.5.0")
	assertValidSignalContract(t, "vendor/pkg", "1.5.0", sig)
	if sig.Status != cidelta.CoverageComplete || sig.Reason != "" {
		t.Fatalf("got status=%q reason=%q, want complete", sig.Status, sig.Reason)
	}
	want := []cidelta.AdvisoryHit{
		{
			ID:       "PKSA-aaaa-0001",
			Aliases:  []string{},
			Severity: projectlane.SeverityUnknown,
			Malware:  false,
		},
		{
			ID:       "PKSA-mmmm-0003",
			Aliases:  []string{},
			Severity: projectlane.SeverityModerate,
			Malware:  false,
		},
		{
			ID:       "PKSA-zzzz-0002",
			Aliases:  []string{"CVE-2026-2000", "GHSA-AAAA-0001-0001", "GHSA-zzzz-0002-0002"},
			Severity: projectlane.SeverityCritical,
			Malware:  false,
		},
	}
	if !reflect.DeepEqual(sig.Advisories, want) {
		t.Fatalf("got advisories=%+v, want %+v", sig.Advisories, want)
	}
}

func TestReadKeepsValidHitsVisibleBesideMalformedDuplicateOrUnsupportedRecords(t *testing.T) {
	validHit := cidelta.AdvisoryHit{
		ID:       "PKSA-good-1111",
		Aliases:  []string{"CVE-2026-1111", "GHSA-good-1111-2222"},
		Severity: projectlane.SeverityHigh,
	}

	t.Run("unsupported constraint keeps valid hit", func(t *testing.T) {
		raw := []byte(`{
			"advisories": {
				"vendor/pkg": [
					{
						"advisoryId": "PKSA-good-1111",
						"packageName": "vendor/pkg",
						"affectedVersions": ">=1.0.0,<2.0.0",
						"severity": "high",
						"cve": "CVE-2026-1111",
						"sources": [{"name": "GitHub", "remoteId": "GHSA-good-1111-2222"}]
					},
					{
						"advisoryId": "PKSA-unkn-2222",
						"packageName": "vendor/pkg",
						"affectedVersions": "^1.0",
						"severity": "critical",
						"cve": null,
						"sources": []
					}
				]
			}
		}`)
		sig := Read(raw, "vendor/pkg", "1.5.0")
		assertValidSignalContract(t, "vendor/pkg", "1.5.0", sig)
		if sig.Status != cidelta.CoverageMissing || sig.Reason != reasonUnsupportedConstraint {
			t.Fatalf("got status=%q reason=%q, want missing/%s", sig.Status, sig.Reason, reasonUnsupportedConstraint)
		}
		if !reflect.DeepEqual(sig.Advisories, []cidelta.AdvisoryHit{validHit}) {
			t.Fatalf("got advisories=%+v, want [%+v]", sig.Advisories, validHit)
		}
	})

	t.Run("malformed record keeps valid hit", func(t *testing.T) {
		raw := []byte(`{
			"advisories": {
				"vendor/pkg": [
					{
						"advisoryId": "PKSA-bad-2222",
						"packageName": "other/pkg",
						"affectedVersions": ">=1.0.0,<2.0.0",
						"severity": "high",
						"cve": null,
						"sources": []
					},
					{
						"advisoryId": "PKSA-good-1111",
						"packageName": "vendor/pkg",
						"affectedVersions": ">=1.0.0,<2.0.0",
						"severity": "high",
						"cve": "CVE-2026-1111",
						"sources": [{"name": "GitHub", "remoteId": "GHSA-good-1111-2222"}]
					}
				]
			}
		}`)
		sig := Read(raw, "vendor/pkg", "1.5.0")
		assertValidSignalContract(t, "vendor/pkg", "1.5.0", sig)
		if sig.Status != cidelta.CoverageMissing || sig.Reason != reasonInvalidRecord {
			t.Fatalf("got status=%q reason=%q, want missing/%s", sig.Status, sig.Reason, reasonInvalidRecord)
		}
		if !reflect.DeepEqual(sig.Advisories, []cidelta.AdvisoryHit{validHit}) {
			t.Fatalf("got advisories=%+v, want [%+v]", sig.Advisories, validHit)
		}
	})

	t.Run("duplicate advisoryId rejected order-independently while keeping other valid hit", func(t *testing.T) {
		rawA := []byte(`{
			"advisories": {
				"vendor/pkg": [
					{
						"advisoryId": "PKSA-dup-0001",
						"packageName": "vendor/pkg",
						"affectedVersions": ">=1.0.0,<2.0.0",
						"severity": "critical",
						"cve": null,
						"sources": []
					},
					{
						"advisoryId": "PKSA-DUP-0001",
						"packageName": "vendor/pkg",
						"affectedVersions": ">=1.0.0,<1.2.0",
						"severity": "low",
						"cve": null,
						"sources": []
					},
					{
						"advisoryId": "PKSA-good-1111",
						"packageName": "vendor/pkg",
						"affectedVersions": ">=1.0.0,<2.0.0",
						"severity": "high",
						"cve": "CVE-2026-1111",
						"sources": [{"name": "GitHub", "remoteId": "GHSA-good-1111-2222"}]
					}
				]
			}
		}`)
		rawB := []byte(`{
			"advisories": {
				"vendor/pkg": [
					{
						"advisoryId": "PKSA-good-1111",
						"packageName": "vendor/pkg",
						"affectedVersions": ">=1.0.0,<2.0.0",
						"severity": "high",
						"cve": "CVE-2026-1111",
						"sources": [{"name": "GitHub", "remoteId": "GHSA-good-1111-2222"}]
					},
					{
						"advisoryId": "PKSA-DUP-0001",
						"packageName": "vendor/pkg",
						"affectedVersions": ">=1.0.0,<1.2.0",
						"severity": "low",
						"cve": null,
						"sources": []
					},
					{
						"advisoryId": "PKSA-dup-0001",
						"packageName": "vendor/pkg",
						"affectedVersions": ">=1.0.0,<2.0.0",
						"severity": "critical",
						"cve": null,
						"sources": []
					}
				]
			}
		}`)
		sigA := Read(rawA, "vendor/pkg", "1.5.0")
		sigB := Read(rawB, "vendor/pkg", "1.5.0")
		assertValidSignalContract(t, "vendor/pkg", "1.5.0", sigA)
		assertValidSignalContract(t, "vendor/pkg", "1.5.0", sigB)
		if !reflect.DeepEqual(sigA, sigB) {
			t.Fatalf("duplicate handling depended on record order:\nA=%+v\nB=%+v", sigA, sigB)
		}
		if sigA.Status != cidelta.CoverageMissing || sigA.Reason != reasonDuplicateAdvisory {
			t.Fatalf("got status=%q reason=%q, want missing/%s", sigA.Status, sigA.Reason, reasonDuplicateAdvisory)
		}
		if !reflect.DeepEqual(sigA.Advisories, []cidelta.AdvisoryHit{validHit}) {
			t.Fatalf("got advisories=%+v, want [%+v]", sigA.Advisories, validHit)
		}
	})
}

func TestReadRejectsUnknownConstraints(t *testing.T) {
	unknowns := []string{
		"",
		"   ",
		"^1.2.3",
		"~1.2.3",
		"1.2.*",
		"1.2.x",
		"*",
		"!=1.2.3",
		"<>1.2.3",
		"1.0.0 - 2.0.0",
		">=1.0.0 <",
		">=1.0.0 < 2.0.0 >",
		"> = 1.0.0 <2.0.0",
		"1.0 2.0",
		">=1.0.0@dev",
		"1.0.0@beta",
		"dev-main",
		"1.x-dev",
		">=1.0.0-dev,<2.0.0",
		">=1.0.0-p1,<2.0.0",
		">=1.0.0-pl1,<2.0.0",
		">=1.0.0-patch1,<2.0.0",
		">=1.0.0-stable,<2.0.0",
		">=1.0.0-a1,<2.0.0",
		">=1.0.0-b1,<2.0.0",
		">=1.0.0-canary1,<2.0.0",
		">=1.0.0-alpha.,<2.0.0",
		">=1.0.0-alpha-,<2.0.0",
		">=1.0.0-alpha..1,<2.0.0",
		">=1.0.0-alpha1-dev,<2.0.0",
		">=1.0.0+build1,<2.0.0",
		">=1.0.0-alpha1+build1,<2.0.0",
		">=V1.0.0,<2.0.0",
		">=1.2.3.4.5,<2.0.0",
		">=1.0.0,",
		",<2.0.0",
		">=1.0.0,,<2.0.0",
		">=1.0.0|",
		"|>=1.0.0",
		">=1.0.0|||>=2.0.0",
		">=1.0.0||",
		"===1.0.0",
		">==1.0.0",
		"=>1.0.0",
		"=<1.0.0",
		">>1.0.0",
		"1.0.0 as 2.0.0",
		">=1.0.0\n,<2.0.0",
		">=1.0.0\t,<2.0.0",
		">=9999999999999999999,<10000000000000000000",
	}

	for _, expr := range unknowns {
		t.Run(expr, func(t *testing.T) {
			raw, err := json.Marshal(map[string]any{
				"advisories": map[string]any{
					"vendor/pkg": []map[string]any{
						{
							"advisoryId":       "PKSA-test-0001",
							"packageName":      "vendor/pkg",
							"affectedVersions": expr,
							"severity":         "high",
							"cve":              nil,
							"sources":          []any{},
						},
					},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			sig := Read(raw, "vendor/pkg", "1.5.0")
			assertValidSignalContract(t, "vendor/pkg", "1.5.0", sig)
			if sig.Status != cidelta.CoverageMissing || sig.Reason != reasonUnsupportedConstraint {
				t.Fatalf("constraint %q: got status=%q reason=%q, want missing/%s", expr, sig.Status, sig.Reason, reasonUnsupportedConstraint)
			}
			if strings.Contains(sig.Reason, expr) && expr != "" {
				t.Fatalf("constraint text leaked into reason: %q", sig.Reason)
			}
		})
	}
}

func TestReadRejectsInvalidInputsAndMalformedDocuments(t *testing.T) {
	validDoc := []byte(`{"advisories":{"vendor/pkg":[]}}`)

	t.Run("invalid package names", func(t *testing.T) {
		for _, name := range []string{"", "Vendor/pkg", "vendor/Pkg", "vendor", "vendor/a/b", "../pkg", "vendor/pkg "} {
			sig := Read(validDoc, name, "1.0.0")
			assertValidSignalContract(t, name, "1.0.0", sig)
			if sig.Status != cidelta.CoverageMissing || sig.Reason != reasonInvalidPackageName {
				t.Fatalf("name %q: got status=%q reason=%q, want missing/%s", name, sig.Status, sig.Reason, reasonInvalidPackageName)
			}
		}
	})

	t.Run("invalid release versions", func(t *testing.T) {
		for _, version := range []string{
			"", " ", "v", "V1.0.0", "1.0.0-alpha1", "1.0.0-beta.1", "1.0.0-RC1",
			"1.0.0-p1", "1.0.0-dev", "1.0.0-stable", "1.0.0+build1",
			"dev-main", "v2.x-dev", "1.2.*", "1.2.x", "1.2.3.4.5",
			"1..2", ".1.2", "1.2.", " 1.0.0", "1.0.0 ", "9999999999999999999",
		} {
			sig := Read(validDoc, "vendor/pkg", version)
			assertValidSignalContract(t, "vendor/pkg", version, sig)
			if sig.Status != cidelta.CoverageMissing || sig.Reason != reasonUnsupportedVersion {
				t.Fatalf("version %q: got status=%q reason=%q, want missing/%s", version, sig.Status, sig.Reason, reasonUnsupportedVersion)
			}
		}
	})

	t.Run("malformed JSON and duplicate keys", func(t *testing.T) {
		cases := []struct {
			name   string
			raw    []byte
			reason string
		}{
			{"empty", []byte(""), reasonInvalidJSON},
			{"invalid utf8", []byte{0xff, 0xfe}, reasonInvalidJSON},
			{"truncated", []byte(`{"advisories":`), reasonInvalidJSON},
			{"trailing data", []byte(`{"advisories":{"vendor/pkg":[]}}{}`), reasonInvalidJSON},
			{"root array", []byte(`[]`), reasonInvalidJSON},
			{"root null", []byte(`null`), reasonInvalidJSON},
			{"duplicate top key", []byte(`{"advisories":{"vendor/pkg":[]},"advisories":{"vendor/pkg":[]}}`), reasonInvalidJSON},
			{"case-folded top key", []byte(`{"advisories":{"vendor/pkg":[]},"Advisories":{"vendor/pkg":[]}}`), reasonInvalidJSON},
			{"duplicate package key", []byte(`{"advisories":{"vendor/pkg":[],"vendor/pkg":[]}}`), reasonInvalidJSON},
			{"case-folded package key", []byte(`{"advisories":{"vendor/pkg":[],"Vendor/Pkg":[]}}`), reasonInvalidJSON},
			{"duplicate record key", []byte(`{"advisories":{"vendor/pkg":[{"advisoryId":"PKSA-1","advisoryId":"PKSA-2","packageName":"vendor/pkg","affectedVersions":">=1.0","severity":"low"}]}}`), reasonInvalidJSON},
			{"missing advisories", []byte(`{}`), reasonInvalidShape},
			{"advisories null", []byte(`{"advisories":null}`), reasonInvalidShape},
			{"advisories php empty array", []byte(`{"advisories":[]}`), reasonInvalidShape},
			{"advisories case variant", []byte(`{"Advisories":{"vendor/pkg":[]}}`), reasonInvalidShape},
			{"package key case variant", []byte(`{"advisories":{"Vendor/Pkg":[]}}`), reasonInvalidShape},
			{"package value null", []byte(`{"advisories":{"vendor/pkg":null}}`), reasonInvalidShape},
			{"package value object", []byte(`{"advisories":{"vendor/pkg":{}}}`), reasonInvalidShape},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				sig := Read(tc.raw, "vendor/pkg", "1.0.0")
				assertValidSignalContract(t, "vendor/pkg", "1.0.0", sig)
				if sig.Status != cidelta.CoverageMissing || sig.Reason != tc.reason {
					t.Fatalf("%s: got status=%q reason=%q, want missing/%s", tc.name, sig.Status, sig.Reason, tc.reason)
				}
			})
		}
	})

	t.Run("malformed record fields", func(t *testing.T) {
		badRecords := []struct {
			name string
			rec  string
		}{
			{"record null", `null`},
			{"record array", `[]`},
			{"missing advisoryId", `{"packageName":"vendor/pkg","affectedVersions":">=1.0","severity":"high"}`},
			{"null advisoryId", `{"advisoryId":null,"packageName":"vendor/pkg","affectedVersions":">=1.0","severity":"high"}`},
			{"non-PKSA advisoryId", `{"advisoryId":"GHSA-1111-2222-3333","packageName":"vendor/pkg","affectedVersions":">=1.0","severity":"high"}`},
			{"lowercase pksa prefix", `{"advisoryId":"pksa-1111","packageName":"vendor/pkg","affectedVersions":">=1.0","severity":"high"}`},
			{"empty PKSA suffix", `{"advisoryId":"PKSA-","packageName":"vendor/pkg","affectedVersions":">=1.0","severity":"high"}`},
			{"trailing hyphen PKSA", `{"advisoryId":"PKSA-1111-","packageName":"vendor/pkg","affectedVersions":">=1.0","severity":"high"}`},
			{"double hyphen PKSA", `{"advisoryId":"PKSA-1111--2222","packageName":"vendor/pkg","affectedVersions":">=1.0","severity":"high"}`},
			{"advisoryId case variant", `{"AdvisoryId":"PKSA-1111","packageName":"vendor/pkg","affectedVersions":">=1.0","severity":"high"}`},
			{"missing packageName", `{"advisoryId":"PKSA-1111","affectedVersions":">=1.0","severity":"high"}`},
			{"wrong packageName", `{"advisoryId":"PKSA-1111","packageName":"other/pkg","affectedVersions":">=1.0","severity":"high"}`},
			{"wrong case packageName", `{"advisoryId":"PKSA-1111","packageName":"Vendor/Pkg","affectedVersions":">=1.0","severity":"high"}`},
			{"missing affectedVersions", `{"advisoryId":"PKSA-1111","packageName":"vendor/pkg","severity":"high"}`},
			{"null affectedVersions", `{"advisoryId":"PKSA-1111","packageName":"vendor/pkg","affectedVersions":null,"severity":"high"}`},
			{"unknown severity string", `{"advisoryId":"PKSA-1111","packageName":"vendor/pkg","affectedVersions":">=1.0","severity":"severe"}`},
			{"empty severity string", `{"advisoryId":"PKSA-1111","packageName":"vendor/pkg","affectedVersions":">=1.0","severity":""}`},
			{"numeric severity", `{"advisoryId":"PKSA-1111","packageName":"vendor/pkg","affectedVersions":">=1.0","severity":5}`},
			{"invalid cve free text", `{"advisoryId":"PKSA-1111","packageName":"vendor/pkg","affectedVersions":">=1.0","severity":"high","cve":"not a cve"}`},
			{"empty cve string", `{"advisoryId":"PKSA-1111","packageName":"vendor/pkg","affectedVersions":">=1.0","severity":"high","cve":""}`},
			{"numeric cve", `{"advisoryId":"PKSA-1111","packageName":"vendor/pkg","affectedVersions":">=1.0","severity":"high","cve":123}`},
			{"sources null", `{"advisoryId":"PKSA-1111","packageName":"vendor/pkg","affectedVersions":">=1.0","severity":"high","sources":null}`},
			{"sources object", `{"advisoryId":"PKSA-1111","packageName":"vendor/pkg","affectedVersions":">=1.0","severity":"high","sources":{}}`},
			{"source element scalar", `{"advisoryId":"PKSA-1111","packageName":"vendor/pkg","affectedVersions":">=1.0","severity":"high","sources":["GitHub"]}`},
			{"source missing name", `{"advisoryId":"PKSA-1111","packageName":"vendor/pkg","affectedVersions":">=1.0","severity":"high","sources":[{"remoteId":"GHSA-1111-2222-3333"}]}`},
			{"source missing remoteId", `{"advisoryId":"PKSA-1111","packageName":"vendor/pkg","affectedVersions":">=1.0","severity":"high","sources":[{"name":"GitHub"}]}`},
			{"source github non-GHSA remoteId", `{"advisoryId":"PKSA-1111","packageName":"vendor/pkg","affectedVersions":">=1.0","severity":"high","sources":[{"name":"GitHub","remoteId":"CVE-2026-1111"}]}`},
			{"source github repo bad GHSA", `{"advisoryId":"PKSA-1111","packageName":"vendor/pkg","affectedVersions":">=1.0","severity":"high","sources":[{"name":"GitHubRepository","remoteId":"GHSA-bad space"}]}`},
			{"source github trailing hyphen GHSA", `{"advisoryId":"PKSA-1111","packageName":"vendor/pkg","affectedVersions":">=1.0","severity":"high","sources":[{"name":"GitHub","remoteId":"GHSA-1111-"}]}`},
			{"source case variant field", `{"advisoryId":"PKSA-1111","packageName":"vendor/pkg","affectedVersions":">=1.0","severity":"high","sources":[{"Name":"GitHub","remoteId":"GHSA-1111-2222-3333"}]}`},
		}

		for _, tc := range badRecords {
			t.Run(tc.name, func(t *testing.T) {
				raw := []byte(`{"advisories":{"vendor/pkg":[` + tc.rec + `]}}`)
				sig := Read(raw, "vendor/pkg", "1.5.0")
				assertValidSignalContract(t, "vendor/pkg", "1.5.0", sig)
				if sig.Status != cidelta.CoverageMissing || sig.Reason != reasonInvalidRecord {
					t.Fatalf("%s: got status=%q reason=%q, want missing/%s", tc.name, sig.Status, sig.Reason, reasonInvalidRecord)
				}
			})
		}
	})
}
