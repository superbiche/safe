// Package cidelta implements an offline, read-only, deterministic lockfile
// delta observer for CI / Renovate shadow reporting.
//
// It compares exact lockfile bytes (npm package-lock v2/v3 and Composer
// composer.lock including packages-dev), binds an optional trusted CI evidence
// document to the exact lockfile hashes, evaluation clock, identities and a
// single shared advisory snapshot, and emits a versioned JSON report.
//
// This package performs no network access, starts no scanners or package
// managers, and carries no gate or policy authority.
package cidelta

import "github.com/superbiche/safe/internal/projectlane"

// SchemaVersion is the version of the emitted ci-delta report contract.
const SchemaVersion = 1

// EvidenceSchemaVersion is the version of the trusted CI evidence contract.
const EvidenceSchemaVersion = 1

// Top-level report measurement statuses.
const (
	StatusObserved   = "observed"
	StatusUnmeasured = "unmeasured"
)

// Per-occurrence finding statuses.
const (
	FindingClear      = "clear"
	FindingAdverse    = "adverse"
	FindingUnmeasured = "unmeasured"
)

// Signal coverage states. All four are preserved distinctly.
const (
	CoverageComplete    = projectlane.CoverageComplete
	CoverageMissing     = projectlane.CoverageMissing
	CoverageUnsupported = "unsupported"
	CoverageSkipped     = "skipped"
)

// Base comparison statuses supplied by the CI adapter.
const (
	BaseStatusCompared     = "compared"
	BaseStatusMissing      = "missing"
	BaseStatusFailed       = "failed"
	BaseStatusInapplicable = "inapplicable"
)

// Ecosystems and lockfile formats.
const (
	EcosystemNPM      = "npm"
	EcosystemComposer = "composer"

	FormatAuto        = "auto"
	FormatNPMv1       = "npm-v1"
	FormatNPMv2       = "npm-v2"
	FormatNPMv3       = "npm-v3"
	FormatNPMMixed    = "npm-mixed"
	FormatComposer    = "composer"
	FormatUnsupported = "unsupported"
)

// Signal identifiers in v1 coverage maps.
const (
	SignalOSV       = "osv"
	SignalSocket    = "socket"
	SignalGrype     = "grype"
	SignalPackagist = "packagist"
	SignalBlocklist = "blocklist"
)

// AllSignals lists the mandatory v1 signals in deterministic order.
var AllSignals = []string{SignalOSV, SignalSocket, SignalGrype, SignalBlocklist}

// Source safety classifications.
const (
	SourceSafe    = "safe"
	SourceUnsafe  = "unsafe"
	SourceMissing = "missing"
)

// Change reasons on introduced rows.
const (
	ChangeAdded              = "added"
	ChangeVersion            = "version_changed"
	ChangeSource             = "source_changed"
	ChangeIntegrity          = "integrity_changed"
	ChangeSourceAndIntegrity = "source_and_integrity_changed"
	ChangeSection            = "section_changed"
	ChangeSectionAndVersion  = "section_and_version_changed"
	ChangePackageReplaced    = "package_replaced"
	ChangeLink               = "link_changed"
	ChangeBundled            = "bundled_changed"
	ChangeShrinkwrap         = "shrinkwrap_changed"
	ChangeLayout             = "layout_changed"
	ChangeWorkspaceLocal     = "workspace_local_changed"
)

// Socket signal finding states.
const (
	SocketFindingClear   = "clear"
	SocketFindingAdverse = "adverse"
	SocketFindingNone    = "none"
	SocketKnownMalware   = "socket known malware"
)

// Evidence binding statuses reported in output.
const (
	EvidenceStatusBound   = "bound"
	EvidenceStatusMissing = "missing"
	EvidenceStatusUnbound = "unbound"
)

// Options configures one deterministic Observe run over exact bytes.
type Options struct {
	BaseBytes        []byte
	HeadBytes        []byte
	BaseProvided     bool
	HeadProvided     bool
	BaseStatus       string
	EvaluatedAt      string
	Format           string
	RegistryHosts    []string
	Evidence         *Evidence
	EvidenceProvided bool
}

// Report is the versioned JSON contract emitted by safe-core ci-delta.
// For flat public npm v2 lockfiles with complete clear evidence, its fields
// satisfy the PMT shadow.mjs consumer contract directly.
type Report struct {
	SchemaVersion int             `json:"schema_version"`
	Mode          string          `json:"mode"`
	Status        string          `json:"status"`
	Finding       string          `json:"finding"`
	Reasons       []string        `json:"reasons"`
	BaseStatus    string          `json:"base_status"`
	Ecosystem     string          `json:"ecosystem"`
	Format        string          `json:"format"`
	BaseFormat    string          `json:"base_format"`
	HeadFormat    string          `json:"head_format"`
	BaseSHA256    string          `json:"base_sha256"`
	HeadSHA256    string          `json:"head_sha256"`
	EvaluatedAt   string          `json:"evaluated_at"`
	Evidence      EvidenceReport  `json:"evidence"`
	Introduced    []IntroducedRow `json:"introduced"`
	Removed       []RemovedRow    `json:"removed"`
}

// EvidenceReport describes how the optional trusted CI evidence bound to this
// observation.
type EvidenceReport struct {
	Status           string          `json:"status"`
	Reasons          []string        `json:"reasons"`
	Producer         *Producer       `json:"producer,omitempty"`
	AdvisorySnapshot *SnapshotReport `json:"advisory_snapshot,omitempty"`
}

// Producer identifies the trusted CI adapter run that assembled the evidence.
type Producer struct {
	Name  string `json:"name"`
	RunID string `json:"run_id"`
}

// SnapshotReport records the advisory snapshot binding across base and head.
type SnapshotReport struct {
	BaseID     string `json:"base_id"`
	HeadID     string `json:"head_id"`
	CapturedAt string `json:"captured_at"`
	Comparable bool   `json:"comparable"`
}

// IntroducedRow describes one lockfile occurrence added or changed in head.
type IntroducedRow struct {
	Name                 string            `json:"name"`
	Alias                string            `json:"alias,omitempty"`
	Path                 string            `json:"path"`
	Section              string            `json:"section,omitempty"`
	Dev                  bool              `json:"dev"`
	Optional             bool              `json:"optional,omitempty"`
	Previous             *string           `json:"previous"`
	PreviousName         string            `json:"previous_name,omitempty"`
	PreviousPath         string            `json:"previous_path,omitempty"`
	Version              string            `json:"version"`
	ChangeReason         string            `json:"change_reason"`
	Source               string            `json:"source"`
	SourceStatus         string            `json:"source_status"`
	Integrity            string            `json:"integrity"`
	PublishedAt          *string           `json:"published_at"`
	AgeSeconds           *int64            `json:"age_seconds"`
	Fixed                []string          `json:"fixed"`
	IntroducedAdvisories []string          `json:"introduced_advisories"`
	RemainingAdvisories  []string          `json:"remaining_advisories"`
	CandidateAdvisories  []string          `json:"candidate_advisories"`
	Finding              string            `json:"finding"`
	FindingReasons       []string          `json:"finding_reasons"`
	Coverage             map[string]string `json:"coverage"`
	CoverageReasons      map[string]string `json:"coverage_reasons"`
}

// RemovedRow describes one lockfile occurrence present in base and absent in head.
type RemovedRow struct {
	Name    string `json:"name"`
	Alias   string `json:"alias,omitempty"`
	Path    string `json:"path"`
	Section string `json:"section,omitempty"`
	Dev     bool   `json:"dev"`
	Version string `json:"version"`
}

// Evidence is the strict, versioned trusted CI evidence input. It provides
// per-identity readings from the CI run and never carries pre-computed fixed
// or introduced advisory claims.
type Evidence struct {
	SchemaVersion    int               `json:"schema_version"`
	Ecosystem        string            `json:"ecosystem"`
	BaseSHA256       string            `json:"base_sha256"`
	HeadSHA256       string            `json:"head_sha256"`
	EvaluatedAt      string            `json:"evaluated_at"`
	Producer         Producer          `json:"producer"`
	AdvisorySnapshot AdvisorySnapshot  `json:"advisory_snapshot"`
	Identities       []IdentityReading `json:"identities"`
}

// AdvisorySnapshot binds baseline and candidate advisory readings to one
// shared advisory database snapshot.
type AdvisorySnapshot struct {
	BaseID     string `json:"base_id"`
	HeadID     string `json:"head_id"`
	CapturedAt string `json:"captured_at"`
}

// IdentityReading holds the CI-measured signals and registry publication time
// for one exact package identity (ecosystem, name, version).
type IdentityReading struct {
	Ecosystem   string         `json:"ecosystem"`
	Name        string         `json:"name"`
	Version     string         `json:"version"`
	PublishedAt *string        `json:"published_at"`
	Signals     SignalReadings `json:"signals"`
}

// SignalReadings carries each individual signal reading for an identity.
type SignalReadings struct {
	OSV       AdvisorySignal  `json:"osv"`
	Socket    SocketSignal    `json:"socket"`
	Grype     AdvisorySignal  `json:"grype"`
	Blocklist BlocklistSignal `json:"blocklist"`
	// Packagist is opt-in for an entire Composer observation. A missing
	// reading within that batch must be an explicit coverage gap.
	Packagist *AdvisorySignal `json:"packagist,omitempty"`
}

// AdvisorySignal is one advisory database reading.
type AdvisorySignal struct {
	Status     string        `json:"status"`
	Reason     string        `json:"reason"`
	Advisories []AdvisoryHit `json:"advisories"`
}

// AdvisoryHit is one vulnerability or malware record affecting an identity.
type AdvisoryHit struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases"`
	Severity string   `json:"severity"`
	Malware  bool     `json:"malware"`
}

// SocketSignal is one Socket evaluation reading.
type SocketSignal struct {
	Status  string   `json:"status"`
	Reason  string   `json:"reason"`
	Finding string   `json:"finding"`
	Reasons []string `json:"reasons"`
}

// BlocklistSignal is one blocklist evaluation reading.
type BlocklistSignal struct {
	Status  string   `json:"status"`
	Reason  string   `json:"reason"`
	Matched bool     `json:"matched"`
	Reasons []string `json:"reasons"`
}
