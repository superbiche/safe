// Package relais plans the response to a scoped advisory from verified,
// offline evidence: when each change of a lockfile delta may roll out, whether
// the scoped fix may skip the release age, what to prepare before a public
// disclosure, when to mitigate, and whether the fix is effective in service.
//
// The planner is observation only. It performs no network access, no
// signature check, no file IO, starts no command, installs nothing and grants
// no authority: its Report recommends and never authorizes. The caller
// verifies signed Sas records, the exact source, integrity and platform of
// every changed identity, provides one fresh common advisory snapshot, parses
// both lockfiles through cidelta.Observe and preserves its gaps. Plan still
// re-checks every assumption it relies on and degrades to an explicit status
// with reasons when one does not hold.
package relais

import (
	"time"

	"github.com/superbiche/safe/internal/cidelta"
)

// SchemaVersion is the version of the emitted Report contract.
const SchemaVersion = 1

// Planner limits.
const (
	// MaxEvidenceAge is how old the evidence evaluation and its advisory
	// snapshot may be at Input.Now before the plan is incomplete.
	MaxEvidenceAge = 24 * time.Hour
	// EmergencyCeiling is the longest an emergency response may take from
	// the identified exposure to a fix or mitigation verified in service.
	EmergencyCeiling = 72 * time.Hour
	// MaxCooldownDays bounds Policy.CooldownDays.
	MaxCooldownDays = 36500
)

// Response tiers.
const (
	TierRoutine   = "routine"
	TierEmergency = "emergency"
	TierImmediate = "immediate"
)

// Timing phases.
const (
	PhaseRoutine = "routine" // release age applies at selection
	PhasePrepare = "prepare" // announced, not yet publicly disclosed
	PhaseRespond = "respond" // exposure identified or disclosure public
)

// Report and prepared statuses, in precedence order (Effective first).
const (
	StatusEffective   = "effective"    // fix verified in service
	StatusBlocked     = "blocked"      // malice or a new harmful finding
	StatusIncomplete  = "incomplete"   // missing, stale, future or unbound evidence
	StatusUnavailable = "unavailable"  // no fix candidate, or not in the delta
	StatusPreparing   = "preparing"    // immediate tier before public disclosure
	StatusWaiting     = "waiting"      // at least one change waits for its release age
	StatusNeedsReview = "needs_review" // scripts need an operator review
	StatusReady       = "ready"        // every change may roll out now
)

// Per-change statuses (StatusBlocked, StatusWaiting, StatusNeedsReview,
// StatusReady and StatusPreparing are shared with the report).
const (
	ChangeUnmeasured = "unmeasured"
)

// Per-change recommended actions.
const (
	ActionProceed       = "proceed"
	ActionWait          = "wait"
	ActionReviewScripts = "review_scripts"
	ActionHold          = "hold"
	ActionInvestigate   = "investigate"
	ActionPrepare       = "prepare"
)

// Change roles.
const (
	RoleTarget = "target" // the scoped replacement From -> To
	RoleOther  = "other"  // any other change in the same delta
)

// Age exception states (report and per change).
const (
	ExceptionEligible          = "eligible"
	ExceptionApplied           = "applied"
	ExceptionIneligible        = "ineligible"
	ExceptionPendingDisclosure = "pending_disclosure"
	ExceptionNotApplicable     = "not_applicable"
)

// Target states.
const (
	TargetNone       = "none"         // routine plan without a scoped target
	TargetAbsent     = "absent"       // no fix candidate (Policy.To empty)
	TargetNotInDelta = "not_in_delta" // To given but no matching change
	TargetPresent    = "present"
)

// Effective states.
const (
	EffectiveVerified      = "verified"
	EffectiveUnverified    = "unverified"
	EffectiveMismatch      = "mismatch"
	EffectiveRejected      = "rejected"
	EffectiveNotApplicable = "not_applicable"
)

// Mitigation states.
const (
	MitigationRecommended   = "recommended"
	MitigationPrepare       = "prepare"
	MitigationNotNeeded     = "not_needed"
	MitigationNotApplicable = "not_applicable"
)

// Response states.
const (
	StateOpen   = "open"
	StateClosed = "closed"
)

// Script review states.
const (
	ScriptReviewRequired = "required"
	ScriptReviewNone     = "none"
)

// Input is one deterministic planning request.
type Input struct {
	Delta    cidelta.Report
	Evidence cidelta.Evidence
	Now      time.Time
	Policy   Policy
	// LocalGaps are additional missing deployment observations on the host.
	// A gap can only hold a plan back. Keep the underlying comparison visible.
	LocalGaps []string
	// LocalBlock includes blocklist hits on entries outside a signed
	// public subset. A partial observation must still report the block.
	LocalBlock bool
	// Presence separates the deployment from other locked artifacts. Nil
	// denotes a comparison of the entire lock without a measured selection.
	Presence *cidelta.Presence
	// SocketDisabled is read from the consumer's operator configuration,
	// never from a project or a signed statement. A skipped signal stays
	// visible and is out of scope only when both sides opted out.
	SocketDisabled bool
}

// Policy is the typed response policy. Times are UTC RFC3339 at second
// precision (YYYY-MM-DDTHH:MM:SSZ).
type Policy struct {
	Tier         string `json:"tier"`
	CooldownDays int    `json:"cooldown_days"`
	// Enforce keeps the normal age requirement for security fixes too.
	// Only the recommendation changes. The observer never grants an install.
	Enforce   bool   `json:"enforce"`
	Ecosystem string `json:"ecosystem"`
	// Name, From, To and Advisory scope the response: the affected
	// identity Name@From is replaced by Name@To, which removes Advisory.
	// An empty To means no fix candidate exists.
	Name         string `json:"name,omitempty"`
	From         string `json:"from,omitempty"`
	To           string `json:"to,omitempty"`
	Advisory     string `json:"advisory,omitempty"`
	ExposureAt   string `json:"exposure_at,omitempty"`   // emergency only
	AnnouncedFor string `json:"announced_for,omitempty"` // immediate only
	DisclosedAt  string `json:"disclosed_at,omitempty"`  // immediate only
	// Scripts names packages with new or repeated install-time execution.
	Scripts []string `json:"scripts,omitempty"`
	// ObservedVersion and VerifiedAt carry an optional trusted in-service
	// observation; both or neither.
	ObservedVersion string `json:"observed_version,omitempty"`
	VerifiedAt      string `json:"verified_at,omitempty"`
}

// Report is the versioned JSON plan. It never carries an authorization:
// statuses and actions are recommendations for the caller.
type Report struct {
	SchemaVersion int    `json:"schema_version"`
	Mode          string `json:"mode"`        // always "observer"
	Authority     string `json:"authority"`   // always "none"
	Enforcement   string `json:"enforcement"` // "enforce" or "exempt"
	Tier          string `json:"tier"`
	EvaluatedAt   string `json:"evaluated_at"`
	// Status summarizes the plan; State stays open until the fix is
	// verified in service.
	Status     string     `json:"status"`
	State      string     `json:"state"`
	Reasons    []string   `json:"reasons"`
	Target     Target     `json:"target"`
	Timing     Timing     `json:"timing"`
	Exception  Exception  `json:"exception"`
	Prepared   Prepared   `json:"prepared"`
	Effective  Effective  `json:"effective"`
	Mitigation Mitigation `json:"mitigation"`
	Changes    []Change   `json:"changes"`
	// ScriptReviews lists every package named in Policy.Scripts, sorted.
	ScriptReviews []string `json:"script_reviews"`
}

// Target describes the scoped replacement.
type Target struct {
	Status    string   `json:"status"`
	Ecosystem string   `json:"ecosystem"`
	Name      string   `json:"name,omitempty"`
	From      string   `json:"from,omitempty"`
	To        string   `json:"to,omitempty"`
	Advisory  string   `json:"advisory,omitempty"`
	Paths     []string `json:"paths"`
}

// Timing carries the tier clock.
type Timing struct {
	Phase        string   `json:"phase"`
	CooldownDays int      `json:"cooldown_days"`
	StartedAt    *string  `json:"started_at"`
	Deadline     *string  `json:"deadline"`
	ExposureAt   *string  `json:"exposure_at"`
	AnnouncedFor *string  `json:"announced_for"`
	DisclosedAt  *string  `json:"disclosed_at"`
	Reasons      []string `json:"reasons"`
}

// Exception says whether the scoped replacement may skip its release age.
type Exception struct {
	Status  string   `json:"status"`
	Covers  []string `json:"covers"` // paths of the exempt target changes
	Reasons []string `json:"reasons"`
}

// Prepared is the readiness of the delta for rollout.
type Prepared struct {
	Status    string   `json:"status"`
	NotBefore *string  `json:"not_before"`
	Reasons   []string `json:"reasons"`
}

// Effective is the in-service verification of the fix.
type Effective struct {
	Status          string   `json:"status"`
	ObservedVersion string   `json:"observed_version,omitempty"`
	VerifiedAt      *string  `json:"verified_at"`
	Reasons         []string `json:"reasons"`
}

// Mitigation recommends a mitigation while the fix is not effective.
type Mitigation struct {
	Status  string   `json:"status"`
	Reasons []string `json:"reasons"`
}

// Change is the plan for one introduced row of the delta.
type Change struct {
	Name                 string   `json:"name"`
	Path                 string   `json:"path"`
	Previous             *string  `json:"previous"`
	Version              string   `json:"version"`
	ChangeReason         string   `json:"change_reason"`
	Role                 string   `json:"role"`
	Finding              string   `json:"finding"`
	PublishedAt          *string  `json:"published_at"`
	ReleaseAgeDueAt      *string  `json:"release_age_due_at"`
	WaitSeconds          *int64   `json:"wait_seconds"`
	AgeException         string   `json:"age_exception"`
	ScriptReview         string   `json:"script_review"`
	IntroducedAdvisories []string `json:"introduced_advisories"`
	NotBefore            *string  `json:"not_before"`
	Status               string   `json:"status"`
	Action               string   `json:"action"`
	Reasons              []string `json:"reasons"`
}
