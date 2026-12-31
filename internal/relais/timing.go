package relais

import (
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/superbiche/safe/internal/cidelta"
)

const (
	// EventsSchemaVersion is the version of the Events input contract.
	EventsSchemaVersion = 1
	// MaxEventCount bounds the operator counts of Events.
	MaxEventCount = 10000
)

// States of the emergency protection objective.
const (
	ObjectiveMet     = "met"     // first verified protection within the ceiling
	ObjectiveMissed  = "missed"  // later protection, or none once the ceiling passed
	ObjectivePending = "pending" // none yet, ceiling not passed
)

var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Events records what happened during one response. It is a trusted local
// record, bound to the scope, baseline and actual start of one Report.
// StartedAt is the start in Report.Timing, never an announced disclosure.
// MitigationEvidenceSHA256 references the trusted evidence behind
// MitigationVerifiedAt; both or neither. The caller establishes that trust.
type Events struct {
	SchemaVersion            int    `json:"schema_version"`
	BaseSHA256               string `json:"base_sha256"`
	Ecosystem                string `json:"ecosystem"`
	Name                     string `json:"name"`
	From                     string `json:"from"`
	Advisory                 string `json:"advisory"`
	StartedAt                string `json:"started_at"`
	FirstActionAt            string `json:"first_action_at,omitempty"`
	MitigationVerifiedAt     string `json:"mitigation_verified_at,omitempty"`
	MitigationEvidenceSHA256 string `json:"mitigation_evidence_sha256,omitempty"`
	OperatorPrompts          *int   `json:"operator_prompts,omitempty"`
	RepeatedDecisions        *int   `json:"repeated_decisions,omitempty"`
}

// Measurements reports durations in seconds from the actual response start.
// A nil value was not recorded or cannot be measured; it is never inferred.
type Measurements struct {
	StartedAt *string `json:"started_at"`
	// ElapsedSeconds runs to the report's evaluated_at, also after closure.
	ElapsedSeconds            *int64 `json:"elapsed_seconds"`
	FirstActionSeconds        *int64 `json:"first_action_seconds"`
	VerifiedMitigationSeconds *int64 `json:"verified_mitigation_seconds"`
	// FirstProtectionSeconds is the earlier of the verified mitigation and
	// the verified final fix.
	FirstProtectionSeconds *int64 `json:"first_protection_seconds"`
	// FinalFixSeconds comes only from a closed Report verified in service.
	FinalFixSeconds *int64 `json:"final_fix_seconds"`
	// ProtectionObjective is set for the emergency tier only.
	ProtectionObjective      *ProtectionObjective `json:"protection_objective"`
	MitigationEvidenceSHA256 *string              `json:"mitigation_evidence_sha256"`
	OperatorPrompts          *int                 `json:"operator_prompts"`
	RepeatedDecisions        *int                 `json:"repeated_decisions"`
}

// ProtectionObjective compares the first verified protection with
// EmergencyCeiling.
type ProtectionObjective struct {
	Status   string `json:"status"`
	Deadline string `json:"deadline"`
}

// Measure derives response durations from a Report and an optional event
// record. It changes neither, and a mitigation never closes the response.
// An error means an inconsistent report or a record that is malformed or
// belongs to another response.
func Measure(plan Report, baseSHA256 string, events *Events) (Measurements, error) {
	clock, err := readClock(plan)
	if err != nil {
		return Measurements{}, err
	}
	var actionAt, mitigatedAt *time.Time
	if events != nil {
		if actionAt, mitigatedAt, err = clock.readEvents(plan, baseSHA256, events); err != nil {
			return Measurements{}, err
		}
	}
	protectedAt := mitigatedAt
	if protectedAt == nil || (clock.fixedAt != nil && clock.fixedAt.Before(*protectedAt)) {
		protectedAt = clock.fixedAt
	}

	m := Measurements{
		StartedAt:                 copyString(plan.Timing.StartedAt),
		ElapsedSeconds:            clock.seconds(&clock.now),
		FirstActionSeconds:        clock.seconds(actionAt),
		VerifiedMitigationSeconds: clock.seconds(mitigatedAt),
		FirstProtectionSeconds:    clock.seconds(protectedAt),
		FinalFixSeconds:           clock.seconds(clock.fixedAt),
	}
	if events != nil {
		m.MitigationEvidenceSHA256 = optionalString(events.MitigationEvidenceSHA256)
		m.OperatorPrompts = copyInt(events.OperatorPrompts)
		m.RepeatedDecisions = copyInt(events.RepeatedDecisions)
	}
	if plan.Tier == TierEmergency {
		deadline := clock.start.Add(EmergencyCeiling)
		reached := clock.now
		status := ObjectivePending
		if protectedAt != nil {
			reached, status = *protectedAt, ObjectiveMet
		}
		if reached.After(deadline) {
			status = ObjectiveMissed
		}
		m.ProtectionObjective = &ProtectionObjective{Status: status, Deadline: formatTime(deadline)}
	}
	return m, nil
}

// responseClock holds the instants a Report establishes on its own.
type responseClock struct {
	now     time.Time
	start   *time.Time // nil before an actual start is known
	fixedAt *time.Time // set only by a closed response
}

func readClock(plan Report) (responseClock, error) {
	var c responseClock
	bad := func(what string) (responseClock, error) {
		return responseClock{}, fmt.Errorf("timing: inconsistent report %s", what)
	}
	if plan.SchemaVersion != SchemaVersion {
		return bad("schema_version")
	}
	now, err := cidelta.ParseUTCInstant(plan.EvaluatedAt)
	if err != nil {
		return bad("evaluated_at")
	}
	c.now = now
	if plan.Timing.StartedAt != nil {
		start, err := cidelta.ParseUTCInstant(*plan.Timing.StartedAt)
		if err != nil {
			return bad("started_at")
		}
		c.start = &start
	}
	if plan.Tier == TierEmergency && (c.start == nil || plan.Timing.Deadline == nil ||
		*plan.Timing.Deadline != formatTime(c.start.Add(EmergencyCeiling))) {
		return bad("deadline")
	}

	closed := plan.State == StateClosed
	if closed != (plan.Status == StatusEffective) || closed != (plan.Effective.Status == EffectiveVerified) {
		return bad("closure")
	}
	if closed {
		if plan.Effective.VerifiedAt == nil {
			return bad("closure")
		}
		fixed, err := cidelta.ParseUTCInstant(*plan.Effective.VerifiedAt)
		if err != nil || fixed.After(now) || (c.start != nil && fixed.Before(*c.start)) {
			return bad("verified_at")
		}
		c.fixedAt = &fixed
	}
	return c, nil
}

// seconds measures from the actual start. It is nil when either end is
// unknown or the start still lies in the future.
func (c responseClock) seconds(at *time.Time) *int64 {
	if c.start == nil || at == nil || at.Before(*c.start) {
		return nil
	}
	s := int64(at.Sub(*c.start) / time.Second)
	return &s
}

// readEvents validates a record against the report it claims to describe.
// Errors name fields and never repeat values of the record.
func (c responseClock) readEvents(plan Report, baseSHA256 string, e *Events) (action, mitigated *time.Time, err error) {
	fail := func(reason string) (*time.Time, *time.Time, error) {
		return nil, nil, errors.New("events: " + reason)
	}
	t := plan.Target
	switch {
	case e.SchemaVersion != EventsSchemaVersion:
		return fail("unsupported schema_version")
	case !digestPattern.MatchString(baseSHA256) || e.BaseSHA256 != baseSHA256:
		return fail("base_sha256 does not match the baseline")
	case t.Name == "" || e.Ecosystem != t.Ecosystem || e.Name != t.Name || e.From != t.From || e.Advisory != t.Advisory:
		return fail("scope does not match the report")
	case c.start == nil || c.start.After(c.now):
		return fail("the response has not started")
	case e.StartedAt != *plan.Timing.StartedAt:
		return fail("started_at does not match the actual response start")
	case (e.MitigationVerifiedAt == "") != (e.MitigationEvidenceSHA256 == ""):
		return fail("mitigation_verified_at and mitigation_evidence_sha256 go together")
	case e.MitigationEvidenceSHA256 != "" && !digestPattern.MatchString(e.MitigationEvidenceSHA256):
		return fail("mitigation_evidence_sha256 must be a lowercase SHA-256 digest")
	case !validCount(e.OperatorPrompts):
		return fail("operator_prompts is out of range")
	case !validCount(e.RepeatedDecisions):
		return fail("repeated_decisions is out of range")
	}

	if action, err = c.eventTime(e.FirstActionAt); err != nil {
		return fail("first_action_at " + err.Error())
	}
	if mitigated, err = c.eventTime(e.MitigationVerifiedAt); err != nil {
		return fail("mitigation_verified_at " + err.Error())
	}
	// A first action cannot follow a protection it should have led to.
	if action != nil {
		if mitigated != nil && action.After(*mitigated) {
			return fail("first_action_at is after mitigation_verified_at")
		}
		if c.fixedAt != nil && action.After(*c.fixedAt) {
			return fail("first_action_at is after the verified fix")
		}
	}
	return action, mitigated, nil
}

func (c responseClock) eventTime(value string) (*time.Time, error) {
	if value == "" {
		return nil, nil
	}
	at, err := cidelta.ParseUTCInstant(value)
	if err != nil {
		return nil, errors.New("must be a UTC time in whole seconds")
	}
	if at.Before(*c.start) || at.After(c.now) {
		return nil, errors.New("is outside the response")
	}
	return &at, nil
}

func validCount(n *int) bool { return n == nil || (*n >= 0 && *n <= MaxEventCount) }

func copyInt(n *int) *int {
	if n == nil {
		return nil
	}
	v := *n
	return &v
}
