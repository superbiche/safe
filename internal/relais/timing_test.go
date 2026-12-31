package relais

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

var (
	timingBase     = strings.Repeat("a", 64)
	timingEvidence = strings.Repeat("b", 64)
)

// eventsFor binds an otherwise empty record to rep.
func eventsFor(rep Report) *Events {
	return &Events{
		SchemaVersion: EventsSchemaVersion, BaseSHA256: timingBase,
		Ecosystem: rep.Target.Ecosystem, Name: rep.Target.Name, From: rep.Target.From,
		Advisory: rep.Target.Advisory, StartedAt: str(rep.Timing.StartedAt),
	}
}

// measure also proves that neither input is changed.
func measure(t *testing.T, rep Report, e *Events) Measurements {
	t.Helper()
	before := timingJSON(t, rep, e)
	m, err := Measure(rep, timingBase, e)
	if err != nil {
		t.Fatalf("Measure: %v", err)
	}
	eq(t, "inputs after Measure", timingJSON(t, rep, e), before)
	return m
}

func timingJSON(t *testing.T, v ...any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func secs(t *testing.T, what string, got *int64, want int64) {
	t.Helper()
	if got == nil || *got != want {
		t.Errorf("%s = %s, want %d", what, timingJSON(t, got), want)
	}
}

func unmeasured(t *testing.T, what string, got *int64) {
	t.Helper()
	if got != nil {
		t.Errorf("%s = %d, want none", what, *got)
	}
}

func objective(t *testing.T, m Measurements, want string) {
	t.Helper()
	if m.ProtectionObjective == nil || m.ProtectionObjective.Status != want {
		t.Errorf("objective = %s, want %s", timingJSON(t, m.ProtectionObjective), want)
	}
}

func TestMeasureEarlyDisclosureUsesTheActualStart(t *testing.T) {
	rep := immediateScenario("2026-01-09T12:00:00Z", "2026-01-08T10:00:00Z").plan(t)
	e := eventsFor(rep)
	e.FirstActionAt = "2026-01-08T10:05:00Z"
	m := measure(t, rep, e)
	eq(t, "started", str(m.StartedAt), "2026-01-08T10:00:00Z")
	secs(t, "elapsed", m.ElapsedSeconds, 7200)
	secs(t, "first action", m.FirstActionSeconds, 300)
	unmeasured(t, "protection", m.FirstProtectionSeconds)
	if m.ProtectionObjective != nil {
		t.Errorf("immediate tier has a protection objective: %+v", m.ProtectionObjective)
	}

	e.StartedAt = "2026-01-09T12:00:00Z" // the announcement
	if _, err := Measure(rep, timingBase, e); err == nil {
		t.Error("a predicted disclosure was accepted as the start")
	}
}

func TestMeasureBeforeDisclosureHasNoClock(t *testing.T) {
	rep := immediateScenario("2026-01-09T12:00:00Z", "").plan(t)
	eq(t, "measurements", measure(t, rep, nil), Measurements{})
	e := eventsFor(rep)
	for _, start := range []string{"", "2026-01-09T12:00:00Z"} {
		e.StartedAt = start
		if _, err := Measure(rep, timingBase, e); err == nil {
			t.Errorf("events accepted before the response started (%q)", start)
		}
	}
}

func TestMeasureMitigationIsIndependentFromTheFix(t *testing.T) {
	s := fixScenario()
	rep := s.plan(t)
	e := eventsFor(rep)
	prompts, repeated := 2, 0
	e.FirstActionAt, e.MitigationVerifiedAt = "2026-01-08T06:01:00Z", "2026-01-08T07:00:00Z"
	e.MitigationEvidenceSHA256, e.OperatorPrompts, e.RepeatedDecisions = timingEvidence, &prompts, &repeated
	m := measure(t, rep, e)
	secs(t, "first action", m.FirstActionSeconds, 60)
	secs(t, "mitigation", m.VerifiedMitigationSeconds, 3600)
	secs(t, "protection", m.FirstProtectionSeconds, 3600)
	unmeasured(t, "final fix", m.FinalFixSeconds)
	objective(t, m, ObjectiveMet)
	eq(t, "state", rep.State, StateOpen)
	eq(t, "evidence", str(m.MitigationEvidenceSHA256), timingEvidence)
	if m.OperatorPrompts == nil || *m.OperatorPrompts != 2 || m.RepeatedDecisions == nil || *m.RepeatedDecisions != 0 {
		t.Errorf("counts = %s", timingJSON(t, m))
	}

	// The later fix closes the response; the mitigation stays the first protection.
	s.policy.ObservedVersion, s.policy.VerifiedAt = "2.0.1", "2026-01-08T11:00:00Z"
	rep = s.plan(t)
	eq(t, "state", rep.State, StateClosed)
	m = measure(t, rep, e)
	secs(t, "protection", m.FirstProtectionSeconds, 3600)
	secs(t, "final fix", m.FinalFixSeconds, 5*3600)

	// A fix verified first is the first protection.
	e.MitigationVerifiedAt = "2026-01-08T11:30:00Z"
	m = measure(t, rep, e)
	secs(t, "mitigation", m.VerifiedMitigationSeconds, 5*3600+1800)
	secs(t, "protection", m.FirstProtectionSeconds, 5*3600)

	// Without a record only the report speaks, and no first action is inferred.
	m = measure(t, rep, nil)
	unmeasured(t, "first action", m.FirstActionSeconds)
	unmeasured(t, "mitigation", m.VerifiedMitigationSeconds)
	secs(t, "protection", m.FirstProtectionSeconds, 5*3600)
	secs(t, "final fix", m.FinalFixSeconds, 5*3600)

	e = eventsFor(rep)
	e.FirstActionAt = "2026-01-08T11:00:01Z"
	if _, err := Measure(rep, timingBase, e); err == nil {
		t.Error("a first action after the verified fix was accepted")
	}
}

func TestMeasureUnverifiedFixIsNotProtection(t *testing.T) {
	s := fixScenario()
	s.policy.ObservedVersion, s.policy.VerifiedAt = "2.0.0", "2026-01-08T11:00:00Z"
	rep := s.plan(t)
	eq(t, "effective", rep.Effective.Status, EffectiveMismatch)
	m := measure(t, rep, nil)
	unmeasured(t, "final fix", m.FinalFixSeconds)
	unmeasured(t, "protection", m.FirstProtectionSeconds)
	objective(t, m, ObjectivePending)
}

func TestMeasureEmergencyObjective(t *testing.T) {
	const deadline = "2026-01-08T12:00:00Z"
	for _, tc := range []struct{ name, now, mitigated, fixed, want string }{
		{"no protection at the deadline", deadline, "", "", ObjectivePending},
		{"overdue without protection", "2026-01-08T12:00:01Z", "", "", ObjectiveMissed},
		{"mitigated at the deadline, fix delayed", "2026-01-08T18:00:00Z", deadline, "", ObjectiveMet},
		{"mitigated late", "2026-01-08T18:00:00Z", "2026-01-08T12:00:01Z", "", ObjectiveMissed},
		{"mitigated in time, fixed late", "2026-01-08T18:00:00Z", "2026-01-06T12:00:00Z", "2026-01-08T17:00:00Z", ObjectiveMet},
		{"fixed late", "2026-01-08T18:00:00Z", "", "2026-01-08T17:00:00Z", ObjectiveMissed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := fixScenario()
			s.policy.ExposureAt = "2026-01-05T12:00:00Z"
			s.now, s.evaluated, s.captured = tc.now, tc.now, tc.now
			if tc.fixed != "" {
				s.policy.ObservedVersion, s.policy.VerifiedAt = "2.0.1", tc.fixed
			}
			rep := s.plan(t)
			e := eventsFor(rep)
			if tc.mitigated != "" {
				e.MitigationVerifiedAt, e.MitigationEvidenceSHA256 = tc.mitigated, timingEvidence
			}
			m := measure(t, rep, e)
			objective(t, m, tc.want)
			eq(t, "deadline", m.ProtectionObjective.Deadline, deadline)
			eq(t, "fix measured", m.FinalFixSeconds != nil, tc.fixed != "")
		})
	}
}

func TestMeasureWithoutEvidence(t *testing.T) {
	s := fixScenario()
	rep, err := Incomplete(s.policy, instant(t, testNow), "missing_sas_observation")
	if err != nil {
		t.Fatal(err)
	}
	// No baseline digest exists when the installed lockfile is unreadable.
	m, err := Measure(rep, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	secs(t, "elapsed", m.ElapsedSeconds, 6*3600)
	unmeasured(t, "protection", m.FirstProtectionSeconds)
	objective(t, m, ObjectivePending)
	if _, err := Measure(rep, "", &Events{SchemaVersion: EventsSchemaVersion}); err == nil {
		t.Error("events accepted without a baseline")
	}

	s.policy.ExposureAt = "2026-01-08T13:00:00Z" // after testNow
	rep = s.plan(t)
	m = measure(t, rep, nil)
	unmeasured(t, "elapsed before the start", m.ElapsedSeconds)
	if _, err := Measure(rep, timingBase, eventsFor(rep)); err == nil {
		t.Error("events accepted for a start in the future")
	}

	s.policy = Policy{Tier: TierRoutine, CooldownDays: 7, Ecosystem: s.policy.Ecosystem}
	eq(t, "routine measurements", measure(t, s.plan(t), nil), Measurements{})
}

func TestMeasureRejectsUnboundOrMalformedEvents(t *testing.T) {
	rep := fixScenario().plan(t)
	count := func(n int) *int { return &n }
	for name, edit := range map[string]func(*Events){
		"schema":              func(e *Events) { e.SchemaVersion = 2 },
		"baseline":            func(e *Events) { e.BaseSHA256 = timingEvidence },
		"ecosystem":           func(e *Events) { e.Ecosystem = "composer" },
		"name":                func(e *Events) { e.Name = "other" },
		"from":                func(e *Events) { e.From = "1.9.0" },
		"advisory":            func(e *Events) { e.Advisory = "DEMO-2026-0002" },
		"stale start":         func(e *Events) { e.StartedAt = "2026-01-01T06:00:00Z" },
		"missing start":       func(e *Events) { e.StartedAt = "" },
		"action before start": func(e *Events) { e.FirstActionAt = "2026-01-08T05:59:59Z" },
		"action in future":    func(e *Events) { e.FirstActionAt = "2026-01-08T12:00:01Z" },
		"action not UTC":      func(e *Events) { e.FirstActionAt = "2026-01-08T09:00:00+01:00" },
		"action fraction":     func(e *Events) { e.FirstActionAt = "2026-01-08T09:00:00.5Z" },
		"action after mitigation": func(e *Events) {
			e.FirstActionAt, e.MitigationVerifiedAt = "2026-01-08T09:00:01Z", "2026-01-08T09:00:00Z"
			e.MitigationEvidenceSHA256 = timingEvidence
		},
		"mitigation before start": func(e *Events) {
			e.MitigationVerifiedAt, e.MitigationEvidenceSHA256 = "2026-01-08T05:00:00Z", timingEvidence
		},
		"mitigation in future": func(e *Events) {
			e.MitigationVerifiedAt, e.MitigationEvidenceSHA256 = "2026-01-08T13:00:00Z", timingEvidence
		},
		"mitigation without evidence": func(e *Events) { e.MitigationVerifiedAt = "2026-01-08T09:00:00Z" },
		"evidence without mitigation": func(e *Events) { e.MitigationEvidenceSHA256 = timingEvidence },
		"uppercase evidence": func(e *Events) {
			e.MitigationVerifiedAt, e.MitigationEvidenceSHA256 = "2026-01-08T09:00:00Z", strings.ToUpper(timingEvidence)
		},
		"free text evidence": func(e *Events) {
			e.MitigationVerifiedAt, e.MitigationEvidenceSHA256 = "2026-01-08T09:00:00Z", "secret-text"
		},
		"negative prompts":   func(e *Events) { e.OperatorPrompts = count(-1) },
		"excessive prompts":  func(e *Events) { e.OperatorPrompts = count(MaxEventCount + 1) },
		"negative decisions": func(e *Events) { e.RepeatedDecisions = count(-1) },
	} {
		t.Run(name, func(t *testing.T) {
			e := eventsFor(rep)
			if _, err := Measure(rep, timingBase, e); err != nil {
				t.Fatalf("control: %v", err)
			}
			edit(e)
			m, err := Measure(rep, timingBase, e)
			if err == nil {
				t.Fatal("accepted")
			}
			if strings.Contains(err.Error(), "secret-text") {
				t.Errorf("error repeats the record: %v", err)
			}
			eq(t, "measurements", m, Measurements{})
		})
	}
}

func TestMeasureRejectsInconsistentReports(t *testing.T) {
	s := fixScenario()
	s.policy.ObservedVersion, s.policy.VerifiedAt = "2.0.1", "2026-01-08T11:00:00Z"
	for name, edit := range map[string]func(*Report){
		"schema":              func(r *Report) { r.SchemaVersion = 2 },
		"evaluated_at":        func(r *Report) { r.EvaluatedAt = "" },
		"start":               func(r *Report) { r.Timing.StartedAt = nil },
		"moved deadline":      func(r *Report) { r.Timing.Deadline = r.Timing.StartedAt },
		"closed unverified":   func(r *Report) { r.Effective.Status = EffectiveUnverified },
		"open verified":       func(r *Report) { r.State = StateOpen },
		"closed without time": func(r *Report) { r.Effective.VerifiedAt = nil },
		"fix before start":    func(r *Report) { r.Effective.VerifiedAt = optionalString("2026-01-08T05:00:00Z") },
		"fix in future":       func(r *Report) { r.Effective.VerifiedAt = optionalString("2026-01-08T13:00:00Z") },
	} {
		t.Run(name, func(t *testing.T) {
			rep := s.plan(t)
			edit(&rep)
			if _, err := Measure(rep, timingBase, nil); err == nil {
				t.Error("accepted")
			}
		})
	}
}

func TestEventsJSONContract(t *testing.T) {
	zero := 0
	full := Events{1, "b", "e", "n", "f", "a", "s", "fa", "m", "d", &zero, &zero}
	raw := timingJSON(t, full)
	want := `[{"schema_version":1,"base_sha256":"b","ecosystem":"e","name":"n","from":"f","advisory":"a","started_at":"s",` +
		`"first_action_at":"fa","mitigation_verified_at":"m","mitigation_evidence_sha256":"d","operator_prompts":0,"repeated_decisions":0}]`
	eq(t, "events", raw, want)
	var back []Events
	if err := json.Unmarshal([]byte(raw), &back); err != nil || len(back) != 1 || !reflect.DeepEqual(back[0], full) {
		t.Errorf("round trip = %+v, %v", back, err)
	}
	if got := timingJSON(t, Events{}); strings.Contains(got, "mitigation") || strings.Contains(got, "prompts") {
		t.Errorf("absent optional members are emitted: %s", got)
	}
}
