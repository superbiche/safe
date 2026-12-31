package maintenance

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/relais"
	"github.com/superbiche/safe/internal/reuse"
	"github.com/superbiche/safe/internal/sas"
)

const maxLock = 32 << 20

func lock(dir, eco string) ([]byte, error) {
	file := map[string]string{"npm": "package-lock.json", "composer": "composer.lock"}[eco]
	if file == "" {
		return nil, errors.New("expected npm or composer")
	}
	return read(filepath.Join(dir, file), maxLock, false)
}

func (r Runner) inventory(dir, eco string) (reuse.Resident, error) {
	raw, err := lock(dir, eco)
	if err != nil {
		return reuse.Resident{}, err
	}
	if _, err := cidelta.Archives(raw, eco); err != nil {
		return reuse.Resident{}, err
	}
	inv, _, err := reuse.ObserveResident(r.Host.Roots.Data, dir, eco, raw)
	return inv, err
}

type decision struct {
	relais.Report
	Resident     *reuse.Resident     `json:"resident,omitempty"`
	Baseline     string              `json:"baseline"`
	RetainedAt   string              `json:"baseline_retained_at,omitempty"`
	KeyID        string              `json:"key_id,omitempty"`
	Snapshot     string              `json:"snapshot_sha256,omitempty"`
	BaseSHA256   string              `json:"base_sha256,omitempty"`
	HeadSHA256   string              `json:"head_sha256,omitempty"`
	Coverage     []string            `json:"coverage_gaps"`
	Missing      []sas.Target        `json:"missing_observations,omitempty"`
	Prompts      int                 `json:"observer_prompts"`
	Staged       int                 `json:"staged_occurrences"`
	Measurements relais.Measurements `json:"measurements"`
}

func (r Runner) responsePolicy(path string, requireScripts bool) (relais.Policy, error) {
	raw, err := read(path, sas.MaxDocument, false)
	if err != nil {
		return relais.Policy{}, err
	}
	p, err := relais.ParsePolicy(raw)
	if err != nil {
		return relais.Policy{}, err
	}
	var members map[string]json.RawMessage
	if json.Unmarshal(raw, &members) != nil || members["observed_version"] != nil || members["verified_at"] != nil {
		return relais.Policy{}, errors.New("use a service inventory and smoke result for verification")
	}
	// Omitted execution plans cannot be interpreted as no scripts running.
	if requireScripts && p.Scripts == nil {
		return relais.Policy{}, errors.New("provide the planned scripts explicitly, including [] for none")
	}
	host, err := r.policy()
	if err != nil {
		return relais.Policy{}, err
	}
	p.CooldownDays = max(host.CooldownDays, p.CooldownDays)
	p.Enforce = p.Enforce || host.SecurityFix == projectlane.SecurityFixEnforce
	return p, nil
}

// Lock membership is insufficient for optional dependencies. Ask reuse for
// every copy of the exact scoped identity, including nested and aliased ones.
func targetLocations(entries []cidelta.Archive, p relais.Policy, version string) []string {
	if p.Ecosystem != cidelta.EcosystemNPM || p.Name == "" || version == "" {
		return nil
	}
	var paths []string
	for _, entry := range entries {
		if entry.Name == p.Name && entry.Version == version {
			paths = append(paths, entry.Path)
		}
	}
	return paths
}

func (r Runner) baseline(o options, p relais.Policy, base []byte, entries []cidelta.Archive) (reuse.Resident, string, error) {
	current, known, err := reuse.ObserveResident(r.Host.Roots.Data, o["project"], p.Ecosystem, base, targetLocations(entries, p, p.From)...)
	if err != nil {
		return current, "unmeasured", err
	}
	if o["baseline"] == "" {
		if known {
			return current, "reuse", nil
		}
		return current, "unmeasured", errors.New("missing_trusted_inventory")
	}
	var previous reuse.Resident
	raw, err := read(o["baseline"], sas.MaxDocument, false)
	if err != nil || sas.Decode(raw, &previous) != nil || current != previous {
		return current, "unmeasured", errors.New("resident_inventory_mismatch")
	}
	return current, "deployment", nil
}

// Service verification is a separate trusted input from the deployment
// system. A policy or a proposed lockfile cannot claim a rollout. Compare
// the measured live bytes with the exact deployment that passed smoke tests.
type smoke struct {
	SchemaVersion int            `json:"schema_version"`
	Outcome       string         `json:"outcome"`
	VerifiedAt    string         `json:"verified_at"`
	Inventory     reuse.Resident `json:"inventory"`
}

func (r Runner) service(o options, p *relais.Policy, head []byte) error {
	if o["service"] == "" {
		return nil
	}
	var result smoke
	raw, err := read(o["smoke"], sas.MaxDocument, false)
	if err != nil || sas.Decode(raw, &result) != nil || result.SchemaVersion != 1 || result.Outcome != "passed" || p.To == "" {
		return errors.New("unverified_smoke_result")
	}
	entries, err := cidelta.Archives(head, p.Ecosystem)
	if err != nil {
		return errors.New("unsupported_inventory")
	}
	paths := targetLocations(entries, *p, p.To)
	if p.Ecosystem == cidelta.EcosystemNPM && len(paths) == 0 {
		return errors.New("service_target_not_installed")
	}
	observed, _, err := reuse.ObserveResident(r.Host.Roots.Data, o["service"], p.Ecosystem, head, paths...)
	if err != nil || observed != result.Inventory {
		return errors.New("service_inventory_mismatch")
	}
	at, err := cidelta.ParseUTCInstant(result.VerifiedAt)
	if err != nil || at.After(r.Origin.Clock()) || r.Origin.Clock().Sub(at) > relais.MaxEvidenceAge {
		return errors.New("invalid_service_observation_time")
	}
	// The complete candidate lock and every installed package matched. Verify
	// that the selected version was actually observed at all target locations.
	p.ObservedVersion, p.VerifiedAt = p.To, result.VerifiedAt
	return nil
}

func (r Runner) plan(ctx context.Context, o options) (decision, error) {
	p, err := r.responsePolicy(o["policy"], true)
	if err != nil {
		return decision{}, err
	}
	d, err := r.compare(o, p)
	if err != nil {
		return decision{}, err
	}
	var events *relais.Events
	if path := o["events"]; path != "" {
		raw, err := read(path, sas.MaxDocument, false)
		events = new(relais.Events)
		if err != nil || sas.Decode(raw, events) != nil {
			return decision{}, errors.New("invalid trusted response events")
		}
		// The trusted response record states the outcome. Re-read the
		// referenced evidence so a missing file cannot count as protection.
		if events.MitigationEvidenceSHA256 != "" || o["mitigation"] != "" {
			proof, err := read(o["mitigation"], sas.MaxDocument, false)
			if err != nil || len(proof) == 0 || sas.Digest(proof) != events.MitigationEvidenceSHA256 {
				return decision{}, errors.New("missing or mismatched mitigation evidence")
			}
		}
	}
	d.Measurements, err = relais.Measure(d.Report, d.BaseSHA256, events)
	if err != nil {
		return decision{}, err
	}
	if o["deployment"] == "in-place" && o["service"] == "" && (d.Status == relais.StatusReady || d.Status == relais.StatusNeedsReview) {
		if err := r.retain(ctx, o, p, d); err != nil {
			if ctx.Err() != nil {
				return decision{}, ctx.Err()
			}
			return decision{}, errors.New("cannot retain predeployment measurement, check the installed lock and private cache")
		}
		d.RetainedAt = d.EvaluatedAt
	}
	return d, nil
}

func (r Runner) compare(o options, p relais.Policy) (decision, error) {
	var err error
	d := decision{Baseline: "unmeasured", Coverage: []string{}}
	incomplete := func(reason string) (decision, error) {
		d.Coverage = append(d.Coverage, reason)
		report, err := relais.Incomplete(p, r.Origin.Clock(), reason)
		d.Report = report
		return d, err
	}
	inPlace := o["deployment"] == "in-place"
	restoring := inPlace && o["service"] != ""
	if inPlace && (p.Name == "" || p.To == "") {
		return decision{}, errors.New("in-place verification requires an exact target name, from and to")
	}
	var base []byte
	if !restoring {
		base, err = lock(o["project"], p.Ecosystem)
		if err != nil {
			return incomplete("installed_lock_unavailable")
		}
		d.BaseSHA256 = sas.Digest(base)
	}
	head := base
	if o["head"] != "" {
		head, err = read(o["head"], maxLock, false)
		if err != nil {
			return incomplete("candidate_lock_unavailable")
		}
	} else if p.To != "" || p.Name == "" {
		return incomplete("missing_candidate_lock")
	}
	d.HeadSHA256 = sas.Digest(head)
	var before beforeDeployment
	if restoring {
		var resident reuse.Resident
		before, resident, err = r.restore(o, p, d.HeadSHA256)
		if err != nil {
			return incomplete(err.Error())
		}
		base = before.Lock
		d.BaseSHA256, d.Baseline, d.Resident, d.RetainedAt = resident.LockSHA256, "retained", &resident, before.MeasuredAt
	} else {
		entries, err := cidelta.Archives(base, p.Ecosystem)
		if err != nil {
			return incomplete("unsupported_inventory")
		}
		current, provenance, err := r.baseline(o, p, base, entries)
		if current.SchemaVersion != 0 {
			d.Resident = &current
		}
		if err != nil {
			return incomplete(err.Error())
		}
		d.Baseline = provenance
	}
	if o["bundle"] == "" {
		return incomplete("missing_sas_observation")
	}
	verified, err := r.verify(o)
	if err != nil {
		return incomplete("unverified_or_expired_sas_observation")
	}
	d.KeyID, d.Snapshot = verified.KeyID(), verified.Digest()
	if err := r.service(o, &p, head); err != nil {
		return incomplete(err.Error())
	}
	if restoring {
		if before.KeyID != d.KeyID {
			return incomplete("predeployment_signer_mismatch")
		}
		if p.VerifiedAt < before.MeasuredAt {
			return incomplete("smoke_before_predeployment_measurement")
		}
	}
	now := r.Origin.Clock()
	binding, err := verified.BindStaged(base, head, now, p.DisclosedAt, r.Blocked, o["archives"])
	if err != nil {
		if errors.Is(err, sas.ErrMissingObservation) {
			d.Missing = verified.Missing(r.Origin.Public, base, head)
		}
		return incomplete(err.Error())
	}
	d.Staged = binding.Staged
	d.Coverage = append(d.Coverage, binding.Delta.Reasons...)
	report, err := relais.Plan(relais.Input{Policy: p, Delta: binding.Delta, Evidence: binding.Evidence, Now: now,
		SocketDisabled: r.SocketDisabled != nil && r.SocketDisabled(p.Ecosystem)})
	if err != nil {
		return incomplete("unmeasured_comparison")
	}
	d.Report = report
	return d, nil
}
