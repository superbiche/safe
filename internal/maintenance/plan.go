package maintenance

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/relais"
	"github.com/superbiche/safe/internal/reuse"
	"github.com/superbiche/safe/internal/sas"
)

const maxLock = 32 << 20

var inventoryDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

func lockName(eco string) string {
	return map[string]string{"npm": "package-lock.json", "composer": "composer.lock"}[eco]
}

func lock(dir, eco string) ([]byte, error) {
	file := lockName(eco)
	if file == "" {
		return nil, errors.New("expected npm or composer")
	}
	return read(filepath.Join(dir, file), maxLock, false)
}

func (r Runner) inventory(dir, eco string) (reuse.Resident, error) {
	return r.inventoryForProfile(dir, eco, "")
}

func (r Runner) inventoryForProfile(dir, eco, profile string) (reuse.Resident, error) {
	if !reuse.ValidProfile(eco, profile) {
		return reuse.Resident{}, errors.New("use --profile production or, for npm with --legacy-peer-deps, production-legacy-peers")
	}
	raw, err := lock(dir, eco)
	if err != nil {
		return reuse.Resident{}, err
	}
	if _, err := cidelta.Archives(raw, eco); err != nil {
		return reuse.Resident{}, err
	}
	current, err := reuse.ObserveInstallation(r.Host.Roots.Data, dir, eco, profile, raw)
	return current.Resident, err
}

type decision struct {
	relais.Report
	Resident      *reuse.Resident     `json:"resident,omitempty"`
	Baseline      string              `json:"baseline"`
	RetainedAt    string              `json:"baseline_retained_at,omitempty"`
	Predeployment *beforeDeployment   `json:"predeployment,omitempty"`
	KeyID         string              `json:"key_id,omitempty"`
	Snapshot      string              `json:"snapshot_sha256,omitempty"`
	BaseSHA256    string              `json:"base_sha256,omitempty"`
	HeadSHA256    string              `json:"head_sha256,omitempty"`
	Coverage      []string            `json:"coverage_gaps"`
	Missing       []sas.Target        `json:"missing_observations,omitempty"`
	Prompts       int                 `json:"observer_prompts"`
	Staged        int                 `json:"staged_occurrences"`
	Measurements  relais.Measurements `json:"measurements"`
}

func (r Runner) responsePolicy(path string, requireScripts bool) (relais.Policy, error) {
	raw, err := read(path, sas.MaxDocument, false)
	if err != nil {
		return relais.Policy{}, err
	}
	return r.parseResponsePolicy(raw, requireScripts)
}

func (r Runner) parseResponsePolicy(raw []byte, requireScripts bool) (relais.Policy, error) {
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

// A required baseline copy proves exposure independently of an optional
// sibling. Without such an anchor keep requiring every optional target.
// Return the required measurements and any optional siblings separately.
func targetLocations(entries []cidelta.Archive, p relais.Policy, version, profile string) (required, siblings []string) {
	if p.Ecosystem != cidelta.EcosystemNPM || p.Name == "" || version == "" {
		return nil, nil
	}
	for _, entry := range entries {
		if entry.Name == p.Name && entry.Version == version && (profile == "" || !entry.Dev) {
			if entry.Optional {
				siblings = append(siblings, entry.Path)
			} else {
				required = append(required, entry.Path)
			}
		}
	}
	if len(required) == 0 {
		return siblings, nil
	}
	return required, siblings
}

// A physical child cannot be installed beneath a missing package. Only
// exempt optional siblings known absent with their parent at both
// measurements. The required copy must have passed the manifest check.
func verifiedSiblings(paths []string, d cidelta.Deployment) bool {
	for _, path := range paths {
		if !d.AbsentHead[path] {
			continue
		}
		i := strings.LastIndex(path, "/node_modules/")
		if i < 0 || !d.AbsentBase[path] || !d.AbsentBase[path[:i]] || !d.AbsentHead[path[:i]] {
			return false
		}
	}
	return true
}

// An optional npm occurrence can be absent while the lock is valid.
// Composer only admits complete installs of the selected profile.
func absentLocations(current reuse.Installation, entries []cidelta.Archive) map[string]bool {
	if current.Ecosystem != cidelta.EcosystemNPM {
		return nil
	}
	var absent map[string]bool
	for _, entry := range entries {
		if current.Locations[entry.Path] || current.Profile != "" && entry.Dev {
			continue
		}
		if absent == nil {
			absent = map[string]bool{}
		}
		absent[entry.Path] = true
	}
	return absent
}

func deploymentInventory(path, eco string) (reuse.Resident, error) {
	var previous reuse.Resident
	raw, err := read(path, sas.MaxDocument, false)
	if err != nil || sas.Decode(raw, &previous) != nil || previous.SchemaVersion != 1 || previous.Ecosystem != eco || previous.Files <= 0 ||
		!inventoryDigest.MatchString(previous.LockSHA256) || !inventoryDigest.MatchString(previous.ManifestSHA256) ||
		!reuse.ValidProfile(eco, previous.Profile) {
		return reuse.Resident{}, errors.New("invalid_predeployment_inventory")
	}
	return previous, nil
}

func (r Runner) baseline(o options, p relais.Policy, base []byte, entries []cidelta.Archive) (reuse.Installation, string, error) {
	var previous reuse.Resident
	if path := o["baseline"]; path != "" {
		var err error
		previous, err = deploymentInventory(path, p.Ecosystem)
		if err != nil {
			return reuse.Installation{}, "unmeasured", errors.New("resident_inventory_mismatch")
		}
	}
	required, _ := targetLocations(entries, p, p.From, previous.Profile)
	current, err := reuse.ObserveInstallation(r.Host.Roots.Data, o["project"], p.Ecosystem, previous.Profile, base, required...)
	if err != nil {
		return current, "unmeasured", err
	}
	if o["baseline"] == "" {
		if current.Known {
			return current, "reuse", nil
		}
		return current, "unmeasured", errors.New("missing_trusted_inventory")
	}
	if current.Resident != previous {
		return current, "unmeasured", errors.New("resident_inventory_mismatch")
	}
	return current, "deployment", nil
}

// Service verification is a separate trusted input from the deployment
// system. A policy or a proposed lockfile cannot claim a rollout. Compare
// the measured live bytes with the exact deployment that passed smoke tests.
type smoke struct {
	SchemaVersion int               `json:"schema_version"`
	Outcome       string            `json:"outcome"`
	VerifiedAt    string            `json:"verified_at"`
	Inventory     reuse.Resident    `json:"inventory"`
	Predeployment *beforeDeployment `json:"predeployment,omitempty"`
}

func (r Runner) readSmoke(o options, p relais.Policy) (smoke, error) {
	if o["service"] == "" {
		return smoke{}, nil
	}
	var result smoke
	raw, err := read(o["smoke"], sas.MaxDocument, false)
	if err != nil || sas.Decode(raw, &result) != nil || result.SchemaVersion != 1 || result.Outcome != "passed" || p.To == "" ||
		(o["deployment"] != "in-place" && result.Predeployment != nil) {
		return smoke{}, errors.New("unverified_smoke_result")
	}
	at, err := cidelta.ParseUTCInstant(result.VerifiedAt)
	now := r.Origin.Clock()
	if err != nil || at.After(now) || now.Sub(at) > relais.MaxEvidenceAge {
		return smoke{}, errors.New("invalid_service_observation_time")
	}
	return result, nil
}

func (r Runner) service(o options, p *relais.Policy, head []byte, result smoke, profile string, deployment *cidelta.Deployment) error {
	if o["service"] == "" {
		return nil
	}
	entries, err := cidelta.Archives(head, p.Ecosystem)
	if err != nil {
		return errors.New("unsupported_inventory")
	}
	paths, siblings := targetLocations(entries, *p, p.To, profile)
	if p.Ecosystem == cidelta.EcosystemNPM && len(paths) == 0 {
		return errors.New("service_target_not_installed")
	}
	observed, err := reuse.ObserveInstallation(r.Host.Roots.Data, o["service"], p.Ecosystem, profile, head, paths...)
	if err != nil || observed.Resident != result.Inventory {
		return errors.New("service_inventory_mismatch")
	}
	deployment.AbsentHead = absentLocations(observed, entries)
	if !verifiedSiblings(siblings, *deployment) {
		return errors.New("service_inventory_mismatch")
	}
	// The complete candidate lock and every installed package matched. Verify
	// that the selected version was observed in the deployed target scope.
	p.ObservedVersion, p.VerifiedAt = p.To, result.VerifiedAt
	return nil
}

func (r Runner) plan(ctx context.Context, o options) (decision, error) {
	p, err := r.responsePolicy(o["policy"], true)
	if err != nil {
		return decision{}, err
	}
	events, err := readEvents(o)
	if err != nil {
		return decision{}, err
	}
	return r.compare(ctx, o, p, events)
}

func readEvents(o options) (*relais.Events, error) {
	var events *relais.Events
	if path := o["events"]; path != "" {
		raw, err := read(path, sas.MaxDocument, false)
		events = new(relais.Events)
		if err != nil || sas.Decode(raw, events) != nil {
			return nil, errors.New("invalid trusted response events")
		}
		// The trusted response record states the outcome. Re-read the
		// referenced evidence so a missing file cannot count as protection.
		if events.MitigationEvidenceSHA256 != "" || o["mitigation"] != "" {
			proof, err := read(o["mitigation"], sas.MaxDocument, false)
			if err != nil || len(proof) == 0 || sas.Digest(proof) != events.MitigationEvidenceSHA256 {
				return nil, errors.New("missing or mismatched mitigation evidence")
			}
		}
	}
	return events, nil
}

func (r Runner) compare(ctx context.Context, o options, p relais.Policy, events *relais.Events) (decision, error) {
	var err error
	d := decision{Baseline: "unmeasured", Coverage: []string{}}
	measure := func() (decision, error) {
		m, err := relais.Measure(d.Report, d.BaseSHA256, events)
		d.Measurements = m
		return d, err
	}
	incomplete := func(reason string) (decision, error) {
		d.Coverage = append(d.Coverage, reason)
		report, err := relais.Incomplete(p, r.Origin.Clock(), reason)
		if err != nil {
			return decision{}, err
		}
		d.Report = report
		return measure()
	}
	inPlace := o["deployment"] == "in-place"
	restoring := inPlace && o["service"] != ""
	if inPlace && (p.Name == "" || p.To == "") {
		return decision{}, errors.New("in-place verification requires an exact target name, from and to")
	}
	var base []byte
	var resident reuse.Resident
	if restoring {
		resident, err = deploymentInventory(o["baseline"], p.Ecosystem)
		if err != nil {
			return incomplete(err.Error())
		}
		// The trusted inventory still identifies this incident if the lock
		// backup or smoke result goes missing. Keep its response clock.
		d.BaseSHA256 = resident.LockSHA256
	} else {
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
	result, err := r.readSmoke(o, p)
	if err != nil {
		return incomplete(err.Error())
	}
	before := result.Predeployment
	var deployment cidelta.Deployment
	if restoring {
		base, err = r.restore(o, &p, resident, d.HeadSHA256, before)
		if err != nil {
			return incomplete(err.Error())
		}
		d.Baseline, d.Resident, d.RetainedAt = "retained", &resident, before.MeasuredAt
		deployment.AbsentBase = before.Absent
	} else {
		entries, err := cidelta.Archives(base, p.Ecosystem)
		if err != nil {
			return incomplete("unsupported_inventory")
		}
		current, provenance, err := r.baseline(o, p, base, entries)
		if current.SchemaVersion != 0 {
			d.Resident = &current.Resident
		}
		if err != nil {
			return incomplete(err.Error())
		}
		d.Baseline = provenance
		deployment.AbsentBase = absentLocations(current, entries)
	}
	deployment.Production = d.Resident.Profile != ""
	if o["bundle"] == "" && o["feed"] == "" {
		return incomplete("missing_sas_observation")
	}
	verified, err := r.verify(ctx, o)
	if err != nil {
		if ctx.Err() != nil {
			return decision{}, ctx.Err()
		}
		return incomplete(observationGap(err))
	}
	d.KeyID, d.Snapshot = verified.KeyID(), verified.Digest()
	if err := r.service(o, &p, head, result, d.Resident.Profile, &deployment); err != nil {
		return incomplete(err.Error())
	}
	var projectionGap string
	if o["service"] == "" && p.Ecosystem == cidelta.EcosystemNPM {
		if o["head"] == "" {
			deployment.AbsentHead = deployment.AbsentBase
		} else {
			deployment.AbsentHead, err = reuse.ProjectNPMOmissions(base, head, d.Resident.Profile, deployment.AbsentBase)
			if err != nil {
				// Check both complete locks for malice and integrity even when
				// the candidate cannot describe a consistent installation.
				projectionGap = "inconsistent_npm_graph"
				if deployment.Production {
					projectionGap = "inconsistent_production_graph"
				}
			}
		}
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
	binding, err := verified.BindDeployment(base, head, now, p.DisclosedAt, r.Blocked, o["archives"], deployment)
	if err != nil {
		if errors.Is(err, sas.ErrMissingObservation) {
			d.Missing = verified.Missing(r.Origin.Public, base, head)
		}
		return incomplete(err.Error())
	}
	d.Staged = binding.Staged
	d.Coverage = append(d.Coverage, binding.Delta.Reasons...)
	input := relais.Input{Policy: p, Delta: binding.Delta, Evidence: binding.Evidence, Now: now, Presence: &binding.Presence,
		SocketDisabled: r.SocketDisabled != nil && r.SocketDisabled(p.Ecosystem)}
	if projectionGap != "" {
		input.LocalGaps = append(input.LocalGaps, projectionGap)
	}
	if p.Name != "" {
		name := p.Name
		if p.Ecosystem == cidelta.EcosystemComposer {
			name = strings.ToLower(name)
		}
		if !binding.Presence.Base[projectlane.Identity{Name: name, Version: p.From}] {
			input.LocalGaps = append(input.LocalGaps, "target_not_installed")
		}
		if p.To != "" && !binding.Presence.Head[projectlane.Identity{Name: name, Version: p.To}] {
			input.LocalGaps = append(input.LocalGaps, "target_not_in_deployment")
		}
	}
	d.Coverage = append(d.Coverage, input.LocalGaps...)
	d.Report, err = relais.Plan(input)
	if err != nil {
		return incomplete("unmeasured_comparison")
	}
	if !inPlace || restoring || (d.Status != relais.StatusReady && d.Status != relais.StatusNeedsReview) {
		return measure()
	}
	// A rejected event record must leave no retained lock or measurement.
	if _, err := measure(); err != nil {
		return decision{}, err
	}
	record, err := r.retain(ctx, o, p, d, deployment.AbsentBase)
	if err != nil {
		if ctx.Err() != nil {
			return decision{}, ctx.Err()
		}
		const gap = "baseline_not_retained"
		d.Coverage = append(d.Coverage, gap)
		input.LocalGaps = []string{gap}
		d.Report, err = relais.Plan(input)
		if err != nil {
			return decision{}, err
		}
		return measure()
	}
	d.Predeployment, d.RetainedAt = record, record.MeasuredAt
	return d, nil
}
