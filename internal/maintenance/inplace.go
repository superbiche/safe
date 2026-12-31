package maintenance

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/relais"
	"github.com/superbiche/safe/internal/reuse"
	"github.com/superbiche/safe/internal/sas"
)

// The deployment system retains this measurement alongside its inventory
// and includes it in the trusted smoke result. The scope detects mix-ups.
// Neither a hash nor possession of a lock in the cache proves deployment.
type beforeDeployment struct {
	SchemaVersion int             `json:"schema_version"`
	Scope         string          `json:"scope_sha256"`
	MeasuredAt    string          `json:"measured_at"`
	KeyID         string          `json:"key_id"`
	CooldownDays  int             `json:"cooldown_days"`
	Enforce       bool            `json:"enforce"`
	Absent        map[string]bool `json:"absent_npm_locations,omitempty"`
}

// Older cache records cannot attest to the original installed occurrences.
const deploymentRecordVersion = 3

func deploymentScope(o options, p relais.Policy, baseline reuse.Resident, head string, record beforeDeployment) (string, error) {
	dir, err := filepath.Abs(o["project"])
	if err != nil {
		return "", err
	}
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		return "", err
	}
	if service := o["service"]; service != "" {
		a, err := os.Stat(dir)
		if err != nil {
			return "", err
		}
		b, err := os.Stat(service)
		if err != nil || !os.SameFile(a, b) {
			return "", errors.New("in-place service differs from project")
		}
	}
	host, err := os.Hostname()
	if err != nil || host == "" {
		return "", errors.New("cannot identify the deployment host")
	}
	// Bind the original age policy. Verify against the stricter settings of
	// the two calls without discarding evidence after a configuration change.
	p.CooldownDays, p.Enforce = record.CooldownDays, record.Enforce
	raw, err := json.Marshal(struct {
		Host, Project           string
		Policy                  relais.Policy
		Baseline                reuse.Resident
		Head, MeasuredAt, KeyID string
		Absent                  map[string]bool
	}{host, dir, p, baseline, head, record.MeasuredAt, record.KeyID, record.Absent})
	if err != nil {
		return "", err
	}
	return sas.Digest(raw), nil
}

func (r Runner) retain(ctx context.Context, o options, p relais.Policy, d decision, absent map[string]bool) (*beforeDeployment, error) {
	base, err := lock(o["project"], p.Ecosystem)
	if err != nil || d.Resident == nil || sas.Digest(base) != d.BaseSHA256 || d.Resident.LockSHA256 != d.BaseSHA256 {
		return nil, errors.New("installed lock changed before retention")
	}
	record := beforeDeployment{SchemaVersion: deploymentRecordVersion, MeasuredAt: d.EvaluatedAt, KeyID: d.KeyID, CooldownDays: p.CooldownDays, Enforce: p.Enforce}
	record.Absent = absent
	record.Scope, err = deploymentScope(o, p, *d.Resident, d.HeadSHA256, record)
	if err != nil {
		return nil, err
	}
	if path := o["baseline-lock"]; path != "" {
		current, err := os.Stat(filepath.Join(o["project"], lockName(p.Ecosystem)))
		if err != nil {
			return nil, err
		}
		backup, err := os.Stat(path)
		if err != nil || os.SameFile(current, backup) {
			return nil, errors.New("keep a separate original deployment lock")
		}
		if _, err := r.originalLock(path, d.BaseSHA256); err != nil {
			return nil, err
		}
		return &record, ctx.Err()
	}
	cache := r.Host.Roots.Cache
	if err = os.MkdirAll(cache, 0700); err != nil {
		return nil, err
	}
	root, err := privateDirectory(filepath.Join(cache, "relais"), "the original deployment lock")
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if err := publishFile(ctx, root, d.BaseSHA256+".lock", base); err != nil {
		return nil, err
	}
	return &record, nil
}

// Only the digest in the independently retained inventory is authoritative.
// A deployment system can supply its original lock after a cache eviction.
func (r Runner) originalLock(path, digest string) ([]byte, error) {
	var root *os.Root
	if path == "" {
		if !inventoryDigest.MatchString(digest) {
			return nil, errors.New("invalid_baseline_digest")
		}
		var err error
		root, err = openPrivateDirectory(filepath.Join(r.Host.Roots.Cache, "relais"), "the original deployment lock")
		if err != nil {
			return nil, errors.New("baseline_lock_unavailable")
		}
		defer root.Close()
		path = digest + ".lock"
	}
	raw, err := readAt(root, path, maxLock, root != nil)
	if err != nil {
		return nil, errors.New("baseline_lock_unavailable")
	}
	if sas.Digest(raw) != digest {
		return nil, errors.New("baseline_lock_mismatch")
	}
	return raw, nil
}

func (r Runner) restore(o options, p *relais.Policy, baseline reuse.Resident, head string, record *beforeDeployment) ([]byte, error) {
	if record == nil {
		return nil, errors.New("missing_predeployment_measurement")
	}
	if _, err := cidelta.ParseUTCInstant(record.MeasuredAt); err != nil || record.SchemaVersion != deploymentRecordVersion || record.CooldownDays < 0 || record.CooldownDays > relais.MaxCooldownDays {
		return nil, errors.New("invalid_predeployment_measurement")
	}
	scope, err := deploymentScope(o, *p, baseline, head, *record)
	if err != nil || record.Scope != scope {
		return nil, errors.New("predeployment_scope_mismatch")
	}
	p.CooldownDays = max(p.CooldownDays, record.CooldownDays)
	p.Enforce = p.Enforce || record.Enforce
	return r.originalLock(o["baseline-lock"], baseline.LockSHA256)
}
