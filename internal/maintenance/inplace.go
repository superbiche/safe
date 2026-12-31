package maintenance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/relais"
	"github.com/superbiche/safe/internal/reuse"
	"github.com/superbiche/safe/internal/sas"
)

// Only an explicitly requested in-place plan may retain a measured baseline.
// The caller cannot supply a path for the record. It has no install authority,
// and saving a new one requires the original installed tree to match again.
type beforeDeployment struct {
	SchemaVersion int    `json:"schema_version"`
	Scope         string `json:"scope"`
	MeasuredAt    string `json:"measured_at"`
	KeyID         string `json:"key_id"`
	Lock          []byte `json:"lock"`
}

// Version 2 also proves that the scoped baseline npm occurrences were
// physically present. An older measurement cannot establish that fact.
const deploymentRecordVersion = 2

func deploymentScope(o options, p relais.Policy, baseline reuse.Resident, head string) (string, error) {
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
	raw, err := json.Marshal(struct {
		Project  string
		Policy   relais.Policy
		Baseline reuse.Resident
		Head     string
	}{dir, p, baseline, head})
	if err != nil {
		return "", err
	}
	return sas.Digest(raw), nil
}

func (r Runner) retain(ctx context.Context, o options, p relais.Policy, d decision) error {
	base, err := lock(o["project"], p.Ecosystem)
	if err != nil || d.Resident == nil || sas.Digest(base) != d.BaseSHA256 || d.Resident.LockSHA256 != d.BaseSHA256 {
		return errors.New("installed lock changed before retention")
	}
	scope, err := deploymentScope(o, p, *d.Resident, d.HeadSHA256)
	if err != nil {
		return err
	}
	cache := r.Host.Roots.Cache
	if err = os.MkdirAll(cache, 0700); err != nil {
		return err
	}
	dir := filepath.Join(cache, "relais")
	root, err := privateDirectory(dir, "local deployment evidence")
	if err != nil {
		return err
	}
	defer root.Close()
	record := beforeDeployment{SchemaVersion: deploymentRecordVersion, Scope: scope, MeasuredAt: d.EvaluatedAt, KeyID: d.KeyID, Lock: base}
	data, err := jsonfile.Encode(record)
	if err != nil {
		return err
	}
	return publishFile(ctx, root, data, func(tmp string) error { return root.Rename(tmp, scope+".json") })
}

func (r Runner) restore(o options, p relais.Policy, head string) (beforeDeployment, reuse.Resident, error) {
	var zero beforeDeployment
	var baseline reuse.Resident
	bad := errors.New("missing_or_invalid_predeployment_measurement")
	raw, err := read(o["baseline"], sas.MaxDocument, false)
	if err != nil || sas.Decode(raw, &baseline) != nil || baseline.SchemaVersion != 1 || baseline.Ecosystem != p.Ecosystem || baseline.Files <= 0 {
		return zero, baseline, bad
	}
	scope, err := deploymentScope(o, p, baseline, head)
	if err != nil {
		return zero, baseline, bad
	}
	dir := filepath.Join(r.Host.Roots.Cache, "relais")
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return zero, baseline, bad
	}
	// Allow the original lock in base64 and the small record header.
	raw, err = read(filepath.Join(dir, scope+".json"), 4*((maxLock+2)/3)+4096, true)
	var record beforeDeployment
	if err != nil || json.Unmarshal(raw, &record) != nil || record.SchemaVersion != deploymentRecordVersion || record.Scope != scope ||
		len(record.Lock) > maxLock || sas.Digest(record.Lock) != baseline.LockSHA256 {
		return zero, baseline, bad
	}
	canonical, err := jsonfile.Encode(record)
	if err != nil || !bytes.Equal(raw, canonical) {
		return zero, baseline, bad
	}
	if _, err := cidelta.ParseUTCInstant(record.MeasuredAt); err != nil {
		return zero, baseline, bad
	}
	return record, baseline, nil
}
