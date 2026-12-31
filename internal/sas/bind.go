package sas

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/sas/catalog"
)

// LocalBlock checks the consumer's own blocklist, which can change after
// collection or differ from the producer's.
type LocalBlock func(ecosystem, name string) (bool, error)

// Binding is local to one comparison. No lockfile or project inventory is
// sent to the origin and unrelated watches do not enter the comparison.
type Binding struct {
	Evidence cidelta.Evidence
	Delta    cidelta.Report
	Staged   int
}

func (v Verified) Bind(base, head []byte, now time.Time, disclosedAt string, blocked LocalBlock) (Binding, error) {
	return v.BindStaged(base, head, now, disclosedAt, blocked, "")
}

// CheckTime is repeated after local inventory checks. A pre-disclosure
// observation has to be renewed regardless of its original expiry.
func (v Verified) CheckTime(now time.Time, disclosedAt string) error {
	s := v.snapshot
	expires, err := cidelta.ParseUTCInstant(s.ExpiresAt)
	if err != nil || !now.Before(expires) || timestamp(now) < s.EvaluatedAt {
		return errors.New("unusable_sas_snapshot")
	}
	if disclosedAt != "" {
		at, err := cidelta.ParseUTCInstant(disclosedAt)
		if err != nil || at.After(now) || s.StartedAt < disclosedAt {
			return errors.New("recheck_after_disclosure")
		}
	}
	return nil
}

// BindStaged also checks the bytes of an explicit local Composer archive
// directory. No lockfile-provided path is ever passed to the filesystem.
func (v Verified) BindStaged(base, head []byte, now time.Time, disclosedAt string, blocked LocalBlock, dir string) (Binding, error) {
	if err := v.CheckTime(now, disclosedAt); err != nil {
		return Binding{}, err
	}
	if blocked == nil {
		return Binding{}, errors.New("local_blocklist_unreadable")
	}
	s := v.snapshot
	byID := map[projectlane.Identity]Result{}
	for _, r := range s.Results {
		if a := r.Artifact; a != nil {
			byID[projectlane.Identity{Name: a.Name, Version: a.Version}] = r
		}
	}
	ev := cidelta.Evidence{
		SchemaVersion: cidelta.EvidenceSchemaVersion, Ecosystem: s.Ecosystem,
		BaseSHA256: Digest(base), HeadSHA256: Digest(head), EvaluatedAt: timestamp(now),
		Producer:         cidelta.Producer{Name: "sas-" + v.keyID, RunID: v.digest},
		AdvisorySnapshot: cidelta.AdvisorySnapshot{BaseID: v.digest, HeadID: v.digest, CapturedAt: s.EvaluatedAt},
		Identities:       []cidelta.IdentityReading{},
	}
	seen := map[projectlane.Identity]bool{}
	measured := map[cidelta.Archive]string{}
	var root *os.Root
	if dir != "" {
		if s.Ecosystem != cidelta.EcosystemComposer {
			return Binding{}, errors.New("archives_require_composer")
		}
		var err error
		root, err = os.OpenRoot(dir)
		if err != nil {
			return Binding{}, errors.New("unavailable_archive_directory")
		}
		defer root.Close()
	}
	for i, raw := range [][]byte{base, head} {
		archives, err := cidelta.Archives(raw, s.Ecosystem)
		if err != nil {
			return Binding{}, fmt.Errorf("inventory_%d: %w", i, err)
		}
		for _, entry := range archives {
			key := projectlane.Identity{Name: entry.Name, Version: entry.Version}
			r, ok := byID[key]
			if !ok {
				return Binding{}, errors.New("missing_artifact_observation")
			}
			// An alias or a nested copy can refer to a different source. Check each
			// occurrence before deduplicating the identity's advisory readings.
			if entry.Source != r.Artifact.Source || entry.Integrity != "" && entry.Integrity != r.Artifact.Integrity {
				return Binding{}, errors.New("artifact_source_or_integrity_mismatch")
			}
			if root != nil {
				if !seen[key] && catalog.CheckArchive(root, catalog.Release(*r.Artifact)) != nil {
					return Binding{}, errors.New("unverified_staged_archive")
				}
				measured[entry] = r.Artifact.SHA256
			} else if entry.Integrity == "" {
				return Binding{}, errors.New("missing_integrity")
			}
			if seen[key] {
				continue
			}
			local, err := blocked(s.Ecosystem, entry.Name)
			if err != nil {
				return Binding{}, errors.New("local_blocklist_unreadable")
			}
			id := r.Reading()
			if local {
				id.Signals.Blocklist.Matched = true
				id.Signals.Blocklist.Reasons = append([]string{"local_blocklist"}, id.Signals.Blocklist.Reasons...)
			}
			ev.Identities = append(ev.Identities, id)
			seen[key] = true
		}
	}
	// Validate the actual serialized adapter contract, including all required
	// non-null fields, before handing it to the observer.
	raw, err := json.Marshal(ev)
	if err != nil {
		return Binding{}, err
	}
	ev, err = cidelta.ParseEvidence(raw)
	if err != nil {
		return Binding{}, errors.New("invalid_bound_evidence")
	}
	delta, err := cidelta.ObserveWithArchives(cidelta.Options{BaseBytes: base, HeadBytes: head, BaseProvided: true, HeadProvided: true,
		BaseStatus: cidelta.BaseStatusCompared, EvaluatedAt: ev.EvaluatedAt, Format: s.Ecosystem, Evidence: &ev, EvidenceProvided: true}, measured)
	if err != nil {
		return Binding{}, err
	}
	return Binding{Evidence: ev, Delta: delta, Staged: len(measured)}, nil
}

// Report is a pre-selection feed. Only the normal age for the host is
// computed here. A priority flag can change ordering but never this time.
type Report struct {
	SchemaVersion int                       `json:"schema_version"`
	Mode          string                    `json:"mode"`
	KeyID         string                    `json:"key_id"`
	Digest        string                    `json:"snapshot_sha256"`
	HostPolicy    projectlane.ReleasePolicy `json:"host_policy"`
	Snapshot      Snapshot                  `json:"snapshot"`
	Candidates    []Candidate               `json:"candidates"`
}

type Candidate struct {
	Name       string `json:"name"`
	Version    string `json:"version,omitempty"`
	EligibleAt string `json:"normal_age_at,omitempty"`
	Checks     string `json:"checks"`
	LocalBlock bool   `json:"local_block"`
}

func (v Verified) Report(policy projectlane.ReleasePolicy, blocked LocalBlock) (Report, error) {
	if v.digest == "" || blocked == nil || policy.CooldownDays < 0 || policy.CooldownDays > projectlane.MaxCooldownDays {
		return Report{}, errors.New("invalid observation or policy")
	}
	// A consumer may annotate a report. Never share mutable fields of
	// the verified statement with code that can later bind a project.
	body, err := canonical(v.snapshot)
	if err != nil || Digest(body) != v.digest {
		return Report{}, errors.New("changed verified observation")
	}
	report := Report{SchemaVersion: Schema, Mode: "observer", KeyID: v.keyID, Digest: v.digest, HostPolicy: policy}
	if err := json.Unmarshal(body, &report.Snapshot); err != nil {
		return Report{}, err
	}
	for _, r := range v.snapshot.Results {
		c := Candidate{Name: r.Request.Name, Version: r.Request.Version, Checks: r.Gap}
		if a := r.Artifact; a != nil {
			local, err := blocked(a.Ecosystem, a.Name)
			if err != nil {
				return Report{}, errors.New("local_blocklist_unreadable")
			}
			published, _ := cidelta.ParseUTCInstant(a.PublishedAt)
			c.EligibleAt = timestamp(published.AddDate(0, 0, policy.CooldownDays))
			c.Version = a.Version
			c.LocalBlock = local
			c.Checks = coverage(*r.Signals, local)
		}
		report.Candidates = append(report.Candidates, c)
	}
	return report, nil
}

func coverage(s cidelta.SignalReadings, blocked bool) string {
	for _, advisories := range [][]cidelta.AdvisoryHit{s.OSV.Advisories, s.Grype.Advisories} {
		if slices.ContainsFunc(advisories, func(hit cidelta.AdvisoryHit) bool { return hit.Malware }) {
			return "blocked"
		}
	}
	switch {
	case blocked || s.Blocklist.Matched || slices.Contains(s.Socket.Reasons, cidelta.SocketKnownMalware):
		return "blocked"
	case s.OSV.Status != cidelta.CoverageComplete || s.Grype.Status != cidelta.CoverageComplete || s.Socket.Status != cidelta.CoverageComplete || s.Blocklist.Status != cidelta.CoverageComplete:
		return "incomplete"
	case len(s.OSV.Advisories)+len(s.Grype.Advisories) > 0 || s.Socket.Finding == cidelta.SocketFindingAdverse:
		return "findings"
	default:
		return "complete"
	}
}
