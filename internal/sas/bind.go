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
	Presence cidelta.Presence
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
	return v.BindDeployment(base, head, now, disclosedAt, blocked, dir, cidelta.Deployment{})
}

// BindDeployment authenticates every locked occurrence before selecting
// installed locations for the comparison. Omission never grants an exception
// from an archive, source, digest, blocklist or signal check.
func (v Verified) BindDeployment(base, head []byte, now time.Time, disclosedAt string, blocked LocalBlock, dir string, deployment cidelta.Deployment) (Binding, error) {
	var root *os.Root
	if dir != "" {
		if v.snapshot.Ecosystem != cidelta.EcosystemComposer {
			return Binding{}, errors.New("archives_require_composer")
		}
		var err error
		root, err = os.OpenRoot(dir)
		if err != nil {
			return Binding{}, errors.New("unavailable_archive_directory")
		}
		defer root.Close()
	}
	return v.bind(base, head, now, disclosedAt, blocked, root, deployment, nil)
}

func (v Verified) bind(base, head []byte, now time.Time, disclosedAt string, blocked LocalBlock, root *os.Root, deployment cidelta.Deployment, subset *ComposerSubset) (Binding, error) {
	if err := v.CheckTime(now, disclosedAt); err != nil {
		return Binding{}, err
	}
	if blocked == nil {
		return Binding{}, errors.New("local_blocklist_unreadable")
	}
	s := v.snapshot
	byID := map[projectlane.Identity]Result{}
	aliases := s.aliases()
	for _, r := range s.Results {
		if a := r.Artifact; a != nil {
			byID[projectlane.Identity{Name: a.Name, Version: a.Version}] = r
		}
	}
	ev := cidelta.Evidence{
		SchemaVersion: cidelta.EvidenceSchemaVersion, Ecosystem: s.Ecosystem,
		BaseSHA256: Digest(base), HeadSHA256: Digest(head), EvaluatedAt: timestamp(now),
		Producer: cidelta.Producer{Name: "sas-" + v.keyID, RunID: v.digest},
		// The scanner may have completed later without repeating OSV.
		// Date shared evidence from the earliest part of the batch.
		AdvisorySnapshot: cidelta.AdvisorySnapshot{BaseID: v.digest, HeadID: v.digest, CapturedAt: s.StartedAt},
		Identities:       []cidelta.IdentityReading{},
	}
	seen := map[projectlane.Identity]bool{}
	presence := cidelta.Presence{Base: map[projectlane.Identity]bool{}, Head: map[projectlane.Identity]bool{}}
	measured := map[cidelta.Archive]string{}
	locks := [2][]byte{base, head}
	var selected [2][]cidelta.Archive
	if subset != nil {
		var err error
		selected, err = subset.entries(locks, byID, blocked)
		if err != nil {
			return Binding{}, err
		}
	}
	for i, raw := range locks {
		present := presence.Base
		if i == 1 {
			present = presence.Head
		}
		archives := selected[i]
		if subset == nil {
			var err error
			archives, err = cidelta.Archives(raw, s.Ecosystem)
			if err != nil {
				return Binding{}, fmt.Errorf("inventory_%d: %w", i, err)
			}
		}
		for _, entry := range archives {
			key := projectlane.Identity{Name: entry.Name, Version: entry.Version}
			r, ok := byID[key]
			if !ok {
				return Binding{}, ErrMissingObservation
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
			// A second copy can be present even when the first is absent.
			if deployment.Includes(entry, i == 1) {
				present[key] = true
			}
			if seen[key] {
				continue
			}
			local, err := checkLocalBlocks(blocked, s.Ecosystem, key, aliases)
			if err != nil {
				return Binding{}, errors.New("local_blocklist_unreadable")
			}
			ev.Identities = append(ev.Identities, r.LocalReading(local))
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
	delta, err := cidelta.ObserveDeployment(cidelta.Options{BaseBytes: base, HeadBytes: head, BaseProvided: true, HeadProvided: true,
		BaseStatus: cidelta.BaseStatusCompared, EvaluatedAt: ev.EvaluatedAt, Format: s.Ecosystem, Evidence: &ev, EvidenceProvided: true}, measured, deployment)
	if err != nil {
		return Binding{}, err
	}
	return Binding{Evidence: ev, Delta: delta, Staged: len(measured), Presence: presence}, nil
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
	ReleaseCounts
	Candidates []Candidate `json:"candidates"`
}

type Candidate struct {
	Name          string    `json:"name"`
	Version       string    `json:"version,omitempty"`
	NPMOptionalOf string    `json:"npm_optional_of,omitempty"`
	NPMInstallAs  string    `json:"npm_install_as,omitempty"`
	NPMGroup      *NPMGroup `json:"npm_group,omitempty"`
	EligibleAt    string    `json:"normal_age_at,omitempty"`
	Checks        string    `json:"checks"`
	LocalBlock    bool      `json:"local_block"`
	HasFindings   bool      `json:"has_findings"`
	CoverageGaps  []string  `json:"coverage_gaps"`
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
	report.ReleaseCounts = v.snapshot.Counts()
	aliases := v.snapshot.aliases()
	for _, r := range v.snapshot.Results {
		c := Candidate{Name: r.Request.Name, Version: r.Request.Version, Checks: r.Gap, CoverageGaps: []string{r.Gap}}
		if r.Request.NPMOptionalOf != "" {
			c.NPMOptionalOf, c.NPMInstallAs, c.Version = r.Request.NPMOptionalOf, r.Request.installKey(), r.NPMOptionalVersion
		}
		if a := r.Artifact; a != nil {
			local, err := checkLocalBlocks(blocked, a.Ecosystem, releaseID(a), aliases)
			if err != nil {
				return Report{}, errors.New("local_blocklist_unreadable")
			}
			published, _ := cidelta.ParseUTCInstant(a.PublishedAt)
			c.EligibleAt = timestamp(published.AddDate(0, 0, policy.CooldownDays))
			c.Version = a.Version
			c.LocalBlock = local
			c.summarize(*r.Signals)
		}
		report.Candidates = append(report.Candidates, c)
	}
	report.summarizeOptionals()
	return report, nil
}

// Findings and gaps are independent. In particular a missing score
// cannot mask an advisory in the compact output.
func (c *Candidate) summarize(s cidelta.SignalReadings) {
	c.CoverageGaps = []string{}
	for _, check := range []struct{ name, status string }{
		{"osv", s.OSV.Status}, {"grype", s.Grype.Status}, {"socket", s.Socket.Status}, {"blocklist", s.Blocklist.Status},
	} {
		if check.status != cidelta.CoverageComplete {
			c.CoverageGaps = append(c.CoverageGaps, check.name+":"+check.status)
		}
	}
	malware := func(hit cidelta.AdvisoryHit) bool { return hit.Malware }
	if db := s.Packagist; db != nil && db.Status != cidelta.CoverageComplete {
		c.CoverageGaps = append(c.CoverageGaps, cidelta.SignalPackagist+":"+db.Status)
	}
	hits := s.Advisories()
	blocked := c.LocalBlock || s.Blocklist.Matched || slices.Contains(s.Socket.Reasons, cidelta.SocketKnownMalware) ||
		slices.ContainsFunc(hits, malware)
	c.HasFindings = blocked || len(hits) > 0 || s.Socket.Finding == cidelta.SocketFindingAdverse
	switch {
	case blocked:
		c.Checks = "blocked"
	case c.HasFindings:
		c.Checks = "findings"
	case len(c.CoverageGaps) > 0:
		c.Checks = "incomplete"
	default:
		c.Checks = "complete"
	}
}
