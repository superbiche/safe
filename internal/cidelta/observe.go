package cidelta

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/lockdiff"
	"github.com/superbiche/safe/internal/projectlane"
)

// Observe runs one offline, read-only, deterministic lockfile comparison and
// optional evidence binding, returning a versioned Report.
//
// An error is returned only for invalid caller parameters (such as a malformed
// evaluated_at timestamp or unknown base_status / format selector). Unsupported
// lockfiles, missing bases, unbound evidence, and coverage gaps return a valid
// Report with Status == StatusUnmeasured and explicit Reasons.
func Observe(opts Options) (Report, error) {
	return ObserveWithArchives(opts, nil)
}

// ObserveWithArchives is for Relais after hashing staged Composer archives
// against a signed snapshot. The standalone observer has no such input. The
// original locks, their digests and their change keys are never rewritten.
func ObserveWithArchives(opts Options, measured map[Archive]string) (Report, error) {
	return observe(opts, measured, nil)
}

// observe checks the full locks. A deployment narrows only the comparison
// that follows; nil compares every locked occurrence.
func observe(opts Options, measured map[Archive]string, deployment *Deployment) (Report, error) {
	evalTime, err := ParseUTCInstant(opts.EvaluatedAt)
	if err != nil {
		return Report{}, fmt.Errorf("evaluated_at: %w", err)
	}

	baseStatus := opts.BaseStatus
	if baseStatus == "" {
		baseStatus = BaseStatusCompared
	}
	switch baseStatus {
	case BaseStatusCompared, BaseStatusMissing, BaseStatusFailed, BaseStatusInapplicable:
	default:
		return Report{}, fmt.Errorf("unsupported base_status %q", baseStatus)
	}

	requestedFormat := opts.Format
	if requestedFormat == "" {
		requestedFormat = FormatAuto
	}
	switch requestedFormat {
	case FormatAuto, EcosystemNPM, EcosystemComposer:
	default:
		return Report{}, fmt.Errorf("unsupported format %q", requestedFormat)
	}

	report := Report{
		SchemaVersion: SchemaVersion,
		Mode:          "observer",
		Status:        StatusUnmeasured,
		Finding:       FindingUnmeasured,
		Reasons:       []string{},
		BaseStatus:    baseStatus,
		Format:        FormatUnsupported,
		EvaluatedAt:   opts.EvaluatedAt,
		Evidence: EvidenceReport{
			Status:  EvidenceStatusMissing,
			Reasons: []string{},
		},
		Introduced: []IntroducedRow{},
		Removed:    []RemovedRow{},
	}

	if opts.BaseProvided {
		report.BaseSHA256 = sha256Hex(opts.BaseBytes)
	}
	if opts.HeadProvided {
		report.HeadSHA256 = sha256Hex(opts.HeadBytes)
	}

	// Never fall back to comparing against an empty lockfile when base is
	// missing, failed or inapplicable.
	if baseStatus != BaseStatusCompared {
		if opts.HeadProvided {
			headParsed, headFmt, _ := parseLockfile(opts.HeadBytes, "head", requestedFormat, opts.RegistryHosts)
			report.HeadFormat = headFmt
			report.Format = headFmt
			report.Ecosystem = headParsed.Ecosystem
		}
		if opts.EvidenceProvided {
			report.Evidence.Status = EvidenceStatusUnbound
			report.Evidence.Reasons = []string{"base_" + baseStatus}
		} else {
			report.Evidence.Reasons = []string{"missing_evidence"}
		}
		report.Reasons = []string{"base_" + baseStatus}
		return report, nil
	}

	if !opts.BaseProvided || !opts.HeadProvided {
		return Report{}, fmt.Errorf("both base and head lockfile bytes are required when base_status is compared")
	}

	baseParsed, baseFmt, baseErr := parseLockfile(opts.BaseBytes, "base", requestedFormat, opts.RegistryHosts)
	headParsed, headFmt, headErr := parseLockfile(opts.HeadBytes, "head", requestedFormat, opts.RegistryHosts)
	report.BaseFormat = baseFmt
	report.HeadFormat = headFmt

	if baseErr != "" || headErr != "" {
		if baseFmt != "" && baseFmt == headFmt {
			report.Format = baseFmt
		}
		if baseErr != "" {
			report.Reasons = append(report.Reasons, baseErr)
		}
		if headErr != "" {
			report.Reasons = append(report.Reasons, headErr)
		}
		if opts.EvidenceProvided {
			report.Evidence.Status = EvidenceStatusUnbound
			report.Evidence.Reasons = []string{"unreadable_lockfile_input"}
		} else {
			report.Evidence.Reasons = []string{"missing_evidence"}
		}
		report.Reasons = dedupSorted(report.Reasons)
		return report, nil
	}

	if baseParsed.Ecosystem != headParsed.Ecosystem {
		report.Format = FormatUnsupported
		report.Reasons = []string{"incompatible_lockfile_formats"}
		if opts.EvidenceProvided {
			report.Evidence.Status = EvidenceStatusUnbound
			report.Evidence.Reasons = []string{"incompatible_lockfile_formats"}
		} else {
			report.Evidence.Reasons = []string{"missing_evidence"}
		}
		return report, nil
	}

	report.Ecosystem = headParsed.Ecosystem
	if report.Ecosystem == EcosystemComposer && len(measured) != 0 {
		baseParsed.attachDigests(measured)
		headParsed.attachDigests(measured)
	}
	if baseFmt == headFmt {
		report.Format = headFmt
	} else {
		report.Format = FormatNPMMixed
	}

	var topUnmeasured []string
	var topAdverse []string

	if localChanged := workspaceLocalsChanged(baseParsed.Locals, headParsed.Locals); localChanged {
		topUnmeasured = append(topUnmeasured, "unsupported_workspace_local_change")
	}

	// Layout support is a property of both inputs, including unchanged
	// entries and removals. Check it before discarding equal occurrences.
	for _, inventory := range []parsedLockfile{baseParsed, headParsed} {
		for _, occ := range inventory.Occurrences {
			if reason := occ.structuralGap(); reason != "" {
				topUnmeasured = append(topUnmeasured, reason)
			}
		}
	}

	baseCompared, headCompared := baseParsed, headParsed
	var omittedProblems []string
	if deployment != nil {
		if err := deployment.check(baseParsed, headParsed); err != nil {
			return Report{}, err
		}
		omittedProblems = deployment.omittedChanges(baseParsed, headParsed)
		topAdverse = append(topAdverse, omittedProblems...)
		baseCompared = baseParsed.deployed(*deployment, false)
		headCompared = headParsed.deployed(*deployment, true)
	}

	// Compute deterministic occurrence diff.
	changes, removed := diffOccurrences(baseCompared, headCompared)
	report.Removed = removed

	// Bind optional trusted CI evidence.
	evidenceBound := false
	snapshotComparable := false
	evidenceIndex := map[projectlane.Identity]*IdentityReading{}
	databases := []string{SignalOSV, SignalGrype}

	if !opts.EvidenceProvided || opts.Evidence == nil {
		report.Evidence = EvidenceReport{
			Status:  EvidenceStatusMissing,
			Reasons: []string{"missing_evidence"},
		}
		topUnmeasured = append(topUnmeasured, "missing_evidence")
	} else {
		ev := opts.Evidence
		bindReasons := checkEvidenceBinding(ev, report, evalTime, baseParsed, headParsed)
		snapshotComparable = ev.AdvisorySnapshot.BaseID == ev.AdvisorySnapshot.HeadID
		report.Evidence = EvidenceReport{
			Producer: &Producer{
				Name:  ev.Producer.Name,
				RunID: ev.Producer.RunID,
			},
			AdvisorySnapshot: &SnapshotReport{
				BaseID:     ev.AdvisorySnapshot.BaseID,
				HeadID:     ev.AdvisorySnapshot.HeadID,
				CapturedAt: ev.AdvisorySnapshot.CapturedAt,
				Comparable: snapshotComparable,
			},
			Reasons: []string{},
		}
		if len(bindReasons) > 0 {
			report.Evidence.Status = EvidenceStatusUnbound
			report.Evidence.Reasons = dedupSorted(bindReasons)
			topUnmeasured = append(topUnmeasured, bindReasons...)
		} else {
			report.Evidence.Status = EvidenceStatusBound
			evidenceBound = true
			if len(ev.Identities) > 0 && ev.Identities[0].Signals.Packagist != nil {
				databases = append(databases, SignalPackagist)
			}
			for i := range ev.Identities {
				id := projectlane.Identity{Name: ev.Identities[i].Name, Version: ev.Identities[i].Version}
				evidenceIndex[id] = &ev.Identities[i]
			}
			if deployment != nil && (omittedUnread(baseParsed, baseCompared, evidenceIndex) || omittedUnread(headParsed, headCompared, evidenceIndex)) {
				topUnmeasured = append(topUnmeasured, "omitted_identity_missing_from_evidence")
			}
			if !snapshotComparable {
				report.Evidence.Reasons = []string{"advisory_snapshot_mismatch"}
				topUnmeasured = append(topUnmeasured, "advisory_snapshot_mismatch")
			}
		}
	}

	// Evaluate every introduced occurrence deterministically.
	for _, ch := range changes {
		row, rowUnmeasured, rowAdverse := evaluateOccurrence(
			ch, evalTime, baseCompared, headCompared, opts.EvidenceProvided, evidenceBound, snapshotComparable, evidenceIndex, databases,
		)
		report.Introduced = append(report.Introduced, row)
		topUnmeasured = append(topUnmeasured, rowUnmeasured...)
		topAdverse = append(topAdverse, rowAdverse...)
	}

	if len(topUnmeasured) > 0 {
		report.Status = StatusUnmeasured
		if len(topAdverse) > 0 {
			report.Finding = FindingAdverse
		} else {
			report.Finding = FindingUnmeasured
		}
		report.Reasons = dedupSorted(append(topUnmeasured, omittedProblems...))
	} else if len(topAdverse) > 0 {
		report.Status = StatusObserved
		report.Finding = FindingAdverse
		report.Reasons = dedupSorted(topAdverse)
	} else {
		report.Status = StatusObserved
		report.Finding = FindingClear
		report.Reasons = []string{}
	}

	return report, nil
}

type occurrenceChange struct {
	head         lockOccurrence
	old          lockOccurrence
	hasOld       bool
	movedSection bool
	reason       string
}

func diffOccurrences(base, head parsedLockfile) ([]occurrenceChange, []RemovedRow) {
	headPaths := make([]string, 0, len(head.Occurrences))
	for p := range head.Occurrences {
		headPaths = append(headPaths, p)
	}
	sort.Strings(headPaths)

	matchedBasePaths := make(map[string]struct{}, len(base.Occurrences))
	changes := make([]occurrenceChange, 0)

	for _, p := range headPaths {
		h := head.Occurrences[p]
		old, hasOld := base.Occurrences[p]
		movedSection := false
		if !hasOld && head.Ecosystem == EcosystemComposer {
			if prevs := base.ByName[h.Name]; len(prevs) == 1 {
				old = prevs[0]
				hasOld = true
				movedSection = true
			}
		}
		if hasOld {
			matchedBasePaths[old.Path] = struct{}{}
		}

		changeReason, changed := classifyOccurrenceChange(old, hasOld, h, movedSection)
		if !changed {
			continue
		}
		changes = append(changes, occurrenceChange{
			head:         h,
			old:          old,
			hasOld:       hasOld,
			movedSection: movedSection,
			reason:       changeReason,
		})
	}

	basePaths := make([]string, 0, len(base.Occurrences))
	for p := range base.Occurrences {
		if _, matched := matchedBasePaths[p]; !matched {
			basePaths = append(basePaths, p)
		}
	}
	sort.Strings(basePaths)

	removed := make([]RemovedRow, 0, len(basePaths))
	for _, p := range basePaths {
		b := base.Occurrences[p]
		removed = append(removed, RemovedRow{
			Name:    b.Name,
			Alias:   b.Alias,
			Path:    b.Path,
			Section: b.Section,
			Dev:     b.Dev,
			Version: b.Version,
		})
	}
	return changes, removed
}

func classifyOccurrenceChange(old lockOccurrence, hasOld bool, head lockOccurrence, movedSection bool) (string, bool) {
	if !hasOld {
		if head.ChangeKindHint != "" {
			return head.ChangeKindHint, true
		}
		return ChangeAdded, true
	}
	if old.Name != head.Name {
		return ChangePackageReplaced, true
	}
	srcChanged := old.SourceKey != head.SourceKey
	intChanged := old.IntegrityKey != head.IntegrityKey
	verChanged := old.Version != head.Version

	if !verChanged && !srcChanged && !intChanged && !movedSection {
		if old.Bundled != head.Bundled {
			return ChangeBundled, true
		}
		if old.Shrinkwrap != head.Shrinkwrap {
			return ChangeShrinkwrap, true
		}
		if old.UnsupportedReason != head.UnsupportedReason {
			return ChangeLayout, true
		}
		return "", false
	}
	if head.ChangeKindHint != "" {
		return head.ChangeKindHint, true
	}
	if movedSection {
		if verChanged {
			return ChangeSectionAndVersion, true
		}
		if srcChanged && intChanged {
			return ChangeSourceAndIntegrity, true
		}
		if srcChanged {
			return ChangeSource, true
		}
		if intChanged {
			return ChangeIntegrity, true
		}
		return ChangeSection, true
	}
	if verChanged {
		return ChangeVersion, true
	}
	if srcChanged && intChanged {
		return ChangeSourceAndIntegrity, true
	}
	if srcChanged {
		return ChangeSource, true
	}
	return ChangeIntegrity, true
}

func workspaceLocalsChanged(baseLocals, headLocals map[string]lockdiff.LocalPackage) bool {
	if len(baseLocals) != len(headLocals) {
		return true
	}
	for k, h := range headLocals {
		b, ok := baseLocals[k]
		if !ok || b.Name != h.Name || b.Version != h.Version {
			return true
		}
	}
	return false
}

func checkEvidenceBinding(ev *Evidence, report Report, evalTime time.Time, base, head parsedLockfile) []string {
	var reasons []string
	if ev.BaseSHA256 != report.BaseSHA256 {
		reasons = append(reasons, "evidence_base_sha256_mismatch")
	}
	if ev.HeadSHA256 != report.HeadSHA256 {
		reasons = append(reasons, "evidence_head_sha256_mismatch")
	}
	if ev.EvaluatedAt != report.EvaluatedAt {
		reasons = append(reasons, "evidence_evaluated_at_mismatch")
	}
	if ev.Ecosystem != report.Ecosystem {
		reasons = append(reasons, "evidence_ecosystem_mismatch")
	}
	if capturedAt, err := ParseUTCInstant(ev.AdvisorySnapshot.CapturedAt); err != nil || capturedAt.After(evalTime) {
		reasons = append(reasons, "advisory_snapshot_captured_after_evaluated_at")
	}

	known := make(map[projectlane.Identity]struct{}, len(base.Occurrences)+len(head.Occurrences))
	for _, occ := range base.Occurrences {
		if occ.Version != "" {
			known[occ.identity()] = struct{}{}
		}
	}
	for _, occ := range head.Occurrences {
		if occ.Version != "" {
			known[occ.identity()] = struct{}{}
		}
	}
	for _, id := range ev.Identities {
		key := projectlane.Identity{Name: id.Name, Version: id.Version}
		if _, ok := known[key]; !ok {
			reasons = append(reasons, "evidence_foreign_identity")
			break
		}
	}
	return reasons
}

func sameVersionProblem(reason string) string {
	switch reason {
	case ChangeSource:
		return "same_version_source_changed"
	case ChangeIntegrity:
		return "same_version_integrity_changed"
	case ChangeSourceAndIntegrity:
		return "same_version_source_and_integrity_changed"
	}
	return ""
}

func evaluateOccurrence(
	ch occurrenceChange,
	evalTime time.Time,
	base parsedLockfile,
	head parsedLockfile,
	evidenceProvided bool,
	evidenceBound bool,
	snapshotComparable bool,
	evidenceIndex map[projectlane.Identity]*IdentityReading,
	databases []string,
) (IntroducedRow, []string, []string) {
	h := ch.head
	row := IntroducedRow{
		Name:                 h.Name,
		Alias:                h.Alias,
		Path:                 h.Path,
		Section:              h.Section,
		Dev:                  h.Dev,
		Optional:             h.Optional,
		Version:              h.Version,
		ChangeReason:         ch.reason,
		Source:               h.SafeSource,
		SourceStatus:         h.SourceStatus,
		Integrity:            h.Integrity,
		Fixed:                []string{},
		IntroducedAdvisories: []string{},
		RemainingAdvisories:  []string{},
		CandidateAdvisories:  []string{},
		Finding:              FindingUnmeasured,
		FindingReasons:       []string{},
		Coverage:             make(map[string]string, len(AllSignals)),
		CoverageReasons:      map[string]string{},
	}

	if ch.hasOld {
		prev := ch.old.Version
		row.Previous = &prev
		if ch.old.Name != h.Name {
			row.PreviousName = ch.old.Name
		}
		if ch.movedSection {
			row.PreviousPath = ch.old.Path
		}
	}

	var adverseReasons []string
	var unmeasuredReasons []string
	var infoReasons []string

	// Lockfile entry structural and URL safety checks.
	if h.UnsupportedReason != "" {
		unmeasuredReasons = append(unmeasuredReasons, h.UnsupportedReason)
	}
	if h.SourceStatus == SourceMissing {
		unmeasuredReasons = append(unmeasuredReasons, "missing_source")
	} else if h.SourceStatus == SourceUnsafe {
		unmeasuredReasons = append(unmeasuredReasons, "unsafe_source_url")
	}
	if !h.HasIntegrity && h.UnsupportedReason != "unsupported_link_entry" {
		unmeasuredReasons = append(unmeasuredReasons, "missing_integrity")
	}

	// Same-version source or integrity mutation is an adverse supply-chain signal.
	if problem := sameVersionProblem(ch.reason); problem != "" {
		adverseReasons = append(adverseReasons, problem)
	}

	if !evidenceBound {
		evReason := "missing_evidence"
		if evidenceProvided {
			evReason = "unbound_evidence"
		}
		for _, sig := range AllSignals {
			row.Coverage[sig] = CoverageMissing
			row.CoverageReasons[sig] = evReason
		}
		unmeasuredReasons = append(unmeasuredReasons, evReason)
		return finalizeRow(row, adverseReasons, unmeasuredReasons, infoReasons)
	}

	candReading := evidenceIndex[h.identity()]

	// Registry publication time and deterministic age in seconds.
	if candReading == nil || candReading.PublishedAt == nil {
		unmeasuredReasons = append(unmeasuredReasons, "missing_published_at")
	} else {
		pubTime, err := ParseUTCInstant(*candReading.PublishedAt)
		if err != nil {
			unmeasuredReasons = append(unmeasuredReasons, "invalid_published_at")
		} else {
			pubCopy := *candReading.PublishedAt
			row.PublishedAt = &pubCopy
			age := int64(evalTime.Sub(pubTime).Seconds())
			if age < 0 {
				unmeasuredReasons = append(unmeasuredReasons, "published_at_after_evaluated_at")
			} else {
				row.AgeSeconds = &age
			}
		}
	}

	hasSameNamePred := ch.hasOld && ch.old.Name == h.Name
	versionChanged := hasSameNamePred && ch.old.Version != h.Version

	var predReading *IdentityReading
	if hasSameNamePred {
		predReading = evidenceIndex[ch.old.identity()]
	}

	var beforeSameNameReadings []*IdentityReading
	beforeSameNameAllComplete := true
	beforeSameNameOccs := base.ByName[h.Name]
	if !hasSameNamePred {
		for _, bOcc := range beforeSameNameOccs {
			r := evidenceIndex[bOcc.identity()]
			if !r.AdvisoriesComplete() {
				beforeSameNameAllComplete = false
			}
			if r != nil {
				beforeSameNameReadings = append(beforeSameNameReadings, r)
			}
		}
	}

	var afterOtherSameNameOccs []lockOccurrence
	for _, other := range head.ByName[h.Name] {
		if other.Path != h.Path {
			afterOtherSameNameOccs = append(afterOtherSameNameOccs, other)
		}
	}
	afterOtherSameNameAllComplete := true
	for _, other := range afterOtherSameNameOccs {
		r := evidenceIndex[other.identity()]
		if !r.AdvisoriesComplete() {
			afterOtherSameNameAllComplete = false
		}
	}

	// Collect readings for all other occurrences in head (for graph-wide disappearance).
	otherPaths := make([]string, 0, len(head.Occurrences))
	for p := range head.Occurrences {
		if p != h.Path {
			otherPaths = append(otherPaths, p)
		}
	}
	sort.Strings(otherPaths)
	var afterOtherReadings []*IdentityReading
	for _, p := range otherPaths {
		if r := evidenceIndex[head.Occurrences[p].identity()]; r != nil {
			afterOtherReadings = append(afterOtherReadings, r)
		}
	}

	// Aggregate advisory coverage across candidate, predecessor (if any),
	// baseline same-name occurrences (if newly added path), and other head
	// occurrences of the same package name.
	for _, sigName := range databases {
		status, reason := aggregateAdvisoryCoverage(
			sigName, candReading, hasSameNamePred, predReading,
			beforeSameNameOccs, evidenceIndex, afterOtherSameNameOccs,
		)
		row.Coverage[sigName] = status
		if status != CoverageComplete && reason != "" {
			row.CoverageReasons[sigName] = reason
		}
	}

	// Socket signal coverage and finding.
	if candReading == nil {
		row.Coverage[SignalSocket] = CoverageMissing
		row.CoverageReasons[SignalSocket] = "candidate_identity_missing_from_evidence"
	} else {
		sock := candReading.Signals.Socket
		row.Coverage[SignalSocket] = sock.Status
		if sock.Status != CoverageComplete {
			row.CoverageReasons[SignalSocket] = sock.Reason
		}
		if sock.Finding == SocketFindingAdverse {
			adverseReasons = append(adverseReasons, "socket_adverse")
			for _, r := range sock.Reasons {
				adverseReasons = append(adverseReasons, "socket:"+r)
			}
		}
	}

	// Blocklist signal coverage and match.
	if candReading == nil {
		row.Coverage[SignalBlocklist] = CoverageMissing
		row.CoverageReasons[SignalBlocklist] = "candidate_identity_missing_from_evidence"
	} else {
		bl := candReading.Signals.Blocklist
		row.Coverage[SignalBlocklist] = bl.Status
		if bl.Status != CoverageComplete {
			row.CoverageReasons[SignalBlocklist] = bl.Reason
		}
		if bl.Matched {
			adverseReasons = append(adverseReasons, "blocklist_matched")
			for _, r := range bl.Reasons {
				adverseReasons = append(adverseReasons, "blocklist:"+r)
			}
		}
	}

	// Compute comparable advisory delta (fixed, introduced, remaining, candidate).
	delta := computeAdvisoryDelta(advisoryDeltaInput{
		hasSameNamePred:               hasSameNamePred,
		versionChanged:                versionChanged,
		snapshotComparable:            snapshotComparable,
		candReading:                   candReading,
		predReading:                   predReading,
		beforeSameNameCount:           len(beforeSameNameOccs),
		beforeSameNameReadings:        beforeSameNameReadings,
		beforeSameNameAllComplete:     beforeSameNameAllComplete,
		afterOtherSameNameAllComplete: afterOtherSameNameAllComplete,
		afterOtherReadings:            afterOtherReadings,
	})
	row.Fixed = delta.fixed
	// A move between production and development changes scope. A change
	// to an unsupported occurrence cannot establish a fix either.
	if ch.movedSection || h.structuralGap() != "" || (ch.hasOld && ch.old.structuralGap() != "") {
		row.Fixed = []string{}
	}
	row.IntroducedAdvisories = delta.introduced
	row.RemainingAdvisories = delta.remaining
	row.CandidateAdvisories = delta.candidate

	if delta.hasMalware {
		adverseReasons = append(adverseReasons, "malware_advisory")
	}
	if len(delta.introduced) > 0 {
		adverseReasons = append(adverseReasons, "introduced_advisory")
	} else if len(delta.candidate) > 0 {
		adverseReasons = append(adverseReasons, "affecting_advisory")
	}
	for _, r := range delta.reasons {
		if r == "other_occurrence_still_affected" {
			infoReasons = append(infoReasons, r)
		} else {
			unmeasuredReasons = append(unmeasuredReasons, r)
		}
	}

	if !snapshotComparable {
		unmeasuredReasons = append(unmeasuredReasons, "advisory_snapshot_mismatch")
	}

	for sig, st := range row.Coverage {
		if st != CoverageComplete {
			unmeasuredReasons = append(unmeasuredReasons, "signal_"+st+":"+sig)
		}
	}

	return finalizeRow(row, adverseReasons, unmeasuredReasons, infoReasons)
}

func finalizeRow(row IntroducedRow, adverseReasons, unmeasuredReasons, infoReasons []string) (IntroducedRow, []string, []string) {
	adverseReasons = dedupSorted(adverseReasons)
	unmeasuredReasons = dedupSorted(unmeasuredReasons)
	infoReasons = dedupSorted(infoReasons)

	switch {
	case len(adverseReasons) > 0:
		row.Finding = FindingAdverse
	case len(unmeasuredReasons) > 0:
		row.Finding = FindingUnmeasured
	default:
		row.Finding = FindingClear
	}

	all := make([]string, 0, len(adverseReasons)+len(unmeasuredReasons)+len(infoReasons))
	all = append(all, adverseReasons...)
	all = append(all, unmeasuredReasons...)
	all = append(all, infoReasons...)
	row.FindingReasons = dedupSorted(all)
	return row, unmeasuredReasons, adverseReasons
}

type coverageSample struct {
	status string
	reason string
}

func coverageSeverity(status string) int {
	switch status {
	case CoverageComplete:
		return 0
	case CoverageUnsupported:
		return 1
	case CoverageSkipped:
		return 2
	case CoverageMissing:
		return 3
	default:
		return 4
	}
}

func advisorySignalOf(r *IdentityReading, sigName string) AdvisorySignal {
	if sigName == SignalOSV {
		return r.Signals.OSV
	}
	if sigName == SignalPackagist {
		if r.Signals.Packagist == nil {
			return AdvisorySignal{Status: CoverageMissing, Reason: "packagist_reading_missing"}
		}
		return *r.Signals.Packagist
	}
	return r.Signals.Grype
}

func aggregateAdvisoryCoverage(
	sigName string,
	candReading *IdentityReading,
	hasSameNamePred bool,
	predReading *IdentityReading,
	beforeSameNameOccs []lockOccurrence,
	evidenceIndex map[projectlane.Identity]*IdentityReading,
	afterOtherSameNameOccs []lockOccurrence,
) (string, string) {
	var samples []coverageSample

	if candReading == nil {
		samples = append(samples, coverageSample{CoverageMissing, "candidate_identity_missing_from_evidence"})
	} else {
		sig := advisorySignalOf(candReading, sigName)
		samples = append(samples, coverageSample{sig.Status, sig.Reason})
	}

	if hasSameNamePred {
		if predReading == nil {
			samples = append(samples, coverageSample{CoverageMissing, "baseline_identity_missing_from_evidence"})
		} else {
			sig := advisorySignalOf(predReading, sigName)
			samples = append(samples, coverageSample{sig.Status, prefixReason("baseline", sig.Reason)})
		}
	} else {
		for _, bOcc := range beforeSameNameOccs {
			r := evidenceIndex[bOcc.identity()]
			if r == nil {
				samples = append(samples, coverageSample{CoverageMissing, "baseline_identity_missing_from_evidence"})
			} else {
				sig := advisorySignalOf(r, sigName)
				samples = append(samples, coverageSample{sig.Status, prefixReason("baseline", sig.Reason)})
			}
		}
	}

	for _, other := range afterOtherSameNameOccs {
		r := evidenceIndex[other.identity()]
		if r == nil {
			samples = append(samples, coverageSample{CoverageMissing, "other_occurrence_missing_from_evidence"})
		} else {
			sig := advisorySignalOf(r, sigName)
			samples = append(samples, coverageSample{sig.Status, prefixReason("other_occurrence", sig.Reason)})
		}
	}

	worst := CoverageComplete
	var reasons []string
	for _, s := range samples {
		if coverageSeverity(s.status) > coverageSeverity(worst) {
			worst = s.status
		}
		if s.status != CoverageComplete && s.reason != "" {
			reasons = append(reasons, s.reason)
		}
	}
	if worst == CoverageComplete {
		return CoverageComplete, ""
	}
	return worst, strings.Join(dedupSorted(reasons), "; ")
}

func prefixReason(scope, reason string) string {
	if reason == "" {
		return ""
	}
	return scope + ": " + reason
}
