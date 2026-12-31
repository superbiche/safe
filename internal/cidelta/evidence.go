package cidelta

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/strictjson"
)

var (
	utcInstantPattern = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`)
	sha256HexPattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	advisoryIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

// ParseUTCInstant parses a strict second-precision UTC RFC3339 timestamp
// matching the PMT shadow contract (YYYY-MM-DDTHH:MM:SSZ).
func ParseUTCInstant(value string) (time.Time, error) {
	if !utcInstantPattern.MatchString(value) {
		return time.Time{}, fmt.Errorf("timestamp must match YYYY-MM-DDTHH:MM:SSZ")
	}
	parsed, err := time.Parse("2006-01-02T15:04:05Z", value)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid UTC timestamp")
	}
	if parsed.UTC().Format("2006-01-02T15:04:05Z") != value {
		return time.Time{}, fmt.Errorf("non-canonical UTC timestamp")
	}
	return parsed.UTC(), nil
}

// ParseEvidence strictly decodes and validates a trusted CI evidence document.
// It rejects repeated keys (exact and case-folded), trailing documents, unknown
// fields (including pre-computed fixed/introduced claims), missing/null
// required fields, invalid domains, and credential-shaped metadata.
func ParseEvidence(raw []byte) (Evidence, error) {
	if err := strictjson.RejectRepeatedMembers(raw); err != nil {
		return Evidence{}, fmt.Errorf("evidence: %w", err)
	}
	if err := strictjson.ExactDocument(raw); err != nil {
		return Evidence{}, fmt.Errorf("evidence: %w", err)
	}
	if err := requireEvidenceShape(raw); err != nil {
		return Evidence{}, fmt.Errorf("evidence: %w", err)
	}

	var ev Evidence
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&ev); err != nil {
		return Evidence{}, fmt.Errorf("evidence: invalid document structure")
	}
	if decoder.More() {
		return Evidence{}, fmt.Errorf("evidence: multiple JSON documents")
	}
	if err := validateEvidence(&ev); err != nil {
		return Evidence{}, fmt.Errorf("evidence: %w", err)
	}
	return ev, nil
}

func requireEvidenceShape(raw []byte) error {
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil || root == nil {
		return fmt.Errorf("not a JSON object")
	}
	if err := requireExactKeys(root, "", nil,
		"schema_version", "ecosystem", "base_sha256", "head_sha256",
		"evaluated_at", "producer", "advisory_snapshot", "identities",
	); err != nil {
		return err
	}

	producer, ok := root["producer"].(map[string]any)
	if !ok {
		return fmt.Errorf("producer must be an object")
	}
	if err := requireExactKeys(producer, "producer.", nil, "name", "run_id"); err != nil {
		return err
	}

	snapshot, ok := root["advisory_snapshot"].(map[string]any)
	if !ok {
		return fmt.Errorf("advisory_snapshot must be an object")
	}
	if err := requireExactKeys(snapshot, "advisory_snapshot.", nil, "base_id", "head_id", "captured_at"); err != nil {
		return err
	}

	identities, ok := root["identities"].([]any)
	if !ok {
		return fmt.Errorf("identities must be a list")
	}
	nullablePublishedAt := map[string]bool{"published_at": true}
	for i, item := range identities {
		prefix := fmt.Sprintf("identities[%d].", i)
		obj, ok := item.(map[string]any)
		if !ok {
			return fmt.Errorf("identities[%d] must be an object", i)
		}
		if err := requireExactKeys(obj, prefix, nullablePublishedAt,
			"ecosystem", "name", "version", "published_at", "signals",
		); err != nil {
			return err
		}
		signals, ok := obj["signals"].(map[string]any)
		if !ok {
			return fmt.Errorf("%ssignals must be an object", prefix)
		}
		sigPrefix := prefix + "signals."
		required := AllSignals
		databases := []string{SignalOSV, SignalGrype}
		if _, ok := signals[SignalPackagist]; ok {
			required = append(slices.Clone(required), SignalPackagist)
			databases = append(databases, SignalPackagist)
		}
		if err := requireExactKeys(signals, sigPrefix, nil, required...); err != nil {
			return err
		}
		for _, advSig := range databases {
			advObj, ok := signals[advSig].(map[string]any)
			if !ok {
				return fmt.Errorf("%s%s must be an object", sigPrefix, advSig)
			}
			advPrefix := sigPrefix + advSig + "."
			if err := requireExactKeys(advObj, advPrefix, nil, "status", "reason", "advisories"); err != nil {
				return err
			}
			hits, ok := advObj["advisories"].([]any)
			if !ok {
				return fmt.Errorf("%sadvisories must be a list", advPrefix)
			}
			for j, hit := range hits {
				hitObj, ok := hit.(map[string]any)
				if !ok {
					return fmt.Errorf("%sadvisories[%d] must be an object", advPrefix, j)
				}
				hitPrefix := fmt.Sprintf("%sadvisories[%d].", advPrefix, j)
				if err := requireExactKeys(hitObj, hitPrefix, nil, "id", "aliases", "severity", "malware"); err != nil {
					return err
				}
				if _, ok := hitObj["aliases"].([]any); !ok {
					return fmt.Errorf("%saliases must be a list", hitPrefix)
				}
			}
		}

		sockObj, ok := signals[SignalSocket].(map[string]any)
		if !ok {
			return fmt.Errorf("%ssocket must be an object", sigPrefix)
		}
		if err := requireExactKeys(sockObj, sigPrefix+"socket.", nil, "status", "reason", "finding", "reasons"); err != nil {
			return err
		}
		if _, ok := sockObj["reasons"].([]any); !ok {
			return fmt.Errorf("%ssocket.reasons must be a list", sigPrefix)
		}

		blObj, ok := signals[SignalBlocklist].(map[string]any)
		if !ok {
			return fmt.Errorf("%sblocklist must be an object", sigPrefix)
		}
		if err := requireExactKeys(blObj, sigPrefix+"blocklist.", nil, "status", "reason", "matched", "reasons"); err != nil {
			return err
		}
		if _, ok := blObj["reasons"].([]any); !ok {
			return fmt.Errorf("%sblocklist.reasons must be a list", sigPrefix)
		}
	}
	return nil
}

func requireExactKeys(object map[string]any, prefix string, nullable map[string]bool, keys ...string) error {
	allowed := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		allowed[key] = struct{}{}
		val, present := object[key]
		if !present {
			return fmt.Errorf("field %s%s is missing", prefix, key)
		}
		if val == nil && !nullable[key] {
			return fmt.Errorf("field %s%s is null", prefix, key)
		}
	}
	for key := range object {
		if _, ok := allowed[key]; !ok {
			return fmt.Errorf("field %s%q is not part of the schema", prefix, key)
		}
	}
	return nil
}

func validateEvidence(ev *Evidence) error {
	if ev.SchemaVersion != EvidenceSchemaVersion {
		return fmt.Errorf("unsupported schema_version %d (expected %d)", ev.SchemaVersion, EvidenceSchemaVersion)
	}
	if ev.Ecosystem != EcosystemNPM && ev.Ecosystem != EcosystemComposer {
		return fmt.Errorf("unsupported ecosystem %q", ev.Ecosystem)
	}
	if !sha256HexPattern.MatchString(ev.BaseSHA256) {
		return fmt.Errorf("base_sha256 must be 64 lowercase hex characters")
	}
	if !sha256HexPattern.MatchString(ev.HeadSHA256) {
		return fmt.Errorf("head_sha256 must be 64 lowercase hex characters")
	}
	if _, err := ParseUTCInstant(ev.EvaluatedAt); err != nil {
		return fmt.Errorf("evaluated_at: %w", err)
	}
	if err := validateSafeNonEmptyText("producer.name", ev.Producer.Name, 128); err != nil {
		return err
	}
	if err := validateSafeNonEmptyText("producer.run_id", ev.Producer.RunID, 256); err != nil {
		return err
	}
	if err := validateSafeNonEmptyText("advisory_snapshot.base_id", ev.AdvisorySnapshot.BaseID, 256); err != nil {
		return err
	}
	if err := validateSafeNonEmptyText("advisory_snapshot.head_id", ev.AdvisorySnapshot.HeadID, 256); err != nil {
		return err
	}
	if _, err := ParseUTCInstant(ev.AdvisorySnapshot.CapturedAt); err != nil {
		return fmt.Errorf("advisory_snapshot.captured_at: %w", err)
	}

	return ValidateReadings(ev.Ecosystem, ev.Identities)
}

// ValidateReadings applies the same per-identity contract to an origin's
// public observations before they are bound to local lockfiles. As in
// ParseEvidence, Composer names are normalized in place.
func ValidateReadings(ecosystem string, identities []IdentityReading) error {
	if ecosystem != EcosystemNPM && ecosystem != EcosystemComposer {
		return fmt.Errorf("unsupported ecosystem")
	}
	seen := make(map[projectlane.Identity]struct{}, len(identities))
	for i := range identities {
		id := &identities[i]
		prefix := fmt.Sprintf("identities[%d]", i)
		if id.Ecosystem != ecosystem {
			return fmt.Errorf("%s: ecosystem mismatch", prefix)
		}
		if id.Ecosystem == EcosystemComposer {
			canon, ok := canonicalComposerName(id.Name)
			if !ok {
				return fmt.Errorf("%s: invalid composer package name", prefix)
			}
			id.Name = canon
		} else {
			if !validNPMName(id.Name) {
				return fmt.Errorf("%s: invalid npm package name", prefix)
			}
		}
		if !validTokenText(id.Version, projectlane.MaxClosureVersionLen) {
			return fmt.Errorf("%s: invalid package version", prefix)
		}
		key := projectlane.Identity{Name: id.Name, Version: id.Version}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("%s: duplicate identity %s@%s", prefix, key.Name, key.Version)
		}
		seen[key] = struct{}{}

		if id.PublishedAt != nil {
			if _, err := ParseUTCInstant(*id.PublishedAt); err != nil {
				return fmt.Errorf("%s.published_at: %w", prefix, err)
			}
		}
		if id.Signals.Socket.Reasons == nil || id.Signals.Blocklist.Reasons == nil {
			return fmt.Errorf("%s: missing signal reasons", prefix)
		}
		supplement := id.Signals.Packagist
		if (supplement != nil) != (identities[0].Signals.Packagist != nil) || supplement != nil && ecosystem != EcosystemComposer {
			return fmt.Errorf("%s: Packagist requires one complete Composer batch", prefix)
		}
		if supplement != nil {
			if err := validateAdvisorySignal(prefix+".signals.packagist", *supplement); err != nil {
				return err
			}
		}
		for _, signal := range id.Signals.advisoryDatabases() {
			if signal.Advisories == nil {
				return fmt.Errorf("%s: missing advisory list", prefix)
			}
			for _, hit := range signal.Advisories {
				if hit.Aliases == nil {
					return fmt.Errorf("%s: missing alias list", prefix)
				}
			}
		}
		if err := validateAdvisorySignal(prefix+".signals.osv", id.Signals.OSV); err != nil {
			return err
		}
		if err := validateAdvisorySignal(prefix+".signals.grype", id.Signals.Grype); err != nil {
			return err
		}
		if err := validateSocketSignal(prefix+".signals.socket", id.Signals.Socket); err != nil {
			return err
		}
		if err := validateBlocklistSignal(prefix+".signals.blocklist", id.Signals.Blocklist); err != nil {
			return err
		}
	}
	return nil
}

func validateAdvisorySignal(prefix string, sig AdvisorySignal) error {
	if err := validateCoverageStatus(prefix, sig.Status, sig.Reason); err != nil {
		return err
	}
	seenIDs := make(map[string]struct{}, len(sig.Advisories))
	for j, hit := range sig.Advisories {
		hitPrefix := fmt.Sprintf("%s.advisories[%d]", prefix, j)
		if !validAdvisoryID(hit.ID) {
			return fmt.Errorf("%s: malformed advisory id", hitPrefix)
		}
		upperID := strings.ToUpper(hit.ID)
		if _, dup := seenIDs[upperID]; dup {
			return fmt.Errorf("%s: duplicate advisory id", hitPrefix)
		}
		seenIDs[upperID] = struct{}{}
		if !validSeverity(hit.Severity) {
			return fmt.Errorf("%s: unknown severity %q", hitPrefix, hit.Severity)
		}
		isMAL := strings.HasPrefix(upperID, "MAL-")
		seenAliases := make(map[string]struct{}, len(hit.Aliases))
		for k, alias := range hit.Aliases {
			if !validAdvisoryID(alias) {
				return fmt.Errorf("%s.aliases[%d]: malformed advisory alias", hitPrefix, k)
			}
			upperAlias := strings.ToUpper(alias)
			if strings.HasPrefix(upperAlias, "MAL-") {
				isMAL = true
			}
			if _, dup := seenAliases[upperAlias]; dup {
				return fmt.Errorf("%s.aliases[%d]: duplicate advisory alias", hitPrefix, k)
			}
			seenAliases[upperAlias] = struct{}{}
		}
		if isMAL && !hit.Malware {
			return fmt.Errorf("%s: MAL- advisory must set malware=true", hitPrefix)
		}
	}
	return nil
}

func validateSocketSignal(prefix string, sig SocketSignal) error {
	if err := validateCoverageStatus(prefix, sig.Status, sig.Reason); err != nil {
		return err
	}
	switch sig.Finding {
	case SocketFindingClear:
		if sig.Status != CoverageComplete {
			return fmt.Errorf("%s: finding cannot be clear when status is %q", prefix, sig.Status)
		}
	case SocketFindingAdverse:
		if len(sig.Reasons) == 0 {
			return fmt.Errorf("%s: adverse finding requires at least one reason", prefix)
		}
	case SocketFindingNone:
		if sig.Status == CoverageComplete {
			return fmt.Errorf("%s: complete socket signal must report clear or adverse finding", prefix)
		}
	default:
		return fmt.Errorf("%s: unknown socket finding %q", prefix, sig.Finding)
	}
	for i, reason := range sig.Reasons {
		if err := validateSafeNonEmptyText(fmt.Sprintf("%s.reasons[%d]", prefix, i), reason, 256); err != nil {
			return err
		}
	}
	return nil
}

func validateBlocklistSignal(prefix string, sig BlocklistSignal) error {
	if err := validateCoverageStatus(prefix, sig.Status, sig.Reason); err != nil {
		return err
	}
	if sig.Matched && len(sig.Reasons) == 0 {
		return fmt.Errorf("%s: matched blocklist entry requires at least one reason", prefix)
	}
	for i, reason := range sig.Reasons {
		if err := validateSafeNonEmptyText(fmt.Sprintf("%s.reasons[%d]", prefix, i), reason, 256); err != nil {
			return err
		}
	}
	return nil
}

func validateCoverageStatus(prefix, status, reason string) error {
	switch status {
	case CoverageComplete:
		if reason != "" {
			return fmt.Errorf("%s: complete status cannot carry a reason", prefix)
		}
	case CoverageMissing, CoverageUnsupported, CoverageSkipped:
		if err := validateSafeNonEmptyText(prefix+".reason", reason, 256); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%s: unknown coverage status %q", prefix, status)
	}
	return nil
}

func validAdvisoryID(id string) bool {
	return len(id) > 0 && len(id) <= projectlane.MaxClosureAdvisoryIDLen && advisoryIDPattern.MatchString(id)
}

func validSeverity(severity string) bool {
	switch severity {
	case projectlane.SeverityCritical, projectlane.SeverityHigh,
		projectlane.SeverityModerate, projectlane.SeverityLow, projectlane.SeverityUnknown:
		return true
	}
	return false
}

func validNPMName(name string) bool {
	if !validTokenText(name, projectlane.MaxClosureNameLen) {
		return false
	}
	if strings.HasPrefix(name, "@") {
		parts := strings.Split(name, "/")
		return len(parts) == 2 && len(parts[0]) > 1 && len(parts[1]) > 0
	}
	return !strings.Contains(name, "/")
}

// SafeReason checks a diagnostic before a producer copies it into an
// evidence document. Apply the same length and redaction rules on input.
func SafeReason(value string) bool {
	return validateSafeNonEmptyText("reason", value, 256) == nil
}

func validateSafeNonEmptyText(field, value string, maxLen int) error {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || len(value) > maxLen {
		return fmt.Errorf("%s must be a non-empty bounded string", field)
	}
	if strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return fmt.Errorf("%s contains control characters", field)
	}
	if !bytes.Equal(laneredact.Redact([]byte(value)), []byte(value)) {
		return fmt.Errorf("%s contains credential-shaped text", field)
	}
	for _, prefix := range secretTokenPrefixes {
		if strings.Contains(value, prefix) {
			return fmt.Errorf("%s contains credential-shaped text", field)
		}
	}
	return nil
}
