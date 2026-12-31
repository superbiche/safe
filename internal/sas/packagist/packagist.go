// Package packagist reads Packagist's anonymous security-advisories JSON
// response for one exact public Composer release and emits a cidelta
// AdvisorySignal.
//
// It performs no network or filesystem access, includes no remote free text in
// results, and treats malformed, ambiguous, duplicate, or unsupported evidence
// conservatively as CoverageMissing while keeping hits from other valid records
// visible.
package packagist

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/strictjson"
)

// Fixed diagnostic reasons for CoverageMissing signals. None carries remote
// free text, package names, versions, or constraint strings.
const (
	reasonInvalidPackageName    = "packagist_invalid_package_name"
	reasonUnsupportedVersion    = "packagist_unsupported_release_version"
	reasonInvalidJSON           = "packagist_invalid_json"
	reasonInvalidShape          = "packagist_invalid_shape"
	reasonPackageNotCovered     = "packagist_package_not_covered"
	reasonInvalidRecord         = "packagist_invalid_advisory_record"
	reasonDuplicateAdvisory     = "packagist_duplicate_advisory"
	reasonUnsupportedConstraint = "packagist_unsupported_constraint"
)

var (
	pksaIDPattern = regexp.MustCompile(`^PKSA-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*$`)
	ghsaIDPattern = regexp.MustCompile(`^GHSA-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*$`)
	cveIDPattern  = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
)

// Read extracts the Packagist advisory signal for one exact public Composer
// release from a shared anonymous Packagist security-advisories JSON response.
//
// Read returns CoverageComplete only when name is a valid lowercase Composer
// package name, version is a numeric stable release (optional leading v, 1-4
// numeric components), raw is a single unambiguous JSON object whose advisories
// map positively covers name (including an explicit empty array []), and every
// record under advisories[name] is valid, non-duplicate, and uses only the
// supported Composer interval constraint subset.
func Read(raw []byte, name, version string) cidelta.AdvisorySignal {
	composerEco, _ := projectlane.EcosystemOf(cidelta.EcosystemComposer)
	if !composerEco.ValidName(name) {
		return missingSignal(reasonInvalidPackageName, nil)
	}
	release, ok := parseStableRelease(version)
	if !ok {
		return missingSignal(reasonUnsupportedVersion, nil)
	}
	if len(raw) == 0 || !utf8.Valid(raw) {
		return missingSignal(reasonInvalidJSON, nil)
	}
	if strictjson.ExactDocument(raw) != nil || strictjson.RejectRepeatedMembers(raw) != nil {
		return missingSignal(reasonInvalidJSON, nil)
	}

	root, ok := decodeObject(raw)
	if !ok {
		return missingSignal(reasonInvalidJSON, nil)
	}
	if strictjson.RejectVariants(root, "advisories") != nil {
		return missingSignal(reasonInvalidShape, nil)
	}
	advisoriesRaw, ok := root["advisories"]
	if !ok {
		return missingSignal(reasonInvalidShape, nil)
	}
	advisories, ok := decodeObject(advisoriesRaw)
	if !ok {
		return missingSignal(reasonInvalidShape, nil)
	}
	if strictjson.RejectVariants(advisories, name) != nil {
		return missingSignal(reasonInvalidShape, nil)
	}
	pkgRaw, ok := advisories[name]
	if !ok {
		return missingSignal(reasonPackageNotCovered, nil)
	}
	records, ok := decodeArray(pkgRaw)
	if !ok {
		return missingSignal(reasonInvalidShape, nil)
	}
	if len(records) == 0 {
		return cidelta.AdvisorySignal{
			Status:     cidelta.CoverageComplete,
			Advisories: []cidelta.AdvisoryHit{},
		}
	}

	// Pass 1: count valid PKSA IDs case-insensitively so duplicate detection is
	// independent of record order.
	idCounts := make(map[string]int, len(records))
	objects := make([]map[string]json.RawMessage, len(records))
	for i, recRaw := range records {
		obj, ok := decodeObject(recRaw)
		if !ok {
			continue
		}
		objects[i] = obj
		if idRaw, hasID := obj["advisoryId"]; hasID {
			if id, ok := decodeString(idRaw); ok && validPKSAID(id) {
				idCounts[strings.ToUpper(id)]++
			}
		}
	}

	// Pass 2: validate each record, reject malformed or duplicate records
	// conservatively, and keep hits from other valid records visible.
	hits := []cidelta.AdvisoryHit{}
	var hasInvalidRecord, hasDuplicate, hasUnsupportedConstraint bool
	for _, obj := range objects {
		if obj == nil {
			hasInvalidRecord = true
			continue
		}
		rec, valid := parseRecord(obj, name)
		if !valid {
			hasInvalidRecord = true
			if idRaw, hasID := obj["advisoryId"]; hasID {
				if id, ok := decodeString(idRaw); ok && validPKSAID(id) && idCounts[strings.ToUpper(id)] > 1 {
					hasDuplicate = true
				}
			}
			continue
		}
		if idCounts[strings.ToUpper(rec.id)] > 1 {
			hasDuplicate = true
			continue
		}
		constraint, ok := parseConstraint(rec.affectedVersions)
		if !ok {
			hasUnsupportedConstraint = true
			continue
		}
		if constraint.matches(release) {
			hits = append(hits, cidelta.AdvisoryHit{
				ID:       rec.id,
				Aliases:  rec.aliases,
				Severity: rec.severity,
				Malware:  false,
			})
		}
	}

	slices.SortFunc(hits, func(a, b cidelta.AdvisoryHit) int {
		return strings.Compare(a.ID, b.ID)
	})

	switch {
	case hasInvalidRecord:
		return missingSignal(reasonInvalidRecord, hits)
	case hasDuplicate:
		return missingSignal(reasonDuplicateAdvisory, hits)
	case hasUnsupportedConstraint:
		return missingSignal(reasonUnsupportedConstraint, hits)
	default:
		return cidelta.AdvisorySignal{
			Status:     cidelta.CoverageComplete,
			Advisories: hits,
		}
	}
}

type parsedRecord struct {
	id               string
	affectedVersions string
	severity         string
	aliases          []string
}

func parseRecord(obj map[string]json.RawMessage, expectedName string) (parsedRecord, bool) {
	if strictjson.RejectVariants(obj, "advisoryId", "packageName", "affectedVersions", "severity", "cve", "sources") != nil {
		return parsedRecord{}, false
	}

	idRaw, hasID := obj["advisoryId"]
	id, ok := decodeString(idRaw)
	if !hasID || !ok || !validPKSAID(id) {
		return parsedRecord{}, false
	}

	pkgRaw, hasPkg := obj["packageName"]
	pkgName, ok := decodeString(pkgRaw)
	if !hasPkg || !ok || pkgName != expectedName {
		return parsedRecord{}, false
	}

	affRaw, hasAff := obj["affectedVersions"]
	affectedVersions, ok := decodeString(affRaw)
	if !hasAff || !ok {
		return parsedRecord{}, false
	}

	severity, ok := parseSeverity(obj["severity"])
	if !ok {
		return parsedRecord{}, false
	}

	var candidates []string
	if cveRaw, hasCVE := obj["cve"]; hasCVE && !isJSONNull(cveRaw) {
		cve, ok := decodeString(cveRaw)
		if !ok || !validCVEID(cve) {
			return parsedRecord{}, false
		}
		candidates = append(candidates, cve)
	}

	if sourcesRaw, hasSources := obj["sources"]; hasSources {
		sources, ok := decodeArray(sourcesRaw)
		if !ok {
			return parsedRecord{}, false
		}
		for _, srcRaw := range sources {
			srcObj, ok := decodeObject(srcRaw)
			if !ok {
				return parsedRecord{}, false
			}
			if strictjson.RejectVariants(srcObj, "name", "remoteId") != nil {
				return parsedRecord{}, false
			}
			srcNameRaw, hasName := srcObj["name"]
			srcName, ok := decodeString(srcNameRaw)
			if !hasName || !ok || srcName == "" {
				return parsedRecord{}, false
			}
			remoteIDRaw, hasRemoteID := srcObj["remoteId"]
			remoteID, ok := decodeString(remoteIDRaw)
			if !hasRemoteID || !ok || remoteID == "" {
				return parsedRecord{}, false
			}
			if srcName == "GitHub" || srcName == "GitHubRepository" {
				if !validGHSAID(remoteID) {
					return parsedRecord{}, false
				}
				candidates = append(candidates, remoteID)
			}
		}
	}

	return parsedRecord{
		id:               id,
		affectedVersions: affectedVersions,
		severity:         severity,
		aliases:          dedupSortedAliases(id, candidates),
	}, true
}

func parseSeverity(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 || isJSONNull(raw) {
		return projectlane.SeverityUnknown, true
	}
	label, ok := decodeString(raw)
	if !ok {
		return "", false
	}
	switch strings.ToLower(label) {
	case "critical":
		return projectlane.SeverityCritical, true
	case "high":
		return projectlane.SeverityHigh, true
	case "medium", "moderate":
		return projectlane.SeverityModerate, true
	case "low":
		return projectlane.SeverityLow, true
	default:
		return "", false
	}
}

func dedupSortedAliases(advisoryID string, candidates []string) []string {
	if len(candidates) == 0 {
		return []string{}
	}
	sorted := slices.Clone(candidates)
	slices.Sort(sorted)
	seen := map[string]struct{}{strings.ToUpper(advisoryID): {}}
	out := make([]string, 0, len(sorted))
	for _, alias := range sorted {
		upper := strings.ToUpper(alias)
		if _, dup := seen[upper]; dup {
			continue
		}
		seen[upper] = struct{}{}
		out = append(out, alias)
	}
	return out
}

func validPKSAID(id string) bool {
	return len(id) <= projectlane.MaxClosureAdvisoryIDLen && pksaIDPattern.MatchString(id)
}

func validGHSAID(id string) bool {
	return len(id) <= projectlane.MaxClosureAdvisoryIDLen && ghsaIDPattern.MatchString(id)
}

func validCVEID(id string) bool {
	return len(id) <= projectlane.MaxClosureAdvisoryIDLen && cveIDPattern.MatchString(id)
}

func missingSignal(reason string, hits []cidelta.AdvisoryHit) cidelta.AdvisorySignal {
	if hits == nil {
		hits = []cidelta.AdvisoryHit{}
	}
	return cidelta.AdvisorySignal{
		Status:     cidelta.CoverageMissing,
		Reason:     reason,
		Advisories: hits,
	}
}

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func decodeObject(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
		return nil, false
	}
	return obj, true
}

func decodeArray(raw json.RawMessage) ([]json.RawMessage, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, false
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(trimmed, &arr); err != nil || arr == nil {
		return nil, false
	}
	return arr, true
}

func decodeString(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", false
	}
	return s, true
}
