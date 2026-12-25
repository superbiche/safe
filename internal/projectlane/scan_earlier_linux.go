package projectlane

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// A project is scanned at most once a day by its commands. The scan decides
// nothing, what a command introduces is judged without it, and it is the
// longest part of a small command.

const scanStands = 24 * time.Hour

// EarlierScan is the last complete scan of a project within a day, nil for
// none: a command's, or one the operator ran with `safe audit repo-audit`.
// lockfile is the digest of the lockfile it read, "" when that is not known.
func (s ReportStore) EarlierScan(project string, now time.Time) (scan *ReportScan, lockfile string) {
	scan, lockfile = s.lastScan(project, now)
	kept, err := filepath.Glob(s.Data + "/audit/results/*/*-scan.json")
	if err != nil {
		return scan, lockfile
	}
	for _, path := range kept {
		if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() || now.Sub(info.ModTime()) > scanStands {
			continue
		}
		raw, err := os.ReadFile(path)
		var report struct{ Project, Timestamp string }
		if err != nil || json.Unmarshal(raw, &report) != nil || report.Project != project {
			continue
		}
		found, err := AssembleReportScan(raw, "", false)
		at, timeErr := time.Parse(time.RFC3339, report.Timestamp)
		found.ReadAt = at.UTC().Format(time.RFC3339)
		if err == nil && timeErr == nil && found.stands(now) && (scan == nil || found.ReadAt > scan.ReadAt) {
			scan, lockfile = &found, ""
		}
	}
	return scan, lockfile
}

// lastScan is the one the newest reports of the project carry.
func (s ReportStore) lastScan(project string, now time.Time) (*ReportScan, string) {
	key, err := ReportKey(project)
	if err != nil {
		return nil, ""
	}
	dir, err := s.openProjectDir(key)
	if err != nil {
		return nil, ""
	}
	defer dir.Close()
	names, _ := dir.names()
	slices.Sort(names)
	for _, name := range slices.Backward(names) {
		if !reportName.MatchString(name) {
			continue
		}
		if at, err := time.Parse(reportStamp, name[:len(reportStamp)]); err != nil || now.Sub(at) > scanStands {
			break
		}
		raw, _, err := dir.readRegular(name, MaxReportBytes)
		var doc ReportDocument
		if err != nil || json.Unmarshal(raw, &doc) != nil || doc.Scan == nil || !doc.Scan.stands(now) {
			continue
		}
		if doc.Scan.LockfilePublished {
			return doc.Scan, doc.Lockfiles.TargetSHA256
		}
		return doc.Scan, ""
	}
	return nil, ""
}

// stands reports whether a scan can be the one of the day.
func (scan ReportScan) stands(now time.Time) bool {
	at, err := time.Parse(time.RFC3339, scan.ReadAt)
	return err == nil && scan.Status == "completed" && ValidateReportScan(scan) == nil && scan.Summary.complete() && !at.After(now) && now.Sub(at) < scanStands
}
