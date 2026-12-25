package projectlane

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/superbiche/safe/internal/jsonfile"
)

// A project is scanned at most once a day by its commands, and no command
// waits for it: the scan decides nothing, what a command introduces is judged
// without it, and it is longer than most commands. It runs on its own after
// one, and the next command says what it found.

const (
	scanStands = 24 * time.Hour
	// scanAgain is how long a scan that did not end is left before another try.
	scanAgain = time.Hour
	// scanKept is how long the record of a project nobody works on stays.
	scanKept = 30 * 24 * time.Hour
)

// ScanStore holds what is known of the scan of each project, in a directory of
// safe's data that the caller made. Only the process that scans writes a
// record, under the project's lock.
type ScanStore struct{ Dir, Data string }

// Scans is the store below a data root.
func Scans(data string) ScanStore {
	return ScanStore{Dir: data + "/project-lane/scans", Data: data}
}

// KeptScan is the record of one project.
type KeptScan struct {
	Project string `json:"project"`
	// Last is the last scan with a result, and Lockfile the digest of the
	// lockfile it read: "" when that is not known.
	Last     *ReportScan `json:"last,omitempty"`
	Lockfile string      `json:"lockfile_sha256,omitempty"`
	// Failed is the scan after that one, without a result. It is written when
	// the scan begins, so that one that was killed is said as well.
	Failed *ReportScan `json:"failed,omitempty"`
	// Running: a scan goes on now, and will replace Failed.
	Running bool `json:"-"`
}

func (s ScanStore) path(project, kind string) (string, error) {
	key, err := ReportKey(project)
	return filepath.Join(s.Dir, key+kind), err
}

// Copy is where the lockfiles are that a scan reads in place of the project's
// own. It belongs to the one that has the claim.
func (s ScanStore) Copy(project string) string {
	path, _ := s.path(project, ".tree")
	return path
}

// Known is what there is to say of a project: the record, or a later scan the
// operator ran with `safe audit repo-audit`.
func (s ScanStore) Known(project string, now time.Time) KeptScan {
	kept := KeptScan{Project: project}
	if path, err := s.path(project, ".json"); err == nil {
		if found, ok := readScan(path); ok && found.Project == project {
			kept = found
		}
	}
	reports, _ := filepath.Glob(s.Data + "/audit/results/*/*-scan.json")
	for _, path := range reports {
		if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() || now.Sub(info.ModTime()) > scanStands {
			continue
		}
		raw, err := os.ReadFile(path)
		var report struct{ Project, Timestamp string }
		if err != nil || json.Unmarshal(raw, &report) != nil || report.Project != project {
			continue
		}
		scan, err := AssembleReportScan(raw, "", false)
		at, timeErr := time.Parse(time.RFC3339, report.Timestamp)
		scan.ReadAt = at.UTC().Format(time.RFC3339)
		if err != nil || timeErr != nil || scan.Summary == nil || at.After(now) {
			continue
		}
		if kept.Last == nil || scan.ReadAt > kept.Last.ReadAt {
			kept.Last, kept.Lockfile = &scan, ""
		}
		if kept.Failed != nil && scan.ReadAt > kept.Failed.ReadAt {
			kept.Failed = nil
		}
	}
	if kept.Running = s.running(project); kept.Running {
		kept.Failed = nil
	}
	return kept
}

func (s ScanStore) running(project string) bool {
	claim, err := s.Claim(project)
	if claim != nil {
		claim.Close()
	}
	return claim == nil && err == nil
}

func readScan(path string) (kept KeptScan, ok bool) {
	raw, err := jsonfile.ReadRegular(path)
	if err != nil || len(raw) > MaxReportBytes || json.Unmarshal(raw, &kept) != nil {
		return kept, false
	}
	if last := kept.Last; last != nil && (last.Status != "completed" || last.ReadAt == "" || ValidateReportScan(*last) != nil) {
		return kept, false
	}
	if failed := kept.Failed; failed != nil && (failed.Status != "not_completed" || failed.ReadAt == "" || ValidateReportScan(*failed) != nil) {
		return kept, false
	}
	return kept, true
}

// Due reports whether a project is to be scanned now.
func (kept KeptScan) Due(now time.Time) bool {
	since := func(scan *ReportScan) time.Duration {
		at, err := time.Parse(time.RFC3339, scan.ReadAt)
		if err != nil || at.After(now) {
			return scanStands
		}
		return now.Sub(at)
	}
	switch {
	case kept.Running:
		return false
	case kept.Failed != nil:
		return since(kept.Failed) >= scanAgain
	case kept.Last == nil:
		return true
	case !kept.Last.Summary.complete():
		return since(kept.Last) >= scanAgain
	}
	return since(kept.Last) >= scanStands
}

// Save replaces the record of a project.
func (s ScanStore) Save(kept KeptScan) error {
	path, err := s.path(kept.Project, ".json")
	if err != nil {
		return err
	}
	return jsonfile.WriteAtomic(path, kept)
}

// Claim takes the right to scan a project: nil when a scan has it. It is held
// for as long as the file is open, in whatever process.
func (s ScanStore) Claim(project string) (*os.File, error) {
	path, err := s.path(project, ".lock")
	if err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			err = nil
		}
		return nil, err
	}
	return lock, nil
}

// FirstTold reports whether nobody was told of these scans yet, and notes that
// somebody is now.
func (s ScanStore) FirstTold(kept KeptScan) bool {
	path, err := s.path(kept.Project, ".said")
	if err != nil {
		return true
	}
	var stamps []string
	for _, scan := range []*ReportScan{kept.Last, kept.Failed} {
		if scan != nil {
			stamps = append(stamps, scan.Status+" "+scan.ReadAt)
		}
	}
	before, _ := jsonfile.ReadRegular(path)
	now, _ := jsonfile.Encode(stamps)
	if string(before) == string(now) {
		return false
	}
	_ = jsonfile.WriteAtomic(path, stamps)
	return true
}

// Failed lists the projects whose last scan did not end.
func (s ScanStore) Failed() (list []KeptScan) {
	paths, _ := filepath.Glob(s.Dir + "/*.json")
	for _, path := range paths {
		kept, ok := readScan(path)
		if !ok || kept.Failed == nil {
			continue
		}
		if info, err := os.Stat(kept.Project); err != nil || !info.IsDir() {
			continue
		}
		if !s.running(kept.Project) {
			list = append(list, kept)
		}
	}
	return list
}

// Prune drops the records of projects that nobody works on any more.
func (s ScanStore) Prune(now time.Time) {
	paths, _ := filepath.Glob(s.Dir + "/*.json")
	for _, path := range paths {
		if info, err := os.Lstat(path); err != nil || now.Sub(info.ModTime()) <= scanKept {
			continue
		}
		for _, kind := range []string{".json", ".said", ".tree", ".lock"} {
			os.RemoveAll(strings.TrimSuffix(path, ".json") + kind)
		}
	}
}

// Line says what is known of a project in one line. current: its lockfile is
// still the one the last scan read. first: nobody was told yet, so what the
// scan could not cover is said too. next is what the command does about it.
func (kept KeptScan) Line(current, first bool, next string) string {
	var said []string
	if last := kept.Last; last != nil {
		s := last.Summary
		finding := "no critical finding"
		if s.CriticalTotal > 0 {
			finding = "critical findings: " + s.criticals()
		}
		said = append(said, "the last one, of "+readAt(last)+", has "+finding)
		if !current {
			said = append(said, "the lockfile changed since")
		}
		if first {
			if warning := s.coverageWarning(); warning != "" {
				said = append(said, warning)
			}
			if s.PrivateNpmFiltered {
				said = append(said, fmt.Sprintf(privateOmitted, s.PrivateNpmOmitted))
			}
		}
		if s.CriticalTotal > 0 {
			said = append(said, s.detail())
		}
	}
	switch {
	case kept.Failed != nil && (first || kept.Last == nil):
		said = append(said, kept.failure())
	case kept.Last == nil:
		said = append(said, "none of this project yet")
	}
	if next != "" {
		said = append(said, next)
	}
	return scanLinePrefix + strings.Join(said, "; ")
}

func (kept KeptScan) failure() string {
	return "the one of " + readAt(kept.Failed) + " did not complete (" + ScanReasonMessages[kept.Failed.Reason] + ")"
}

// FailedLine names a project whose last scan did not end.
func (kept KeptScan) FailedLine() string {
	return "project scan of " + kept.Project + ": " + kept.failure()
}

func readAt(scan *ReportScan) string {
	at, _ := time.Parse(time.RFC3339, scan.ReadAt)
	return at.UTC().Format("2006-01-02 15:04") + " UTC"
}
