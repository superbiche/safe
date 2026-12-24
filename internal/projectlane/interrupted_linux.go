//go:build linux

package projectlane

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Why the record of a staging directory says "kept" when its command was
// killed between the first exchange and the last check, and what it says once
// a later command has published a whole tree.
const (
	keptPublishing = "publication began: staging may hold objects displaced from the project"
	keptSettled    = "a publication was interrupted and a later one completed: staging may hold objects displaced from the project"
)

// InterruptedPublications names the staging directories of the commands that
// were killed while they published, since when no tree was published: the
// project's manifest and lockfile may be newer than what is installed. Safe's
// record alone says so, never a directory found in the project. The caller
// holds the project's lock.
func InterruptedPublications(stateDir, project string) (names []string, err error) {
	t := &transaction{req: BindRequest{StateDir: stateDir}}
	if t.project, err = openDirPath(project); err != nil {
		return nil, err
	}
	defer t.project.Close()
	if t.projectID, err = t.project.id(); err != nil {
		return nil, err
	}
	state, err := filepath.EvalSymlinks(stateDir)
	if err != nil {
		return nil, err
	}
	records := filepath.Join(state, "project-bind", fmt.Sprintf("%x-%x", t.projectID.dev, t.projectID.ino))
	if _, err := os.Lstat(records); os.IsNotExist(err) {
		return nil, nil
	}
	if t.records, err = t.openRecordDir(); err != nil {
		return nil, err
	}
	defer t.records.Close()
	present, err := t.project.names()
	if err != nil {
		return nil, err
	}
	for _, name := range present {
		if record, ok := t.keptWhilePublishing(name); ok {
			names = append(names, record.Name)
		}
	}
	slices.Sort(names)
	return names, nil
}

// keptWhilePublishing is the record of name when it says that publication had
// begun, and name is still the directory it was made for.
func (t *transaction) keptWhilePublishing(name string) (stagingRecord, bool) {
	if !strings.HasPrefix(name, stagingPrefix) || !recordName.MatchString(name) {
		return stagingRecord{}, false
	}
	record, ok := t.readRecord(name)
	if !ok || !record.Kept || record.KeptReason != keptPublishing {
		return stagingRecord{}, false
	}
	info, err := t.project.lstat(name)
	return record, err == nil && info.IsDir() && idOf(info) == fileID{dev: record.Dev, ino: record.Ino}
}

// settleInterrupted says in the records of interrupted publications that a
// whole tree was published since. The directories stay.
func (t *transaction) settleInterrupted() {
	own, recorded := t.record, t.recorded
	for _, left := range t.report.Recovery.Left {
		if record, ok := t.keptWhilePublishing(left.Name); ok {
			record.KeptReason = keptSettled
			_ = t.writeRecord(record)
		}
	}
	t.record, t.recorded = own, recorded
}
