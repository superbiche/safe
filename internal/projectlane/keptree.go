//go:build linux

package projectlane

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"syscall"
)

// The tree of an earlier command. An install that changes nothing would build a
// second tree, compare it and throw the first one away: seconds of work, and
// the end of whatever the operator built in it (yarn rebuild). So a publication
// records which tree it put down, and a later command whose plan asks for that
// same tree keeps it.
//
// The record is a baseline record (baseline.go) under a name of its own: the
// key of the plan, the name of the file the manager writes in each tree it
// installs, and the identity of that file. A tree that somebody else made, or
// that a manager changed since, has another file there, and is installed anew.
// A manager that writes no such file has its tree known by the manifests of all
// the packages in it.
//
// What a record does not say: nobody reads the files of the tree again. One
// that was edited in place stays as it is, as with the manager itself.

const treeRecords = "installed-"

type treeRecord struct {
	Mark string `json:"mark"`
	// Files stand for the mark where the manager has none, by their paths in the
	// project.
	Files     []string          `json:"files,omitempty"`
	Identity  string            `json:"identity"`
	Key       string            `json:"key"`
	Artifacts map[string]string `json:"artifacts"`
}

// FileIdentity tells one file from a copy of it and from the same file written
// again, empty when there is no regular file.
func FileIdentity(path string) string {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return ""
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%d:%d:%d.%09d", stat.Ino, stat.Size, stat.Ctim.Sec, stat.Ctim.Nsec)
}

// identity is what the tree has now where the record looks, empty when
// something of it is not there.
func (r treeRecord) identity(project string, tree *dirHandle) string {
	if len(r.Files) == 0 {
		if !validName(r.Mark) {
			return ""
		}
		return FileIdentity(tree.procPath(r.Mark))
	}
	all := sha256.New()
	for _, file := range r.Files {
		one := FileIdentity(project + "/" + file)
		if one == "" || !filepath.IsLocal(file) {
			return ""
		}
		fmt.Fprintf(all, "%s\x00%s\n", file, one)
	}
	return hex.EncodeToString(all.Sum(nil))
}

func recordTree(state, project, root string, tree *dirHandle, record treeRecord) error {
	if record.Identity = record.identity(project, tree); record.Identity == "" {
		return errors.New("the tree has nothing to know it by")
	}
	raw, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return RecordBaseline(state, project, treeRecords+root, raw, 1)
}

// knownTree is the record of the tree on disk, when it has one.
func knownTree(state, project, root string, tree *dirHandle) (record treeRecord, ok bool) {
	dir, err := recordDir(state, project, treeRecords+root, false)
	if err != nil {
		return record, false
	}
	defer dir.Close()
	records, _ := listRecords(dir)
	for _, stored := range records {
		raw, why := readTrusted(dir, stored.digest)
		record = treeRecord{}
		if why == "" && json.Unmarshal(raw, &record) == nil && record.Key != "" &&
			record.Identity != "" && record.Identity == record.identity(project, tree) {
			return record, true
		}
	}
	return treeRecord{}, false
}

// KnownTree is a tree that a publication of the lane put in a project.
type KnownTree struct {
	root   string
	record treeRecord
}

// FindTree returns what is recorded of the tree in a project, nil without a
// record of that very tree.
func FindTree(state, project, root string) *KnownTree {
	tree, err := openTree(project, root)
	if err != nil {
		return nil
	}
	defer tree.Close()
	record, ok := knownTree(state, project, root, tree)
	if !ok {
		return nil
	}
	return &KnownTree{root, record}
}

// Is reports whether two records are of one tree.
func (k *KnownTree) Is(other *KnownTree) bool {
	return k != nil && other != nil && k.root == other.root && k.record.Identity == other.record.Identity
}

// Copied records that the same tree is now in another project too. The caller
// copied it.
func (k *KnownTree) Copied(state, project string) error {
	tree, err := openTree(project, k.root)
	if err != nil {
		return err
	}
	defer tree.Close()
	return recordTree(state, project, k.root, tree, k.record)
}

func openTree(project, root string) (*dirHandle, error) {
	dir, err := openDirPath(project)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	return dir.openDirNoFollow(root)
}

// --- what a manager answered -----------------------------------------------------

// RecordAnswer keeps what a manager said to one question about a project, by
// the digest of all it was given. One answer is kept under each name.
func RecordAnswer(state, project, name, asked string, answer []byte) error {
	return RecordBaseline(state, project, name, slices.Concat([]byte(asked+"\n"), answer), 1)
}

// ReadAnswer returns the recorded answer to a question, nil without one.
func ReadAnswer(state, project, name, asked string) []byte {
	dir, err := recordDir(state, project, name, false)
	if err != nil {
		return nil
	}
	defer dir.Close()
	records, _ := listRecords(dir)
	for _, record := range records {
		if raw, why := readTrusted(dir, record.digest); why == "" {
			if answer, ok := bytes.CutPrefix(raw, []byte(asked+"\n")); ok && len(answer) > 0 {
				return answer
			}
		}
	}
	return nil
}

// --- the transaction ----------------------------------------------------------------

// keeps ends the transaction when the project already holds everything it would
// publish: the judged files byte for byte, and the tree of an earlier command
// with the same key, which the manager's check still accepts.
func (t *transaction) keeps() (BindReport, bool) {
	layout := t.req.Layout
	if layout == nil || layout.Key == "" || layout.Fresh || t.liveTree == nil {
		return BindReport{}, false
	}
	for _, file := range t.req.Publish {
		if t.req.Live[file.Rel] != digestOf(file.Content) {
			return BindReport{}, false
		}
	}
	if known, ok := knownTree(t.req.StateDir, t.req.Project, t.root, t.liveTree); !ok || known.Key != layout.Key {
		return BindReport{}, false
	}
	trees := map[string]string{"": t.liveTree.procPath("")}
	for _, mt := range t.memberTrees {
		if mt.liveTree != nil {
			trees[mt.member] = mt.liveTree.procPath("")
		}
	}
	verification, err := layout.Check(t.ctx, trees)
	if err != nil || t.ctx.Err() != nil {
		return BindReport{}, false
	}
	if verification = verification.whole(t.req.Selection); !verification.Ok {
		return BindReport{}, false
	}
	if changes, unsafe := t.liveChanges(nil); len(changes) > 0 || unsafe != "" {
		return BindReport{}, false
	}
	t.report.Verification = &verification
	// The installed tree is the one of the published files again.
	t.settleInterrupted()
	return t.end(OutcomePublished, ReasonKept, "the tree of an earlier command is the one this plan installs"), true
}

// remember records the tree that was just published. Without a record the next
// command installs again, so a failure is no error.
func (t *transaction) remember() {
	if layout := t.req.Layout; layout != nil && layout.Key != "" && t.stagedTree != nil && !t.noTree {
		record := treeRecord{Mark: layout.Mark, Key: layout.Key, Artifacts: layout.Artifacts}
		if layout.Files != nil {
			record.Files = layout.Files()
		}
		_ = recordTree(t.req.StateDir, t.req.Project, t.root, t.stagedTree, record)
	}
}
