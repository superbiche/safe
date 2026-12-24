//go:build linux

package lane

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"

	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
)

// Baseline is the lockfile a command's changes are judged against.
type Baseline struct {
	// Kind is committed, recorded or empty.
	Kind string
	// File is the copy to read, empty without a baseline.
	File string
	// IsDisk: the lockfile on disk is the baseline, byte for byte.
	IsDisk bool
}

// Live reports whether the package manager reads the baseline itself: it is
// then an input of the command, not only its history.
func (b Baseline) Live() bool { return b.IsDisk || b.Kind != "committed" }

// Refuse stops on a baseline that cannot be read or decoded. When the package
// manager does not read that lockfile, all that is lost is the judgement.
func (b Baseline) Refuse(what, todo string) *Stop {
	stop := Missing(what, todo)
	if !b.Live() {
		stop.As(BaselineHistory)
	}
	return stop
}

// Baseline is the one ChooseBaseline chose.
func (r *Run) Baseline() Baseline { return r.base }

// ChooseBaseline finds the state the operator already has. The committed
// lockfile comes first. Otherwise a lockfile safe judged clear and recorded
// counts only when the lockfile on disk is exactly that one: the most recent
// record could be a plan whose installation failed. What is on disk and in
// neither is introduced by the command.
//
// disk is the copy of the lockfile on disk, empty without one, and parses says
// whether bytes are in the lockfile's format at all.
func (r *Run) ChooseBaseline(disk string, parses func([]byte) bool) (Baseline, *Stop) {
	r.base = Baseline{Kind: "empty"}
	name := r.Manager.Lockfile()
	const cannotTell = ", so what the command introduces cannot be told"
	var onDisk []byte
	if disk != "" {
		raw, err := os.ReadFile(disk)
		if err != nil {
			return r.base, Broken("cannot read back the snapshot of "+name, "fix temporary storage and retry")
		}
		onDisk = raw
	}
	committed, err := ReadCommitted(r.Gate.Host, r.Project, name)
	history := Baseline{Kind: "committed"}
	if err != nil {
		return r.base, history.Refuse("the committed lockfile cannot be read ("+err.Error()+")"+cannotTell, "repair the repository and retry")
	}
	history.IsDisk = committed.Found && disk != "" && bytes.Equal(committed.Raw, onDisk)
	if committed.Found && !parses(committed.Raw) {
		return r.base, history.Refuse("the committed lockfile cannot be parsed"+cannotTell, "repair the lockfile and retry")
	}
	if history.IsDisk {
		history.File = disk
		r.base = history
		return r.base, nil
	}
	var ignored []projectlane.Ignored
	if disk != "" {
		sum := sha256.Sum256(onDisk)
		_, found, bad, err := projectlane.ReadRecorded(r.Storage.Dir("state"), r.Project, name, hex.EncodeToString(sum[:]))
		if err != nil {
			return r.base, Missing("the recorded baselines cannot be consulted", "run safe doctor and retry")
		}
		if ignored = bad; found {
			r.base = Baseline{Kind: "recorded", File: disk, IsDisk: true}
		}
	}
	if r.base.File == "" && committed.Found {
		history.File = r.Scratch + "/baseline-committed"
		if WriteFile(history.File, committed.Raw) != nil {
			return r.base, Broken("the committed lockfile cannot be kept for this command", "fix temporary storage and retry")
		}
		r.base = history
	}
	if len(ignored) > 0 {
		r.Say("%s; the lockfile on disk is therefore not a recorded baseline, and the baseline used instead is the %s one",
			laneredact.Text(fmt.Sprintf("ignored record %s: %s", ignored[0].Digest, ignored[0].Why)), r.base.Kind)
	}
	return r.base, nil
}

func (r *Run) sayBaseline() {
	switch r.base.Kind {
	case "committed":
		r.Say("baseline: the lockfile committed at the head of the git work tree")
	case "recorded":
		r.Say("baseline: a lockfile safe judged clear and recorded for this project")
	default:
		r.Say("baseline: empty (no lockfile is committed or stored: the whole resolved graph is introduced)")
	}
}

// Digest is a file's content as the binder and the report name it.
func Digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// fileDigest is the digest of a file on disk: absent, unreadable or Digest.
func fileDigest(path string) string {
	raw, err := ReadFile(path)
	switch {
	case os.IsNotExist(err):
		return "absent"
	case err != nil:
		if !Regular(path) {
			return "absent"
		}
		return "unreadable"
	}
	return Digest(raw)
}
