//go:build linux

package cargo

import (
	"bytes"
	"path/filepath"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/lane"
)

const cratePrefix = "crate "

// judged reports whether this Cargo.lock was judged with these manifests, and
// the crates that were on this machine then still are. cargo then has nothing
// to change in it, and compiles nothing else. It reads files and, the first
// time in a checkout, git.
func (c *command) judged() bool {
	store, err := lane.JudgedStore(c.gate, ecosystem)
	if err != nil {
		return false
	}
	raw, err := lane.ReadFile(c.root + "/" + lockName)
	if err != nil {
		return false
	}
	if notes, found := store.Find(raw, c.root); found {
		if !c.same(notes) {
			return false
		}
		// What a build fetched since then counts from now on.
		if now := c.notes(raw); len(now) > len(notes) {
			store.Keep(raw, c.root, now)
		}
		return true
	}
	notes, found := store.Find(raw, "")
	if !found || !c.same(notes) || !c.committed(raw) {
		return false
	}
	store.Keep(raw, c.root, notes)
	return true
}

// committed reports whether a Cargo.lock is the one at the head of the git
// work tree: that of another checkout counts only as such.
func (c *command) committed(raw []byte) bool {
	committed, err := lane.ReadCommitted(c.gate.Host, c.root, lockName)
	return err == nil && committed.Found && bytes.Equal(committed.Raw, raw)
}

func (c *command) same(notes []string) bool {
	var state []string
	var crates []string
	for _, note := range notes {
		if name, ok := strings.CutPrefix(note, cratePrefix); ok {
			crates = append(crates, name)
		} else {
			state = append(state, note)
		}
	}
	if !slices.Equal(state, c.state()) {
		return false
	}
	resident := c.resident()
	return !slices.ContainsFunc(crates, func(name string) bool { return !resident[name] })
}

// notes are what the record of a Cargo.lock has: the manifests it was judged
// with and its crates that are on this machine.
func (c *command) notes(raw []byte) []string {
	notes := c.state()
	lock, err := readLock(raw)
	if err != nil {
		return notes
	}
	resident := c.resident()
	for _, found := range lock.crates {
		if name := found.name + "-" + found.version + ".crate"; found.public && resident[name] {
			notes = append(notes, cratePrefix+name)
		}
	}
	return notes
}

// resident are the archives in the user's cargo cache.
func (c *command) resident() map[string]bool {
	found := map[string]bool{}
	files, _ := filepath.Glob(c.home + "/registry/cache/*/*.crate")
	for _, file := range files {
		found[filepath.Base(file)] = true
	}
	return found
}

// Settled keeps that the Cargo.lock now in the project was judged.
func (c *command) Settled(r *lane.Run) {
	r.SayText(string(c.said))
	if !r.Recorded() {
		return
	}
	for dir, raw := range c.changed {
		c.manifests[dir] = raw
	}
	store, err := lane.JudgedStore(c.gate, ecosystem)
	if err != nil {
		return
	}
	raw, err := lane.ReadFile(r.Plan.Lockfile)
	if err != nil {
		return
	}
	if err := store.Keep(raw, c.root, c.notes(raw)); err != nil {
		r.Say("the judgement could not be kept (%v): the next command judges this Cargo.lock again", err)
	}
}
