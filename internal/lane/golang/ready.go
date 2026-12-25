//go:build linux

package golang

import (
	"bytes"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/projectlane"
)

// fastPath reports whether the command holds every condition of Route and can
// start go without entering the lane.
func (c *command) fastPath() bool {
	if c.odd != "" || c.line.changes() || c.line.overlay != "" || strings.Contains(c.root, "\n") || c.toolchainSumDBMaySkip() {
		return false
	}
	roots := c.gate.Host.Roots
	if (projectlane.OneShotStore{Home: roots.Home, Config: roots.Config}).CheckDir(c.root) != projectlane.OneShotNotPin {
		return false
	}
	return c.nothing() || c.judged()
}

// unhashedDownload reports whether "go mod download" names a module whose
// content hash is not in go.sum.
func (c *command) unhashedDownload(read contents) bool {
	if c.line.verb != "mod download" || len(c.line.named) == 0 {
		return false
	}
	for _, word := range c.line.named {
		if word == "all" {
			return true
		}
		if slices.Contains(read.own, word) || slices.Contains(read.local, word) {
			continue
		}
		if !slices.ContainsFunc(read.modules, func(f found) bool { return f.path == word || f.alias == word }) {
			return true
		}
	}
	return false
}

// nothing reports whether no module of others is part of the project.
func (c *command) nothing() bool {
	disk, err := c.Document(lane.FromDisk)
	if err != nil || !disk.Found {
		return false
	}
	d, err := readDocument(disk.Raw)
	if err != nil {
		return false
	}
	read, err := d.read()
	if err != nil || len(read.modules) > 0 || len(read.unhashed) > 0 || c.unhashedDownload(read) {
		return false
	}
	return true
}

// judged reports whether the project's module files were judged as they are
// and the modules that were on this machine then still are. It reads files
// and, the first time in a checkout, git.
func (c *command) judged() bool {
	store, err := lane.JudgedStore(c.gate, ecosystem)
	if err != nil {
		return false
	}
	disk, err := c.Document(lane.FromDisk)
	if err != nil || !disk.Found {
		return false
	}
	d, err := readDocument(disk.Raw)
	if err != nil {
		return false
	}
	read, err := d.read()
	if err != nil || len(read.unhashed) > 0 || c.unhashedDownload(read) {
		return false
	}
	view, err := privtrust.LoadStrict(privtrust.StoresForConfigRoot(c.gate.Host.Roots.Config))
	if err != nil {
		return false
	}
	for _, f := range read.modules {
		m := view.Match(ecosystem, f.path)
		if m.Lane == "none" {
			continue
		}
		origins := m.Origins
		if m.Lane == "private" {
			origins = []string{m.Origin}
		}
		if !slices.ContainsFunc(origins, func(origin string) bool { ok, _ := c.routed(m.Namespace[0], origin); return ok }) {
			return false
		}
	}
	contents := [][]byte{disk.Raw}
	if !c.whole {
		// A judgement of every module is one of those that count here.
		c.whole = true
		all, err := c.Document(lane.FromDisk)
		c.whole = false
		if err == nil {
			contents = append(contents, all.Raw)
		}
	}
	for _, content := range contents {
		notes, found := store.Find(content, c.root)
		if !found {
			continue
		}
		if !c.present(notes) {
			return false
		}
		// What a build fetched since then counts from now on.
		if now := c.notes(content); len(now) > len(notes) {
			store.Keep(content, c.root, now)
		}
		return true
	}
	for _, content := range contents {
		notes, found := store.Find(content, "")
		if !found || !c.present(notes) {
			continue
		}
		// Another checkout. These files count only as the ones it committed.
		committed, err := c.Document(c.committed)
		if err != nil || !committed.Found || !bytes.Equal(committed.Raw, disk.Raw) {
			return false
		}
		store.Keep(content, c.root, notes)
		return true
	}
	return false
}

func (c *command) committed(dir, name string) (lane.Committed, error) {
	return lane.ReadCommitted(c.gate.Host, dir, name)
}

func (c *command) present(notes []string) bool {
	for _, note := range notes {
		path, version, ok := strings.Cut(note, " ")
		if ok && !c.resident(module{path, version}) {
			return false
		}
	}
	return true
}

// resident reports whether the user's module cache has a module.
func (c *command) resident(m module) bool {
	path, version := escape(m.path), escape(m.version)
	return lane.Exists(c.env.GOMODCACHE+"/"+path+"@"+version) || lane.Exists(c.env.GOMODCACHE+"/cache/download/"+path+"/@v/"+version+".zip")
}

// Settled keeps that the files now in the project were judged.
func (c *command) Settled(r *lane.Run) {
	r.SayText(string(c.said))
	if !r.Recorded() {
		return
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
		r.Say("the judgement could not be kept (%v): the next command judges these files again", err)
	}
}

// notes are the modules of a document that are on this machine.
func (c *command) notes(content []byte) (notes []string) {
	d, err := readDocument(content)
	if err != nil || d.Vendor != "" {
		return nil
	}
	read, _ := d.read()
	for _, f := range append(read.modules, c.led...) {
		if c.resident(f.module) {
			notes = append(notes, f.path+" "+f.version)
		}
	}
	return notes
}
