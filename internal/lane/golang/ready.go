//go:build linux

package golang

import (
	"bytes"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/lane"
)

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
	if err != nil || len(read.modules) > 0 {
		return false
	}
	if c.workFile == "" || c.vendor != "" {
		// go adds no hash to go.sum on its own.
		return true
	}
	// It does add those a workspace lacks.
	var own, wanted []string
	for _, m := range d.Mods {
		mod, err := readModfile([]byte(m.Mod))
		if err != nil {
			return false
		}
		own = append(own, mod.module)
		for _, r := range mod.requires {
			wanted = append(wanted, r.path)
		}
	}
	return !slices.ContainsFunc(wanted, func(path string) bool { return !slices.Contains(own, path) && !slices.Contains(read.local, path) })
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
