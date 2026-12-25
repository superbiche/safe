//go:build linux

package uv

import (
	"reflect"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/tomlread"
)

// What the lane cannot judge goes to today's gate when the project is an
// established one: nobody is worse off for having the lane. It is refused when
// this command or an uncommitted change brings it, and the operator can answer
// that refusal.
//
// A project with such a shape is edited like any other. So the question is not
// whether its files are the committed ones, but whether the committed ones had
// the very same thing in them.

// beyond ends the command for a form of it, or something of the machine or the
// environment, that the lane does not carry. No file holds it, so the files the
// plan rests on have to be the committed ones.
func (c *command) beyond(r *lane.Run, what string) *lane.Stop {
	r.Collect(what, "pyproject.toml", "uv.lock", "uv.toml")
	// These are read again where they are: nothing was copied yet, or the copy
	// was only of use to the lane.
	return c.decide(r, r.Project)
}

// here ends the command for something of this machine that the lane does not
// carry. Neither the command nor a change in the project brought it.
func (c *command) here(r *lane.Run, what string) *lane.Stop {
	return r.OneShot(what + " is not covered by the project lane")
}

// collect notes a cause that files hold. before tells that the committed ones
// held it too. Without files it lies in a directory beside the project.
func (c *command) collect(r *lane.Run, text string, before bool, files ...string) {
	if before {
		files = nil
	} else if len(files) == 0 {
		c.beside = append(c.beside, text)
	}
	r.Collect(text, files...)
}

// held is what the committed manifest of a directory tells. One beside the
// project that no commit holds has no earlier state: it is taken as it is.
func (c *command) held(r *lane.Run, dir string, before bool) bool {
	_, own := rel(r.Project, dir)
	return before || !own && c.head(r, dir, "pyproject.toml") == nil
}

// decide ends the routing. uv remove brings nothing in, and today's gate always
// let it through: it goes there for any cause.
func (c *command) decide(r *lane.Run, snapshot string) *lane.Stop {
	stop := r.Decide(snapshot)
	if stop != nil && stop.Route != lane.Refused && len(c.beside) > 0 && c.line.verb != "remove" {
		return lane.Refusef(host.Policy, "commit the change there, or put the project in a form the lane covers, then retry",
			"%s is not covered by the project lane, and only an uncommitted change in a directory beside the project brings it", c.beside[0]).As(lane.ProjectShape)
	}
	if stop != nil && stop.Route == lane.Refused && c.line.verb == "remove" {
		return r.OneShot(stop.Stake)
	}
	return stop
}

// headManifest is the committed pyproject.toml of a directory, an empty one
// when there is none to read.
func (c *command) headManifest(r *lane.Run, dir string) manifest {
	doc, _ := tomlread.Parse(c.head(r, dir, "pyproject.toml"))
	return manifest{doc}
}

func (c *command) head(r *lane.Run, dir, name string) []byte {
	committed, err := lane.ReadCommitted(r.Gate.Host, dir, name)
	if err != nil || !committed.Found {
		return nil
	}
	return committed.Raw
}

// hadSource reports whether a manifest gives a package that same source.
func (m manifest) hadSource(name string, entry tomlread.Table) bool {
	names, entries := m.sources()
	for i := range names {
		if names[i] == name && reflect.DeepEqual(entries[i], entry) {
			return true
		}
	}
	return false
}

// hadLocked reports whether the committed uv.lock has a package, from the same
// place when the package gives one. Its version may be another.
func (c *command) hadLocked(r *lane.Run, p pkg) bool {
	if !c.headRead {
		c.headRead = true
		c.headLock, _ = readLock(c.head(r, r.Project, "uv.lock"))
	}
	if c.headLock == nil {
		return false
	}
	for _, have := range c.headLock.find(p.name) {
		if p.source == "" || have.source == p.source && standing(have.from) == standing(p.from) {
			return true
		}
	}
	return false
}

// standing is a source without the commit it stands at.
func standing(from string) string {
	from, _, _ = strings.Cut(from, "#")
	return from
}

// unregistered collects the indexes of the project's files that the operator
// did not register. uv reaches them without the password that may be needed:
// the lane gives none to an address that only the project vouches for.
func (c *command) unregistered(r *lane.Run) (found bool) {
	view, stop := r.Private()
	if stop != nil {
		return false
	}
	before := indexes(c.headManifest(r, r.Project).uv())
	if doc, err := tomlread.Parse(c.head(r, r.Project, "uv.toml")); err == nil {
		before = append(before, indexes(doc)...)
	}
	own := indexes(c.rt.operatorSettings())
	for _, i := range append(indexes(c.root.uv()), indexes(c.fromFile)...) {
		if strings.TrimRight(i.url, "/") == publicIndex || slices.Contains(own, i) || registered(view, i.url) {
			continue
		}
		c.collect(r, "an index that the operator did not register ("+laneredact.Text(hostOf(i.url))+")", slices.Contains(before, i), "pyproject.toml", "uv.toml")
		found = true
	}
	return found
}
