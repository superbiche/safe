//go:build linux

package uv

import (
	"bytes"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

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
	c.collect(what, false)
	// They are read again where they are: nothing was copied yet, or the copy was
	// only of use to the lane.
	return c.decide(r, r.Project)
}

// here ends the command for something of this machine that the lane does not
// carry. Neither the command nor a change in the project brought it.
func (c *command) here(r *lane.Run, what string) *lane.Stop {
	return r.OneShot(what + " is not covered by the project lane")
}

// noted is a cause, and whether the committed files brought it already.
type noted struct {
	text   string
	before bool
}

func (c *command) collect(text string, before bool) {
	c.noted = append(c.noted, noted{text, before})
}

// decide ends the routing. A cause that the committed files did not have is
// one that the command brings, or a change in a file the plan rests on: then
// every one of those has to be the committed one. So does a cause they had when
// the settings of uv changed since, which can have it built with something
// else.
//
// uv remove brings nothing in, and today's gate always let it through: it goes
// there for any cause.
func (c *command) decide(r *lane.Run, snapshot string) *lane.Stop {
	same := !slices.ContainsFunc(c.noted, func(n noted) bool { return n.before }) || c.sameSettings(r)
	changed := ""
	if slices.ContainsFunc(c.noted, func(n noted) bool { return !n.before || !same }) {
		changed = c.changedElsewhere(r)
	}
	for _, n := range c.noted {
		if n.before && same {
			r.Collect(n.text)
			continue
		}
		r.Collect(n.text, c.inputs(r)...)
		if changed != "" {
			r.CollectChanged(n.text, changed)
		}
	}
	c.noted = nil
	stop := r.Decide(snapshot)
	if stop != nil && stop.Route == lane.Refused && c.line.verb == "remove" {
		return r.OneShot(stop.Stake)
	}
	return stop
}

// inputs are the files of the project that the plan rests on.
func (c *command) inputs(r *lane.Run) []string {
	files := []string{"pyproject.toml", "uv.lock", "uv.toml"}
	for _, name := range sortedKeys(c.taken) {
		if inside, own := rel(r.Project, name); own && c.taken[name] != aLink && !slices.Contains(files, inside) {
			files = append(files, inside)
		}
	}
	return files
}

// changedElsewhere is the first of the other files that an uncommitted change
// was made to: a link, what setuptools reads beside a manifest, and the files
// of directories beside or above the project. One of those that is in no
// repository has no earlier state: it is taken as it is.
func (c *command) changedElsewhere(r *lane.Run) string {
	for _, name := range sortedKeys(c.taken) {
		dir, base := path.Dir(name), path.Base(name)
		var files []string
		inside, own := rel(r.Project, dir)
		if !own {
			inside, files = dir, []string{base}
			if !c.commit(r, dir, base).Repository {
				continue
			}
		}
		if c.taken[name] == aLink {
			files = []string{base}
		}
		if base == "pyproject.toml" && name != c.higher && c.taken[name] != "absent" && c.taken[name] != aLink {
			files = append(files, "setup.py", "setup.cfg")
		}
		for _, file := range files {
			if !c.asCommitted(r, dir+"/"+file) {
				return laneredact.Text(path.Join(inside, file))
			}
		}
	}
	return ""
}

// asCommitted reports whether a file is the committed one. A link is when the
// commit has that link, and the file it leads to is the committed one as well.
// What lies in no repository is taken as it is.
func (c *command) asCommitted(r *lane.Run, name string) bool {
	for range 40 { // as many links as the kernel follows
		dir, base := path.Dir(name), path.Base(name)
		committed := c.commit(r, dir, base)
		if !committed.Repository {
			return true
		}
		to, err := os.Readlink(name)
		if err != nil {
			raw, err := lane.ReadFile(name)
			return (err == nil || os.IsNotExist(err)) && bytes.Equal(raw, committed.Raw)
		}
		if was, found := lane.CommittedLink(r.Gate.Host, dir, base); !found || to != was {
			return false
		}
		if !path.IsAbs(to) {
			to = dir + "/" + to
		}
		// Only the directory is followed here: the last part can be a link of its own.
		at, last := path.Split(to)
		if at, err = filepath.EvalSymlinks(at); err != nil {
			return os.IsNotExist(err)
		}
		name = path.Join(at, last)
	}
	return false
}

// choosing are the settings that say which packages the project wants, as its
// dependencies do. The others can change how one is built or where from.
var choosing = strings.Fields(`dev-dependencies default-groups dependency-groups override-dependencies constraint-dependencies exclude-dependencies
	sources workspace`)

// sameSettings reports whether the committed files give uv the same settings.
func (c *command) sameSettings(r *lane.Run) bool {
	settings := func(raw []byte, name string) tomlread.Table {
		doc, _ := tomlread.Parse(raw)
		if path.Base(name) == "pyproject.toml" {
			doc = manifest{doc}.uv()
		}
		kept := tomlread.Table{}
		for key, value := range doc {
			if !slices.Contains(choosing, key) {
				kept[key] = value
			}
		}
		return kept
	}
	for _, name := range []string{r.Project + "/pyproject.toml", r.Project + "/uv.toml", c.higher} {
		if name == "" {
			continue
		}
		committed := c.commit(r, path.Dir(name), path.Base(name))
		if name == c.higher && !committed.Repository {
			continue
		}
		raw, _ := os.ReadFile(c.at(name))
		if inside, own := rel(r.Project, name); own {
			raw, _ = os.ReadFile(c.snapshot + "/" + inside)
		}
		if !reflect.DeepEqual(settings(raw, name), settings(committed.Raw, name)) {
			return false
		}
	}
	return true
}

// loose reports whether a directory is beside the project and in no
// repository. It has no earlier state then: it is taken as it is.
func (c *command) loose(r *lane.Run, dir string) bool {
	_, own := rel(r.Project, dir)
	return !own && !c.commit(r, dir, "pyproject.toml").Repository
}

// headManifest is the committed pyproject.toml of a directory, an empty one
// when there is none to read.
func (c *command) headManifest(r *lane.Run, dir string) manifest {
	doc, _ := tomlread.Parse(c.head(r, dir, "pyproject.toml"))
	return manifest{doc}
}

func (c *command) head(r *lane.Run, dir, name string) []byte {
	return c.commit(r, dir, name).Raw
}

// commit is what the head commit has of a file. One that cannot be read has
// nothing of it.
func (c *command) commit(r *lane.Run, dir, name string) lane.Committed {
	known, asked := c.commits[dir+"/"+name]
	if !asked {
		var err error
		if known, err = lane.ReadCommitted(r.Gate.Host, dir, name); err != nil {
			known = lane.Committed{Repository: true}
		}
		if c.commits == nil {
			c.commits = map[string]lane.Committed{}
		}
		c.commits[dir+"/"+name] = known
	}
	return known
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

// committedLock is the uv.lock of the head commit, an empty one without it.
func (c *command) committedLock(r *lane.Run) *lockfile {
	if !c.headRead {
		c.headRead = true
		c.headLock, _ = readLock(c.head(r, r.Project, "uv.lock"))
	}
	if c.headLock == nil {
		return &lockfile{}
	}
	return c.headLock
}

// hadLocked reports whether the committed uv.lock has a package from the same
// place. Its version may be another.
func (c *command) hadLocked(r *lane.Run, p pkg) bool {
	return slices.ContainsFunc(c.committedLock(r).find(p.name), func(have pkg) bool {
		return have.source == p.source && standing(have.from) == standing(p.from)
	})
}

// hadLockedAt reports whether the committed uv.lock has a package of the
// project's own in that directory.
func (c *command) hadLockedAt(r *lane.Run, name, dir string) bool {
	return slices.ContainsFunc(c.committedLock(r).find(name), func(have pkg) bool {
		return have.local() && path.Clean(join(r.Project, have.from)) == dir
	})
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
		c.collect("an index that the operator did not register ("+laneredact.Text(hostOf(i.url))+")", slices.Contains(before, i))
		found = true
	}
	return found
}
