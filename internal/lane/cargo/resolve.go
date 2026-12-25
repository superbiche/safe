//go:build linux

package cargo

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/releases"
)

// Resolve makes the plan: the Cargo.lock as it is when the manifests ask for
// nothing else, or the one that cargo writes in a copy of the project.
func (c *command) Resolve(r *lane.Run) *lane.Stop {
	r.Plan.Lockfile = c.base + c.root + "/" + lockName
	var stop *lane.Stop
	switch {
	case c.line.changes():
		stop = c.change(r)
	case (c.line.locked || c.line.frozen) && r.Plan.Before != "":
		// cargo stops when it needs another one.
	default:
		stop = c.refresh(r)
	}
	if stop != nil {
		return stop
	}
	raw, err := lane.ReadFile(r.Plan.Lockfile)
	if err != nil {
		if c.line.locked || c.line.frozen {
			return &lane.Stop{Route: lane.HandOver} // cargo says that better
		}
		return lane.Refuse(host.Policy, "cargo wrote no Cargo.lock", "run cargo generate-lockfile, then retry").As(lane.ProjectShape)
	}
	if c.plan, err = readLock(raw); err != nil {
		return lane.Refuse(host.Policy, "the Cargo.lock of the plan cannot be read ("+err.Error()+")", "repair Cargo.lock and retry")
	}
	c.changed = map[string][]byte{}
	for dir, was := range c.manifests {
		now, err := lane.ReadFile(c.base + dir + "/" + manifestName)
		if err != nil {
			return lane.Broken("the copy of a manifest cannot be read back", "fix temporary storage and retry")
		}
		if !bytes.Equal(was, now) {
			c.changed[dir] = now
		}
	}
	same := false
	if r.Plan.Before != "" {
		was, err := lane.ReadFile(r.Plan.Before)
		same = err == nil && bytes.Equal(was, raw)
	}
	if !c.line.changes() {
		r.Plan.Frozen, r.Plan.Unchanged, r.Plan.Fallback = same, same, same
	}
	if same && c.judgedBefore(raw) {
		return c.settled(r, raw)
	}
	if !same && r.Gate.AuditOnly {
		return r.OneShot(boundByNothing)
	}
	c.roots(r)
	if stop := c.outside(r); stop != nil {
		return stop
	}
	return c.vouch(r)
}

// judgedBefore reports whether this very Cargo.lock was judged for the
// project, with whatever manifests.
func (c *command) judgedBefore(raw []byte) bool {
	store, err := lane.JudgedStore(c.gate, ecosystem)
	if err != nil {
		return false
	}
	_, found := store.Find(raw, c.root)
	return found && len(c.changed) == 0
}

// settled keeps that a judged Cargo.lock is also the one of these manifests:
// cargo itself found that they need no other.
func (c *command) settled(r *lane.Run, raw []byte) *lane.Stop {
	if store, err := lane.JudgedStore(c.gate, ecosystem); err == nil {
		store.Keep(raw, c.root, c.notes(raw))
	}
	r.SayText(string(c.said))
	c.ready = true
	return &lane.Stop{Route: lane.HandOver}
}

// refresh has cargo bring Cargo.lock in line with the manifests, as a build
// does on its own. No version changes that the manifests do not ask for.
func (c *command) refresh(r *lane.Run) *lane.Stop {
	if r.Plan.Before != "" {
		// Most often there is nothing to do, and no need to ask the registry.
		said, code := c.run(r, nil, "update", "--workspace", "--offline")
		if c.line.offline && code != 0 {
			return failed(r, "cargo could not bring Cargo.lock in line with the manifests", said, code)
		}
		was, wasErr := lane.ReadFile(r.Plan.Before)
		now, nowErr := lane.ReadFile(r.Plan.Lockfile)
		if c.line.offline || code == 0 && wasErr == nil && nowErr == nil && bytes.Equal(was, now) {
			return nil
		}
		if lane.Copy(r.Plan.Before, r.Plan.Lockfile) != nil {
			return lane.Broken("cannot prepare the copy of the project", "fix temporary storage and retry")
		}
	}
	return c.aged(r, "cargo could not bring Cargo.lock in line with the manifests", []string{"update", "--workspace"})
}

// change runs a command that changes the crates in the copy of the project.
func (c *command) change(r *lane.Run) *lane.Stop {
	commands := [][]string{append([]string{c.line.verb}, c.line.resolving()...)}
	if c.line.verb == "add" || c.line.verb == "remove" {
		commands = append(commands, []string{"update", "--workspace"})
	}
	return c.aged(r, "cargo could not work out the crates", commands...)
}

// aged runs commands one after the other with cargo's own filter set to the
// operator's window, so that cargo takes an older version instead of one that
// must wait. Where no plan exists with it, the lane judges the one without.
func (c *command) aged(r *lane.Run, what string, commands ...[]string) *lane.Stop {
	try := func(env []string) (said []byte, code int) {
		for _, args := range commands {
			if c.line.offline && !slices.Contains(args, "--offline") {
				args = append(slices.Clone(args), "--offline")
			}
			more, code := c.run(r, env, args...)
			said = append(said, more...)
			if code != 0 {
				return said, code
			}
		}
		return said, 0
	}
	var env []string
	if r.Policy.CooldownDays > 0 {
		// A cargo before 1.100 does not know the setting.
		env = []string{"CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE=" + strconv.Itoa(r.Policy.CooldownDays) + " days"}
	}
	said, code := try(env)
	if code != 0 && env != nil && bytes.Contains(said, []byte("min-publish-age")) {
		if err := c.restore(r); err != nil {
			return lane.Broken("cannot prepare the copy of the project", "fix temporary storage and retry")
		}
		if said, code = try(nil); code == 0 {
			r.Say("cargo makes no plan with versions older than the cooldown alone; it was made without that filter, and is judged below")
		}
	}
	if code != 0 {
		return failed(r, what, said, code)
	}
	if c.line.changes() {
		c.said = said
	}
	return nil
}

// restore gives the copy the project's files again.
func (c *command) restore(r *lane.Run) error {
	for dir, raw := range c.manifests {
		if err := lane.WriteFile(c.base+dir+"/"+manifestName, raw); err != nil {
			return err
		}
	}
	if r.Plan.Before != "" {
		return lane.Copy(r.Plan.Before, r.Plan.Lockfile)
	}
	return nil
}

// roots are the crates the command names, at the versions the plan has and the
// baseline does not.
func (c *command) roots(r *lane.Run) {
	if c.line.verb != "add" && c.line.verb != "update" {
		return
	}
	for _, word := range c.line.named {
		if at := strings.LastIndex(word, "#"); at >= 0 {
			word = word[at+1:]
		}
		name, _, _ := strings.Cut(word, "@")
		name, _, _ = strings.Cut(name, ":")
		for _, found := range c.plan.find(name) {
			if found.public && !c.has(found) {
				r.Plan.Roots = append(r.Plan.Roots, projectlane.NamedRoot{Name: found.name, Version: found.version})
			}
		}
	}
}

// has reports whether the baseline has the very same crate.
func (c *command) has(want crate) bool {
	return slices.ContainsFunc(c.known.crates, func(known crate) bool {
		return known.key() == want.key() && known.hash == want.hash
	})
}

// outside says which crates have no public record. A source that neither the
// baseline nor the operator's configuration has is refused: nothing says
// whose code it is.
func (c *command) outside(r *lane.Run) *lane.Stop {
	var apart, unknown []string
	operator := c.operatorRegistries()
	for _, found := range c.plan.crates {
		if found.public {
			continue
		}
		apart = append(apart, found.key())
		listed := slices.ContainsFunc(c.known.crates, func(known crate) bool { return known.source == found.source })
		if !listed && !slices.ContainsFunc(operator, func(address string) bool {
			return found.source == address || found.source == "registry+"+address
		}) {
			unknown = append(unknown, found.key())
		}
	}
	if len(unknown) > 0 {
		kind := lane.ProjectShape
		if c.line.changes() {
			kind = lane.CommandForm
		}
		return r.Unsupported("a new source of crates with no public record: " + shown(unknown) + ", which").As(kind)
	}
	if len(apart) > 0 {
		r.Say("not from crates.io, so held to Cargo.lock alone and to no public advisory: %s", shown(apart))
	}
	return nil
}

func shown(list []string) string {
	text := strings.Join(list[:min(len(list), 5)], ", ")
	if len(list) > 5 {
		text += " and " + strconv.Itoa(len(list)-5) + " more"
	}
	return laneredact.Text(text)
}

// --- the registry ----------------------------------------------------------------

// record is one version in the index of crates.io.
type record struct {
	Name    string `json:"name"`
	Version string `json:"vers"`
	Digest  string `json:"cksum"`
	Time    string `json:"pubtime"`
	Yanked  bool   `json:"yanked"`
}

// index reads the index of crates.io: one line for each version. keep, when it
// is given, gets each version asked about.
func index(keep func(record)) releases.Registry {
	return releases.Registry{
		Path: func(name, _ string) string { return indexPath(name) },
		Parse: func(r io.Reader, wanted []string) (releases.Document, error) {
			return readIndex(r, func(version string) bool { return slices.Contains(wanted, version) }, keep)
		},
		List: func(r io.Reader) (releases.Document, error) {
			return readIndex(r, func(string) bool { return true }, nil)
		},
	}
}

func readIndex(r io.Reader, wanted func(version string) bool, keep func(record)) (releases.Document, error) {
	doc := releases.Document{Times: map[string]string{}, Listed: map[string]bool{}, Withdrawn: map[string]bool{}}
	lines := bufio.NewReader(r)
	for {
		line, err := lines.ReadBytes('\n')
		if text := bytes.TrimSpace(line); len(text) > 0 {
			var found record
			if json.Unmarshal(text, &found) != nil || found.Name == "" || doc.Name != "" && found.Name != doc.Name {
				return doc, errors.New("not the index of one crate")
			}
			doc.Name = found.Name
			if wanted(found.Version) {
				if doc.Listed[found.Version] {
					return doc, errors.New("a version is given twice")
				}
				doc.Listed[found.Version] = true
				if found.Yanked {
					doc.Withdrawn[found.Version] = true
				}
				if found.Time != "" {
					doc.Times[found.Version] = found.Time
				}
				if keep != nil {
					keep(found)
				}
			}
		}
		if err == io.EOF {
			return doc, nil
		}
		if err != nil {
			return doc, err
		}
	}
}

// indexPath is where the index has a crate.
func indexPath(name string) string {
	low := strings.ToLower(name)
	switch len(low) {
	case 0:
		return "/"
	case 1, 2:
		return "/" + strconv.Itoa(len(low)) + "/" + low
	case 3:
		return "/3/" + low[:1] + "/" + low
	}
	return "/" + low[:2] + "/" + low[2:4] + "/" + low
}

// recordsLimit bounds the reading of all the records of one command.
const recordsLimit = 5 * time.Minute

// writeOnly has every version read from the registry itself, and keeps the
// times for the reading of the cooldown that follows.
type writeOnly struct{ releases.Cache }

func (writeOnly) Get(string, string, string) (time.Time, bool) { return time.Time{}, false }

// vouch holds every crate that the baseline does not have to the index of
// crates.io. A Cargo.lock is a file of the project, and could have the digest
// of another archive under a trusted name.
func (c *command) vouch(r *lane.Run) *lane.Stop {
	var asked []crate
	var queries []releases.Query
	for _, found := range c.plan.crates {
		if found.public && !c.has(found) {
			asked = append(asked, found)
			queries = append(queries, releases.Query{Name: found.name, Version: found.version, Host: registryHost})
		}
	}
	if len(asked) == 0 {
		return nil
	}
	var lock sync.Mutex
	records := map[string]record{}
	reader := r.RegistryReader()
	reader.Cache = writeOnly{reader.Cache}
	reader.Registry = index(func(found record) {
		lock.Lock()
		defer lock.Unlock()
		records[found.Name+"@"+found.Version] = found
	})
	ctx, cancel := context.WithTimeout(context.Background(), recordsLimit)
	defer cancel()
	for i, result := range reader.Read(ctx, queries) {
		found, ok := records[asked[i].spec()]
		switch {
		case !ok && result.Failure == notListed:
			return lane.Refuse(host.Policy, "crates.io has no "+asked[i].spec(), "find out where that entry of Cargo.lock comes from; cargo update "+asked[i].name+" writes one that exists")
		case !ok:
			return lane.Missing("the record of crates.io for "+asked[i].spec()+" could not be read: "+result.Failure, "check connectivity and retry")
		case "sha256:"+found.Digest != asked[i].hash:
			return lane.Refuse(host.Policy, "Cargo.lock is not what crates.io records: "+asked[i].spec()+" has another digest there",
				"find out where that entry comes from; cargo update "+asked[i].name+" writes the one of crates.io").As(lane.ProjectShape)
		}
	}
	return nil
}

const notListed = "the registry's answer does not list this version"

// maxDiagnostic is how many of cargo's lines a failure shows.
const maxDiagnostic = 40

// failed shows the end of what cargo said and stops with its status.
func failed(r *lane.Run, what string, said []byte, code int) *lane.Stop {
	var lines []string
	for line := range strings.Lines(string(said)) {
		if text := laneredact.Text(strings.TrimRight(line, "\r\n")); strings.TrimSpace(text) != "" {
			lines = append(lines, strings.ReplaceAll(text, r.Scratch+"/project", ""))
		}
	}
	for _, line := range lines[max(0, len(lines)-maxDiagnostic):] {
		r.Gate.Host.Errorf("%s", line)
	}
	where := "cargo's own output is above"
	if len(lines) == 0 {
		where = "cargo printed nothing"
	}
	return lane.Refuse(code, what+" (cargo exit "+strconv.Itoa(code)+"); "+where, "fix the cause cargo printed and retry")
}
