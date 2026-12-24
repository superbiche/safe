//go:build linux

package lane

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/releases"
	"github.com/superbiche/safe/internal/seam"
)

// A refusal that is about a version says which versions pass in its place, with
// the command that asks for each. An agent can then go on alone, and only a
// package that has none waits, for a date or for the operator.

// Pick is a version to ask for in place of one that was refused.
type Pick struct {
	Name, Version string
	// Alias is the name it is installed under when that is not its own, and
	// Dir the workspace that names it, "" for the project.
	Alias, Dir string
	// Direct: the project itself names it. CrossesMajor: the version is of
	// another major version than the one the project has.
	Direct, CrossesMajor bool
}

// Reworded is a command line with other packages in place of those it names,
// at its end.
func Reworded(args, named, now []string) (words []string) {
	left := slices.Clone(named)
	for _, word := range args {
		if at := slices.Index(left, word); at >= 0 {
			left = slices.Delete(left, at, at+1)
			continue
		}
		words = append(words, word)
	}
	return append(words, now...)
}

const (
	// candidateLimit bounds what a refusal reads for its table.
	candidateLimit = 45 * time.Second
	// maxRefused is how many refused packages get their versions looked up.
	maxRefused = 5
	// maxBringers is how many of the packages that bring one are named.
	maxBringers = 3
)

// offer prints the table of a refusal and gives the refusal's last words, which
// name the command to run when there is one that passes.
func (r *Run) offer(d *decision, todo string) string {
	picked, bundled := r.versionsRefused(d)
	if len(picked) == 0 {
		return todo
	}
	r.lookUp(d, picked, bundled)
	d.refused = picked
	command := r.nameCommands(d, picked)
	for _, refused := range picked {
		for _, line := range candidateLines(refused, d.target.Named(identity{Name: refused.Name, Version: refused.Version}) == nil, bundled[refused.Name+"@"+refused.Version]) {
			r.Say("%s", laneredact.Text(line))
		}
	}
	crosses := func(c projectlane.Candidate) bool { return c.CrossesMajor }
	if slices.ContainsFunc(picked, func(p projectlane.Refused) bool { return slices.ContainsFunc(p.Passing, crosses) }) {
		for _, line := range tiers {
			r.Say("%s", line)
		}
	}
	if command == "" {
		return todo
	}
	run := "run `" + command + "`, which passes"
	if slices.ContainsFunc(picked, func(p projectlane.Refused) bool { return p.Best().CrossesMajor }) {
		run += " and crosses a major version (what to check is above)"
	}
	return laneredact.Text(strings.NewReplacer(anotherVersion, run, olderVersion, run, removeIt, run+", or "+removeIt).Replace(todo))
}

// The words of a refusal that send the reader to look for a version.
const (
	anotherVersion = "choose a version without it"
	olderVersion   = "name an older exact version"
	removeIt       = "remove it from the dependency graph"
)

// tiers come with a version that crosses a major one, and only then.
var tiers = []string{
	"a version that crosses a major version can break the project. Read its migration guide, then decide by what it changes here:",
	"  1. nothing that touches this project, or 2. mechanical changes that the guide describes, with no change of behaviour: do it, run the project's own checks (build, types, tests), and tell the operator afterwards",
	"  3. more work, a change of behaviour, a design choice, checks that fail, or a use of the package that no test covers: ask the operator first, in prose",
	"  4. a migration of the whole project: do not start it, say what it would take",
}

// versionsRefused are the public artifacts the decision refuses for a finding
// that another version may not have. bundled has the ones refused for what
// their archive carries.
func (r *Run) versionsRefused(d *decision) (list []projectlane.Refused, bundled map[string]string) {
	bundled = map[string]string{}
	switch d.report.Outcome.Class {
	case projectlane.ClassMalice, projectlane.ClassBlockingAdvisory, projectlane.ClassAdverseAdvisory, projectlane.ClassWait:
	default:
		return nil, nil
	}
	seen := map[identity]bool{}
	for _, class := range []string{projectlane.ClassMalice, projectlane.ClassBlockingAdvisory, projectlane.ClassAdverseAdvisory, projectlane.ClassWait} {
		for _, item := range d.items(class) {
			id := identity{Name: item.Name, Version: item.Version}
			if seen[id] || !slices.Contains(d.asked, id) {
				continue
			}
			seen[id] = true
			refused := projectlane.Refused{Name: id.Name, Version: id.Version, Direct: len(d.target.Named(id)) > 0, Passing: []projectlane.Candidate{}}
			if !refused.Direct {
				refused.BroughtBy = d.target.Bringers(id, d.baseline)
				refused.BroughtBy = refused.BroughtBy[:min(len(refused.BroughtBy), maxBringers)]
			}
			if at := slices.IndexFunc(d.target.Occurrences, func(o projectlane.Occurrence) bool { return o.Identity() == id }); at >= 0 {
				refused.Has = d.baseline.Has(d.target.Occurrences[at])
			}
			if len(item.Carried) > 0 {
				bundled[id.Name+"@"+id.Version] = item.Carried[0]
			}
			list = append(list, refused)
		}
	}
	slices.SortStableFunc(list, func(a, b projectlane.Refused) int { return cmp.Compare(first(b.Direct), first(a.Direct)) })
	return list[:min(len(list), maxRefused)], bundled
}

func first(yes bool) int {
	if yes {
		return 1
	}
	return 0
}

// lookUp judges the other versions of the refused packages.
func (r *Run) lookUp(d *decision, list []projectlane.Refused, bundled map[string]string) {
	if _, ok := seam.Value("releases_old"); ok {
		// No registry of the suite has these versions.
		return
	}
	ctx, cancel := context.WithTimeout(r.ctx, candidateLimit)
	defer cancel()
	eco, _ := projectlane.EcosystemOf(r.Manager.Ecosystem())
	reader := r.RegistryReader()
	found := make([][]projectlane.ReleaseReading, len(list))
	var wait sync.WaitGroup
	for i := range list {
		refused := &list[i]
		if !r.asks(refused) || bundled[refused.Name+"@"+refused.Version] != "" || r.blocklisted(d, refused.Name) {
			continue
		}
		wait.Add(1)
		go func() {
			defer wait.Done()
			every, failure := reader.Every(ctx, refused.Name, hostIn(d.target, *refused))
			if refused.Unread = failure != ""; refused.Unread {
				return
			}
			var versions []string
			for version := range every.Listed {
				if !every.Withdrawn[version] {
					versions = append(versions, version)
				}
			}
			found[i] = dated(ctx, reader, eco.Shortlist(versions, refused.Version, refused.Has), *refused, hostIn(d.target, *refused), every)
		}()
	}
	wait.Wait()
	r.checkpoint()
	var ids []identity
	var names []string
	for i, refused := range list {
		for _, release := range found[i] {
			if id := (identity{Name: refused.Name, Version: release.Version}); !slices.Contains(d.asked, id) {
				ids = append(ids, id)
			}
		}
		if len(found[i]) > 0 {
			names = append(names, refused.Name)
		}
	}
	if len(names) == 0 {
		return
	}
	in := r.input(d)
	if len(ids) > 0 {
		// Side by side: neither writes what the other reads.
		var socket projectlane.SocketEvidence
		cached := make(chan struct{})
		go func() {
			defer close(cached)
			raw, why := r.readSocket(socketRequest{Roots: []identity{}, Cached: ids}, false, "")
			socket = cachedBlocks(ids, raw, why)
		}()
		until, _ := ctx.Deadline()
		evidence, why, _ := r.askAdvisories(ids, names, time.Until(until))
		<-cached
		r.checkpoint()
		if why != "" {
			for i := range list {
				list[i].Unread = list[i].Unread || len(found[i]) > 0
			}
			return
		}
		in.Evidence.Identities = append(slices.Clone(in.Evidence.Identities), evidence.Identities...)
		blocks := in.Socket.CachedBlocks
		in.Socket = &projectlane.SocketEvidence{SchemaVersion: projectlane.SocketSchema, CachedBlocks: append(slices.Clone(blocks), socket.CachedBlocks...)}
	} else {
		in.Socket = &projectlane.SocketEvidence{SchemaVersion: projectlane.SocketSchema, CachedBlocks: in.Socket.CachedBlocks}
	}
	in.Releases = &projectlane.Releases{SchemaVersion: projectlane.ReleasesSchema, Now: time.Now().UTC().Format(time.RFC3339Nano), Policy: r.Policy}
	for i := range list {
		if len(found[i]) == 0 {
			continue
		}
		passing, next := projectlane.InPlace(in, identity{Name: list[i].Name, Version: list[i].Version}, list[i].Has, found[i])
		list[i].Passing, list[i].Next = nonNil(passing), next
	}
}

// asks reports whether other versions of a package are any use: a manager that
// can only ask for the packages the project names has no command for the rest.
func (r *Run) asks(refused *projectlane.Refused) bool {
	return refused.Direct || r.Manager.Again(r, []Pick{{Name: refused.Name, Version: refused.Version}}) != nil
}

// The blocklist knows names, no versions.
func (r *Run) blocklisted(d *decision, name string) bool {
	return slices.ContainsFunc(d.evidence.Blocklist, func(hit projectlane.BlocklistHit) bool { return hit.Name == name })
}

func hostIn(graph projectlane.Graph, refused projectlane.Refused) string {
	for _, o := range graph.Occurrences {
		if o.Name == refused.Name && o.Version == refused.Version && o.Host != "" {
			return o.Host
		}
	}
	return ""
}

// dated gives each version its publish time: the list's, else the one of its
// own record.
func dated(ctx context.Context, reader *releases.Reader, versions []string, refused projectlane.Refused, host string, every releases.Document) []projectlane.ReleaseReading {
	list := make([]projectlane.ReleaseReading, len(versions))
	var missing []releases.Query
	for i, version := range versions {
		list[i] = projectlane.ReleaseReading{Name: refused.Name, Version: version, Host: host, Status: projectlane.ReadingMissing}
		if at, err := time.Parse(time.RFC3339, every.Times[version]); err == nil {
			list[i].Status, list[i].Published = projectlane.ReadingRead, at.UTC().Format(time.RFC3339Nano)
		} else if len(every.Times) == 0 {
			missing = append(missing, releases.Query{Name: refused.Name, Version: version, Host: host})
		}
	}
	for _, result := range reader.Read(ctx, missing) {
		if at := slices.Index(versions, result.Version); result.OK && !result.Bounded {
			list[at].Status, list[at].Published = projectlane.ReadingRead, result.Published.UTC().Format(time.RFC3339Nano)
		}
	}
	return list
}

// nameCommands gives each version the command that asks for it, and for the
// best version of the other packages that were refused: one of them alone would
// be refused again. all asks for the best version of each, "" when one has none
// or when no single command reaches them.
func (r *Run) nameCommands(d *decision, list []projectlane.Refused) (all string) {
	pick := func(refused projectlane.Refused, c projectlane.Candidate) Pick {
		p := Pick{Name: refused.Name, Version: c.Version, Direct: refused.Direct, CrossesMajor: c.CrossesMajor}
		if named := d.target.Named(identity{Name: refused.Name, Version: refused.Version}); len(named) > 0 {
			p.Alias, p.Dir = named[0].Alias, named[0].Dir
		}
		return p
	}
	command := func(i int, c projectlane.Candidate) (text string, whole bool) {
		picks, whole := []Pick{pick(list[i], c)}, true
		for j, other := range list {
			if j == i {
				continue
			}
			best := other.Best()
			if best == nil {
				whole = false
			} else if p := pick(other, *best); p.Dir == picks[0].Dir {
				picks = append(picks, p)
			} else {
				whole = false
			}
		}
		var words []string
		for _, word := range r.Manager.Again(r, picks) {
			words = append(words, quoted(word))
		}
		return strings.Join(words, " "), whole
	}
	for i := range list {
		for j := range list[i].Passing {
			list[i].Passing[j].Command, _ = command(i, list[i].Passing[j])
		}
		if list[i].Next != nil {
			list[i].Next.Command, _ = command(i, *list[i].Next)
		}
	}
	if best := list[0].Best(); best != nil {
		if text, whole := command(0, *best); whole {
			return text
		}
	}
	return ""
}

func quoted(word string) string {
	const plain = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789@%+=:,./^~_-"
	if word != "" && word[0] != '~' && strings.Trim(word, plain) == "" {
		return word
	}
	return "'" + strings.ReplaceAll(word, "'", `'\''`) + "'"
}

func candidateLines(refused projectlane.Refused, transitive bool, bundled string) (lines []string) {
	what := refused.Name + "@" + refused.Version
	say := func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	if transitive {
		var by, without []string
		for _, b := range refused.BroughtBy {
			by = append(by, b.Name+"@"+b.Version)
			if b.Without != "" {
				without = append(without, b.Name+"@"+b.Without)
			}
		}
		switch {
		case len(by) == 0:
			say("%s is no dependency of the project's own, and the lockfile does not say which of them brings it", what)
		case len(without) > 0:
			say("%s comes with %s; the project had %s, without it", what, strings.Join(by, ", "), strings.Join(without, ", "))
		default:
			say("%s comes with %s. Which other version of that one is without it is known only by resolving it: name one exactly and the lane judges it before anything is installed", what, strings.Join(by, ", "))
		}
	}
	if bundled != "" {
		say("%s is refused for %s in its own archive; what its other versions carry is known only by resolving one", what, bundled)
		return lines
	}
	has := ""
	if refused.Has != "" {
		has = " (the project has " + refused.Has + ")"
	}
	switch {
	case len(refused.Passing) > 0:
		say("versions that pass in place of %s%s:", what, has)
		rows := make([][3]string, len(refused.Passing))
		var width [3]int
		for i, c := range refused.Passing {
			rows[i] = [3]string{c.Version, why(c), "same major version"}
			if c.CrossesMajor {
				rows[i][2] = "crosses a major version"
			}
			for column, text := range rows[i] {
				width[column] = max(width[column], len(text))
			}
		}
		for i, c := range refused.Passing {
			say("%s", strings.TrimRight(fmt.Sprintf("  %-*s  %-*s  %-*s  %s", width[0], rows[i][0], width[1], rows[i][1], width[2], rows[i][2], c.Command), " "))
		}
	case refused.Next != nil:
		say("no version passes in place of %s now%s; %s is the first that will, on %s", what, has, refused.Next.Version, refused.Next.Installable)
		if refused.Next.Command != "" {
			say("  %s", refused.Next.Command)
		}
	case refused.Unread:
		say("the other versions of %s could not be read in time, so none is proposed", refused.Name)
	case refused.Direct:
		say("no other version of %s passes%s", refused.Name, has)
	}
	return lines
}

// why says in a few words why a version passes.
func why(c projectlane.Candidate) string {
	text := "publish time unknown"
	if c.Published != "" {
		text = fmt.Sprintf("%s, %d days old", c.Published[:len("2006-01-02")], c.AgeDays)
	}
	if len(c.Fixes) > 0 {
		text += ", fixes " + c.Fixes[0] + andMore(len(c.Fixes)-1, " and %d more")
	}
	switch {
	case c.Keeps+c.BelowHigh == 0:
		text += ", no advisory"
	case c.BelowHigh == 0:
		text += fmt.Sprintf(", keeps %d the project already has", c.Keeps)
	case c.Keeps == 0:
		text += fmt.Sprintf(", %d below high", c.BelowHigh)
	default:
		text += fmt.Sprintf(", keeps %d and adds %d below high", c.Keeps, c.BelowHigh)
	}
	return text
}
