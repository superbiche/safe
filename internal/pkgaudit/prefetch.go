package pkgaudit

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/auditmachine"
	"github.com/superbiche/safe/internal/audittool"
	"github.com/superbiche/safe/internal/discovery"
	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/strictjson"
)

// The prefetch scores, some calls a day, what the lockfiles of this machine
// hold, so that the commands that read the cache find a score there. It is the
// daily timer's: whatever Socket answers it asks nobody anything, and only
// known malware makes it fail.

const (
	prefetchUnits = 300 // a day, when the operator set nothing
	// The operator's machines share one quota, and Socket fills it up again in
	// an hour. A run leaves this much for the commands of that hour.
	prefetchReserve = 200
	// A score is read again when it would not last until the run after next.
	prefetchAhead = 26 * time.Hour
)

// prefetchState is what a run leaves to the next one.
type prefetchState struct {
	Day   string `json:"day"`
	Units int    `json:"units"` // spent on that day
	// Unscored are the packages Socket had no usable reading of, by the key of
	// their cache entry, with the time it was asked.
	Unscored map[string]int64 `json:"unscored"`
}

// lockedPackage is a package with the lockfiles that hold it.
type lockedPackage struct {
	id     cacheIdentity
	files  []string
	active time.Time // when the last of them changed
}

// Prefetch runs `safe audit socket-prefetch [<project>...]`.
func (a *Auditor) Prefetch(args []string) int {
	roots := []string{}
	for _, arg := range args {
		root, err := filepath.Abs(arg)
		if err != nil || strings.HasPrefix(arg, "-") {
			return audittool.Fail(a.host, "usage: safe audit socket-prefetch [<project>...]")
		}
		roots = append(roots, root)
	}
	p := a.install()
	budget := prefetchUnits
	if set := member(p.install, "socket", "prefetch_daily_units"); set != nil {
		budget = days(set, prefetchUnits)
	}
	switch {
	case p.socketMode == "never":
		audittool.Infof(a.host, "socket-prefetch: nothing to do: install.socket.mode is never")
		return 0
	case a.scores().life <= 0:
		audittool.Infof(a.host, "socket-prefetch: nothing to do: install.socket.cache_ttl_days keeps no score")
		return 0
	case a.tools.Resolve("socket") == "":
		audittool.Infof(a.host, "socket-prefetch: nothing to do: the socket CLI is not installed")
		return 0
	}
	if len(roots) == 0 {
		machines, err := auditmachine.Load(a.host.Roots.Config + "/audit/machines.json")
		if err != nil {
			return audittool.Fail(a.host, "socket-prefetch: machines.json cannot be read: %v", err)
		}
		local, err := machines.Lookup(machines.Local())
		if err != nil {
			return audittool.Fail(a.host, "socket-prefetch: %v", err)
		}
		roots = append(roots, cmp.Or(local.Root, a.host.Roots.Home))
	}
	packages, lockfiles, unread, remote, err := a.lockedUnder(roots)
	if err != nil {
		return audittool.Fail(a.host, "socket-prefetch: %v", err)
	}
	for _, dir := range remote {
		audittool.Infof(a.host, "socket-prefetch: did not enter %s: a network or cloud file system, or an automatic mount", dir)
	}
	for _, line := range unread[:min(len(unread), 5)] {
		audittool.Infof(a.host, "socket-prefetch: not read: %s", line)
	}
	if more := len(unread) - 5; more > 0 {
		audittool.Infof(a.host, "socket-prefetch: %d more lockfiles were not read", more)
	}

	state := a.prefetchState()
	due := a.duePackages(packages, state)
	have := len(packages) - len(due)
	calls := min((len(due)+batchSize-1)/batchSize, (budget-state.Units)/batchUnits)
	asked := due[:min(len(due), max(calls, 0)*batchSize)]
	scored, stopped := 0, ""
	for some := range slices.Chunk(asked, batchSize) {
		if stopped = a.quotaLeft(); stopped != "" {
			break
		}
		ids := []cacheIdentity{}
		for _, one := range some {
			ids = append(ids, one.id)
		}
		// The call is counted before it is made: a run that is cut short must
		// not leave the next one to spend the same units again.
		state.Units += batchUnits
		a.keepPrefetchState(state)
		read, failed := a.scoreAll(ids, batchSeconds)
		if stopped = failed.Note; failed.Status != "" {
			break
		}
		scored += len(read)
		for _, id := range ids {
			if read[id] == nil {
				state.Unscored[id.key()] = a.now().Unix()
			}
		}
		a.keepPrefetchState(state)
	}

	line := fmt.Sprintf("socket-prefetch: %d public package(s) in %d lockfile(s): %d had a score or none to expect, %d scored now", len(packages), lockfiles, have, scored)
	line += fmt.Sprintf(" (%d of today's %d units used)", state.Units, budget)
	if stopped != "" {
		line += "; it stopped, and the next run goes on from there: " + stopped
	} else if left := len(due) - len(asked); left > 0 {
		line += fmt.Sprintf("; %d wait for the next runs, those of the lockfiles that changed last go first", left)
	}
	audittool.Infof(a.host, "%s", line)
	return a.sayMalware(packages)
}

// sayMalware names what Socket knows is malware in the lockfiles.
func (a *Auditor) sayMalware(packages []*lockedPackage) (code int) {
	for _, one := range packages {
		own, _ := a.cachedScore(one.id.Ecosystem, one.id.Name, one.id.Version)
		if own.Result == nil || !own.Result.knownMalware() {
			continue
		}
		code = exitBlock
		site := map[string]string{"npm": "npm", "python": "pypi"}[one.id.Ecosystem]
		audittool.Errorf(a.host, "Socket knows %s@%s (%s) as malware, and it is locked in %s — https://socket.dev/%s/package/%s/overview/%s",
			one.id.Name, one.id.Version, one.id.Ecosystem, upTo(5, one.files), site, one.id.Name, one.id.Version)
	}
	return code
}

// quotaLeft says why no call is made now, empty when one can be. The question
// itself takes one unit.
func (a *Auditor) quotaLeft() string {
	out, failed := a.runSocket(15, "organization", "quota", "--json")
	if failed.Status != "" {
		return failed.Note
	}
	if err := strictjson.ExactDocument(out); err != nil {
		return "socket did not say how much quota is left"
	}
	document, _ := decode(out)
	left, ok := member(document, "data", "quota").(json.Number)
	units, err := left.Float64()
	switch {
	case !ok || err != nil || member(document, "ok") != true:
		return "socket did not say how much quota is left"
	case units < prefetchReserve+batchUnits:
		return fmt.Sprintf("%s units are left of the Socket quota, and %d stay for the commands of this hour", left, prefetchReserve)
	}
	return ""
}

func upTo(most int, names []string) string {
	shown := strings.Join(names[:min(len(names), most)], ", ")
	if more := len(names) - most; more > 0 {
		shown += fmt.Sprintf(" and %d more", more)
	}
	return shown
}

// lockedUnder reads every lockfile under the roots. unread says which could
// not be, and why. remote are the directories that were not entered.
func (a *Auditor) lockedUnder(roots []string) (packages []*lockedPackage, lockfiles int, unread, remote []string, err error) {
	view, err := a.privateView()
	if err != nil {
		return nil, 0, nil, nil, err
	}
	byID, seen := map[cacheIdentity]*lockedPackage{}, map[string]bool{}
	for _, root := range roots {
		inventory, err := discovery.Discover(root, discovery.Options{Home: a.host.Roots.Home})
		if err != nil {
			return nil, 0, nil, nil, fmt.Errorf("%s cannot be read: %w", root, err)
		}
		remote = append(remote, inventory.Remote...)
		for _, file := range inventory.Lockfiles {
			if seen[file] {
				continue
			}
			seen[file] = true
			var changed time.Time
			if info, err := os.Stat(file); err == nil {
				changed = info.ModTime()
			}
			found, read, err := a.lockedPackages(view, file)
			if err != nil {
				unread = append(unread, fmt.Sprintf("%s (%v)", file, err))
				continue
			}
			if read {
				lockfiles++
			}
			for _, id := range found {
				if !a.install().asksSocket(id.Ecosystem) {
					continue
				}
				if byID[id] == nil {
					byID[id] = &lockedPackage{id: id}
				}
				one := byID[id]
				if !slices.Contains(one.files, file) {
					one.files = append(one.files, file)
				}
				if changed.After(one.active) {
					one.active = changed
				}
			}
		}
	}
	return slices.SortedFunc(maps.Values(byID), func(x, y *lockedPackage) int {
		return cmp.Or(strings.Compare(x.id.Ecosystem, y.id.Ecosystem), strings.Compare(x.id.Name, y.id.Name), strings.Compare(x.id.Version, y.id.Version))
	}), lockfiles, unread, remote, nil
}

// duePackages are those whose score is missing or about to expire, the ones of
// the projects somebody works on first: a budget may never reach the others. A
// score another machine wrote does not count, as it clears nothing here.
func (a *Auditor) duePackages(packages []*lockedPackage, state prefetchState) (due []*lockedPackage) {
	cache := a.scores()
	for _, one := range packages {
		if _, asked := state.Unscored[one.id.key()]; asked {
			continue
		}
		if _, age, own, err := cache.read(one.id, a.now()); err != nil || !own || age >= cache.life-prefetchAhead {
			due = append(due, one)
		}
	}
	slices.SortStableFunc(due, func(x, y *lockedPackage) int { return y.active.Compare(x.active) })
	return due
}

func (a *Auditor) prefetchFile() string { return a.host.Roots.Cache + "/socket-prefetch.json" }

// prefetchState reads what the last run left, as of today. What is too old to
// hold back a question is dropped.
func (a *Auditor) prefetchState() prefetchState {
	var state prefetchState
	raw, err := jsonfile.ReadRegular(a.prefetchFile())
	if err != nil || json.Unmarshal(raw, &state) != nil {
		state = prefetchState{}
	}
	if today := a.now().Format(time.DateOnly); state.Day != today {
		state.Day, state.Units = today, 0
	}
	life := a.scores().life
	maps.DeleteFunc(state.Unscored, func(_ string, asked int64) bool {
		age := a.now().Sub(time.Unix(asked, 0))
		return age < 0 || age > life
	})
	if state.Unscored == nil {
		state.Unscored = map[string]int64{}
	}
	return state
}

func (a *Auditor) keepPrefetchState(state prefetchState) {
	raw, err := jsonfile.Encode(state)
	if err = errors.Join(err, os.MkdirAll(a.host.Roots.Cache, 0o700)); err == nil {
		err = replaceFile(a.prefetchFile(), raw)
	}
	if err != nil {
		audittool.Warnf(a.host, "socket-prefetch: what this run used is not kept: %v", err)
	}
}
