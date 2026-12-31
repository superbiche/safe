package pkgaudit

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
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

// prefetchPace says when a prefetch asks again.
type prefetchPace struct {
	fresh time.Duration // the age at which a score is read again
	// retry is how long after an answer without a score the package is asked
	// about again; 0 waits as long as the state keeps that answer.
	retry time.Duration
}

// prefetchState is what a run leaves to the next one.
type prefetchState struct {
	Day      string `json:"day"`
	Units    int    `json:"units"`               // spent on that day across ordinary and Sas prefetches
	SasUnits int    `json:"sas_units,omitempty"` // portion of Units spent by explicit Sas prefetches
	// Unscored are the packages Socket had no usable reading of, by the key of
	// their cache entry, with the time it was asked.
	Unscored map[string]int64 `json:"unscored"`
}

// prefetchQuota is today's spending limit for one prefetch run.
type prefetchQuota struct {
	daily      int  // install.socket.prefetch_daily_units
	sasReserve int  // install.socket.sas_reserve_units, bounded by daily
	sas        bool // explicit Sas prefetch, which may spend the reserve
}

// available reports how many units of today's budget remain for q. Ordinary
// socket-prefetch holds back any unspent portion of sasReserve without
// double-reserving units Sas has already spent. Explicit Sas prefetch may spend
// any remaining unit of daily.
func (q prefetchQuota) available(state prefetchState) int {
	remaining := q.daily - state.Units
	if !q.sas {
		remaining -= max(0, q.sasReserve-state.SasUnits)
	}
	return max(0, remaining)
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
	quota := a.prefetchQuota(false)
	if off := a.prefetchOff(); off != "" {
		audittool.Infof(a.host, "socket-prefetch: nothing to do: %s", off)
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

	due := []cacheIdentity{}
	// This first reading only orders work. The locked reservation below
	// requires a valid record before asking anything.
	preview, _ := a.prefetchState()
	for _, one := range a.duePackages(packages, preview) {
		due = append(due, one.id)
	}
	have := len(packages) - len(due)
	spent := a.askDue(due, quota, a.dailyPace())
	if spent.err != nil {
		audittool.Warnf(a.host, "socket-prefetch: %v", spent.err)
	}

	line := fmt.Sprintf("socket-prefetch: %d public package(s) in %d lockfile(s): %d had a score or none to expect, %d scored now", len(packages), lockfiles, have, spent.scored)
	if quota.sasReserve > 0 {
		line += fmt.Sprintf(" (%d of today's %d units used, %d reserved for Sas)", spent.units, quota.daily, quota.sasReserve)
	} else {
		line += fmt.Sprintf(" (%d of today's %d units used)", spent.units, quota.daily)
	}
	if spent.stopped != "" {
		line += "; it stopped, and the next run goes on from there: " + spent.stopped
	} else if spent.left > 0 {
		line += fmt.Sprintf("; %d wait for the next runs, those of the lockfiles that changed last go first", spent.left)
	}
	audittool.Infof(a.host, "%s", line)
	return a.sayMalware(packages)
}

// prefetchQuota is today's spending limit for ordinary or explicit Sas prefetch.
func (a *Auditor) prefetchQuota(sas bool) prefetchQuota {
	daily := a.prefetchBudget()
	return prefetchQuota{
		daily:      daily,
		sasReserve: a.prefetchSasReserve(daily),
		sas:        sas,
	}
}

// prefetchBudget is how many units the prefetches of a day may take.
func (a *Auditor) prefetchBudget() int {
	if set := member(a.install().install, "socket", "prefetch_daily_units"); set != nil {
		return days(set, prefetchUnits)
	}
	return prefetchUnits
}

// prefetchSasReserve is how many of today's prefetch units ordinary
// socket-prefetch holds back for explicit Sas prefetch.
func (a *Auditor) prefetchSasReserve(budget int) int {
	if budget <= 0 {
		return 0
	}
	number, ok := member(a.install().install, "socket", "sas_reserve_units").(json.Number)
	if !ok {
		return 0
	}
	raw := number.String()
	if strings.HasPrefix(raw, "-") {
		return 0
	}
	if digits.MatchString(raw) {
		n, err := strconv.Atoi(raw)
		if err != nil || n > budget {
			return budget
		}
		return n
	}
	f, err := number.Float64()
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f != math.Floor(f) {
		return 0
	}
	if f >= float64(budget) {
		return budget
	}
	return int(f)
}

// prefetchOff says why this machine prefetches nothing, empty when it does.
func (a *Auditor) prefetchOff() string {
	switch {
	case a.install().socketMode == "never":
		return "install.socket.mode is never"
	case a.scores().life <= 0:
		return "install.socket.cache_ttl_days keeps no score"
	case a.tools.Resolve("socket") == "":
		return "the socket CLI is not installed"
	}
	return ""
}

// prefetchSpending is what askDue came to.
type prefetchSpending struct {
	scored  int
	left    int    // still due, asked about by nobody
	units   int    // of the day, over every run
	stopped string // in safe's own words, empty when only the budget held it back
	err     error  // of the state file: it can name a path
}

// askDue asks Socket about what is due, in the order given, within the units
// of the day. Every prefetch of this machine spends through it. The lock is
// held over a whole call: another run then finds the scores of this one, and
// two runs never count on the same units or the same quota.
func (a *Auditor) askDue(due []cacheIdentity, quota prefetchQuota, pace prefetchPace) (spent prefetchSpending) {
	due = slices.Clone(due)
	if len(due) == 0 {
		state, _ := a.prefetchState()
		spent.units = state.Units
	}
	for more := true; more && len(due) > 0; {
		more = false
		err := a.lockPrefetch(func() error {
			state, err := a.prefetchState()
			if err != nil {
				return err
			}
			spent.units = state.Units
			due = slices.DeleteFunc(due, func(id cacheIdentity) bool { return !a.scoreDue(id, state, pace) })
			if len(due) == 0 || quota.available(state) < batchUnits {
				return nil
			}
			some := due[:min(len(due), batchSize)]
			// The call is counted before anything is asked: a run that is cut
			// short must not leave the next one to spend the same units again,
			// and one that cannot count must not spend.
			state.Units += batchUnits
			if quota.sas {
				state.SasUnits += batchUnits
			}
			if err := a.keepPrefetchState(state); err != nil {
				return err
			}
			if spent.stopped = a.quotaLeft(); spent.stopped != "" {
				state.Units -= batchUnits
				if quota.sas {
					state.SasUnits -= batchUnits
				}
				return a.keepPrefetchState(state)
			}
			spent.units = state.Units
			read, failed := a.scoreAll(some, batchSeconds)
			if spent.stopped = failed.Note; failed.Status != "" {
				return nil
			}
			spent.scored += len(read)
			for _, id := range some {
				if read[id] == nil {
					state.Unscored[id.key()] = a.now().Unix()
				} else {
					delete(state.Unscored, id.key())
				}
			}
			due, more = due[len(some):], true
			return a.keepPrefetchState(state)
		})
		if err != nil {
			more = false
			switch {
			case spent.stopped != "":
			case a.ctx.Err() != nil:
				spent.stopped = "it was interrupted"
			case errors.Is(err, errPrefetchBusy):
				spent.stopped = "another prefetch is still running"
			case errors.Is(err, errPrefetchRecord):
				spent.stopped = "the units used cannot be recorded: check socket-prefetch.json in safe's cache directory, and preserve the day's count when you repair it"
			default:
				spent.stopped = "the units used cannot be recorded"
			}
			if a.ctx.Err() == nil && !errors.Is(err, errPrefetchBusy) {
				spent.err = err
			}
		}
	}
	spent.left = len(due)
	return spent
}

var (
	errPrefetchBusy = errors.New("another prefetch is still running")
	// errPrefetchRecord is a record that is there and cannot be relied on.
	errPrefetchRecord = errors.New("the Socket prefetch spending record cannot be used")
)

// prefetchWait is how long a run waits for another one: a little more than the
// question about the quota and one call can take.
const prefetchWait = (15 + batchSeconds + 15) * time.Second

// lockPrefetch runs fn while no other prefetch of this machine reads or
// changes the state. The end of the run ends the wait.
func (a *Auditor) lockPrefetch(fn func() error) error {
	if err := os.MkdirAll(a.host.Roots.Cache, 0o700); err != nil {
		return err
	}
	lock, err := os.OpenFile(a.prefetchFile()+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close() // which releases it
	for deadline := time.Now().Add(prefetchWait); ; {
		if err := a.ctx.Err(); err != nil {
			return err
		}
		err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		switch {
		case err == nil:
			return fn()
		case !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR):
			return err
		case time.Now().After(deadline):
			return errPrefetchBusy
		}
		select {
		case <-a.ctx.Done():
		case <-time.After(50 * time.Millisecond):
		}
	}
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
		return fmt.Sprintf("%d units are left of the Socket quota, and %d stay for the commands of this hour", int64(units), prefetchReserve)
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
	for _, one := range packages {
		if a.scoreDue(one.id, state, a.dailyPace()) {
			due = append(due, one)
		}
	}
	slices.SortStableFunc(due, func(x, y *lockedPackage) int { return y.active.Compare(x.active) })
	return due
}

// dailyPace is that of the daily run.
func (a *Auditor) dailyPace() prefetchPace {
	return prefetchPace{fresh: a.scores().life - prefetchAhead}
}

// scoreDue reports whether a package has no score of this machine that is
// fresh, and Socket was not found to have none lately.
func (a *Auditor) scoreDue(id cacheIdentity, state prefetchState, pace prefetchPace) bool {
	return a.unscoredUntil(id, state, pace).IsZero() && !a.scoreFresh(id, pace)
}

// scoreFresh reports whether this machine read a score lately.
func (a *Auditor) scoreFresh(id cacheIdentity, pace prefetchPace) bool {
	_, age, own, err := a.scores().read(id, a.now())
	return err == nil && own && age < pace.fresh
}

// unscoredUntil says until when a package Socket had no score of is not asked
// about, the zero time when nothing holds it back.
func (a *Auditor) unscoredUntil(id cacheIdentity, state prefetchState, pace prefetchPace) time.Time {
	asked, held := state.Unscored[id.key()]
	if !held {
		return time.Time{}
	}
	if pace.retry <= 0 {
		return time.Unix(asked, 0).Add(a.scores().life)
	}
	if until := time.Unix(asked, 0).Add(pace.retry); a.now().Before(until) {
		return until
	}
	return time.Time{}
}

func (a *Auditor) prefetchFile() string { return a.host.Roots.Cache + "/socket-prefetch.json" }

// prefetchState reads what the last run left, as of today. What is too old to
// hold back a question is dropped.
func (a *Auditor) prefetchState() (prefetchState, error) {
	var state prefetchState
	raw, err := jsonfile.ReadRegular(a.prefetchFile())
	if err == nil {
		// Treating corruption as a new day would spend the budget twice.
		var saved struct {
			Day      string           `json:"day"`
			Units    *int             `json:"units"`
			SasUnits json.RawMessage  `json:"sas_units"`
			Unscored map[string]int64 `json:"unscored"`
		}
		if strictjson.RejectRepeatedMembers(raw) != nil || json.Unmarshal(raw, &saved) != nil || saved.Units == nil || *saved.Units < 0 {
			return prefetchState{}, fmt.Errorf("%w: it is damaged", errPrefetchRecord)
		}
		var sasUnits int
		if len(saved.SasUnits) > 0 {
			if bytes.Equal(bytes.TrimSpace(saved.SasUnits), []byte("null")) || json.Unmarshal(saved.SasUnits, &sasUnits) != nil || sasUnits < 0 || sasUnits > *saved.Units {
				return prefetchState{}, fmt.Errorf("%w: it is damaged", errPrefetchRecord)
			}
		}
		if _, err := time.Parse(time.DateOnly, saved.Day); err != nil || saved.Day > a.now().Format(time.DateOnly) {
			return prefetchState{}, fmt.Errorf("%w: its day is not one it can have", errPrefetchRecord)
		}
		state = prefetchState{Day: saved.Day, Units: *saved.Units, SasUnits: sasUnits, Unscored: saved.Unscored}
	} else if !errors.Is(err, os.ErrNotExist) {
		return prefetchState{}, fmt.Errorf("%w: %w", errPrefetchRecord, err)
	}
	if today := a.now().Format(time.DateOnly); state.Day != today {
		state.Day, state.Units, state.SasUnits = today, 0, 0
	}
	life := a.scores().life
	maps.DeleteFunc(state.Unscored, func(_ string, asked int64) bool {
		age := a.now().Sub(time.Unix(asked, 0))
		return age < 0 || age > life
	})
	if state.Unscored == nil {
		state.Unscored = map[string]int64{}
	}
	return state, nil
}

func (a *Auditor) keepPrefetchState(state prefetchState) error {
	raw, err := jsonfile.Encode(state)
	if err = errors.Join(err, os.MkdirAll(a.host.Roots.Cache, 0o700)); err == nil {
		err = replaceFile(a.prefetchFile(), raw)
	}
	if err != nil {
		return fmt.Errorf("what this run uses is not kept: %w", err)
	}
	return nil
}
