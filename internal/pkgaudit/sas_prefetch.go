package pkgaudit

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/cidelta"
)

// sasUnscoredRetry is how long after Socket had no score of a package a caller
// can have it asked again: a release can be too new for Socket to have scored it.
// The daily prefetch waits as long as a score lives.
const sasUnscoredRetry = 15 * time.Minute

// SasPrefetch scores exact public npm identities with Socket ahead of
// SasSignals, which itself reads the local cache and asks nothing. It is for a
// caller whose operator asked for it: it spends units of Socket's quota within
// the daily prefetch budget, using the same state, cross-process lock and
// hourly reserve, and may spend units held back from ordinary socket-prefetch
// by install.socket.sas_reserve_units as well as any unused daily units.
//
// The identities come first to last in the order of items. A score of this
// machine that SasSignals would still accept is not read again, and a package
// Socket had no score of is asked about again only by a call that comes
// sasUnscoredRetry later: nothing asks by itself. A malformed or
// private identity, or an unreadable private-registry store, refuses the whole
// batch before any question, and a run that is cancelled gives its context's
// error. Whatever Socket or its quota answers is no error: SasSignals says
// what is missing, and the other signals go on.
//
// The summary is one line of counts and fixed words for the caller to print.
// Like every method of an Auditor, it is not for two goroutines at once.
func (a *Auditor) SasPrefetch(ctx context.Context, ecosystem string, items []cidelta.IdentityReading) (string, error) {
	if ecosystem != cidelta.EcosystemNPM {
		return "", fmt.Errorf("%w: the Socket prefetch is for npm only", ErrSasBatch)
	}
	eco, err := sasValidate(ecosystem, items)
	if err != nil {
		return "", err
	}
	view, err := a.privateView()
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrSasBatch, err)
	}
	due := make([]cacheIdentity, len(items))
	for i, item := range items {
		if view != nil && (isPrivate(view.Match(eco.Name, item.Name)) || isPrivate(view.Match(eco.Name, strings.ToLower(item.Name)))) {
			return "", fmt.Errorf("%w: identities[%d] is a registered private name; nothing was asked", ErrSasBatch, i)
		}
		due[i] = cacheIdentity{eco.Receipts, item.Name, item.Version}
	}

	// The run's own context still ends it; so does the caller's.
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(a.ctx, cancel)()
	if err := errors.Join(ctx.Err(), a.ctx.Err()); err != nil {
		return "", err
	}
	saved := a.ctx
	a.ctx = runCtx
	defer func() { a.ctx = saved }()

	off := a.prefetchOff()
	if off == "" && !a.install().asksSocket(eco.Receipts) {
		off = "npm is not in install.socket.ecosystems"
	}
	if off != "" {
		return "socket prefetch: nothing asked: " + off, nil
	}
	quota := a.prefetchQuota(true)
	life := a.scores().life
	pace := prefetchPace{fresh: min(sasSocketMaxAge, life), retry: min(sasUnscoredRetry, life)}
	spent := a.askDue(due, quota, pace)
	if err := runCtx.Err(); err != nil {
		return "", err
	}

	// Counted as SasSignals will read them, not as Socket answered.
	recent, malware := 0, 0
	for _, item := range items {
		signal := a.sasSocket(eco.Receipts, item.Name, item.Version)
		if signal.Status == cidelta.CoverageComplete {
			recent++
		}
		if slices.Contains(signal.Reasons, cidelta.SocketKnownMalware) {
			malware++
		}
	}
	line := fmt.Sprintf("socket prefetch: %d of %d package(s) have a recent score, %d scored now, %d known malware (%d of today's %d units used)",
		recent, len(items), spent.scored, malware, spent.units, quota.daily)
	if spent.stopped != "" {
		line += "; it stopped: " + spent.stopped
	} else if spent.left > 0 {
		line += fmt.Sprintf("; %d not asked: today's units are used", spent.left)
	}
	if held, next := a.sasDeferred(due, pace); held > 0 {
		line += fmt.Sprintf("; %d unscored deferred by the retry interval, the next is due at %s", held, next.Format(time.RFC3339))
	}
	return line, nil
}

// sasDeferred counts the packages without a recent score that the retry
// interval holds back, and says when the first of them can be asked about. An
// unusable state counts none: the summary already says so.
func (a *Auditor) sasDeferred(ids []cacheIdentity, pace prefetchPace) (held int, next time.Time) {
	state, err := a.prefetchState()
	if err != nil {
		return 0, next
	}
	for _, id := range ids {
		until := a.unscoredUntil(id, state, pace)
		if until.IsZero() || a.scoreFresh(id, pace) {
			continue
		}
		if held++; held == 1 || until.Before(next) {
			next = until
		}
	}
	return held, next.In(a.now().Location())
}
