package pkgaudit

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/cidelta"
)

// SasPrefetch scores exact public npm identities with Socket ahead of
// SasSignals, which itself reads the local cache and asks nothing. It is for a
// caller whose operator asked for it: it spends units of Socket's quota, those
// of the daily prefetch, with the same budget, reserve and state.
//
// The identities come first to last in the order of items. A score of this
// machine that SasSignals would still accept is not read again. A malformed or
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
	budget := a.prefetchBudget()
	spent := a.askDue(due, budget, min(sasSocketMaxAge, a.scores().life))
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
		recent, len(items), spent.scored, malware, spent.units, budget)
	if spent.stopped != "" {
		line += "; it stopped: " + spent.stopped
	} else if spent.left > 0 {
		line += fmt.Sprintf("; %d not asked: today's units are used", spent.left)
	}
	return line, nil
}
