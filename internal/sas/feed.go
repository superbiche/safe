package sas

import (
	"cmp"
	"crypto/ed25519"
	"errors"
	"iter"
	"slices"
	"time"

	"github.com/superbiche/safe/internal/cidelta"
)

var (
	errFeedRead             = errors.New("cannot read every record of the Sas feed")
	errFeedRecord           = errors.New("the Sas feed contains an invalid record or an unexpected signer")
	errFeedTimes            = errors.New("a matching Sas observation has invalid collection times")
	ErrFeedNoMatch          = errors.New("no Sas observation matches this watch and platform")
	ErrFeedConflict         = errors.New("conflicting Sas observations share the newest collection times")
	ErrFeedBeforeDisclosure = errors.New("Sas observation started before the local disclosure, collect again")
)

func (t Target) withoutNotice() Target {
	t.AnnouncedFor, t.DisclosedAt = "", ""
	return t
}

// FeedScope identifies a consumer's rollback history. Changes to notice
// times must not create another history for the same public requests.
func (w Watch) FeedScope() Watch {
	w.Public = slices.Clone(w.Public)
	for i, t := range w.Public {
		w.Public[i] = t.withoutNotice()
	}
	return w
}

// FeedTimeError identifies a signed result that passed every other check.
// Its position can prevent rollback. No caller receives its evidence.
type FeedTimeError struct {
	StartedAt, EvaluatedAt, Digest string
	Future                         bool
	cause                          error
}

func (e *FeedTimeError) Error() string { return e.cause.Error() }
func (e *FeedTimeError) Unwrap() error { return e.cause }

// Newest selects the current observation of one approved watch from a feed
// with a single signer. Every record must be authentic, including history and
// other watches: one bad or unreadable record fails the whole selection.
//
// A revised announcement or actual disclosure updates the same feed.
// Both sides retain their dates. A local disclosure is a lower bound on
// collection even if the signer has not received that notice yet.
//
// Only the signed times order the matching observations. Gaps, counts and
// delivery order never do, so a recent outage replaces an earlier full batch.
// The newest one alone must then pass the checks of Verify. When it does not,
// there is no fallback to an older observation.
//
// It keeps one decoded candidate besides the record being read and never
// retains the bytes a source yields.
func Newest(records iter.Seq2[[]byte, error], w Watch, key ed25519.PublicKey, platform string, now time.Time, public Public) (Verified, error) {
	if records == nil {
		return Verified{}, errFeedRead
	}
	if err := w.CheckScope(public); err != nil {
		return Verified{}, err
	}
	same := func(a, b Target) bool { return a.withoutNotice() == b.withoutNotice() }
	var newest Verified
	conflict := false
	for raw, err := range records {
		if err != nil {
			return Verified{}, errFeedRead
		}
		s, digest, err := authenticate(raw, key)
		if err != nil {
			return Verified{}, errFeedRecord
		}
		if s.Platform != platform || !s.matches(w, same) {
			continue
		}
		// The strict UTC form has a fixed width: its text order is its time order.
		for _, at := range []string{s.StartedAt, s.EvaluatedAt} {
			if _, err := cidelta.ParseUTCInstant(at); err != nil {
				return Verified{}, errFeedTimes
			}
		}
		order := 1
		if newest.digest != "" {
			order = cmp.Or(cmp.Compare(s.StartedAt, newest.snapshot.StartedAt), cmp.Compare(s.EvaluatedAt, newest.snapshot.EvaluatedAt))
		}
		switch {
		case order > 0:
			newest, conflict = Verified{snapshot: s, digest: digest, keyID: Digest(key)}, false
		case order == 0 && digest != newest.digest:
			conflict = true
		}
	}
	if newest.digest == "" {
		return Verified{}, ErrFeedNoMatch
	}
	if conflict {
		return Verified{}, ErrFeedConflict
	}
	if err := newest.snapshot.Validate(now, public); err != nil {
		s := newest.snapshot
		// In particular, do not advance history on an unsupported policy,
		// broken evidence, or invalid timestamps, even with a valid signature.
		at, clockErr := cidelta.ParseUTCInstant(s.EvaluatedAt)
		if clockErr == nil && s.Validate(at, public) == nil {
			return Verified{}, &FeedTimeError{StartedAt: s.StartedAt, EvaluatedAt: s.EvaluatedAt, Digest: newest.digest, Future: at.After(now), cause: err}
		}
		return Verified{}, err
	}
	s := newest.snapshot
	for _, entry := range w.Public {
		if entry.DisclosedAt > s.StartedAt {
			return Verified{}, &FeedTimeError{StartedAt: s.StartedAt, EvaluatedAt: s.EvaluatedAt, Digest: newest.digest, cause: ErrFeedBeforeDisclosure}
		}
	}
	return newest, nil
}

// CollectionTimes returns the signed times that order a feed.
func (v Verified) CollectionTimes() (startedAt, evaluatedAt string) {
	return v.snapshot.StartedAt, v.snapshot.EvaluatedAt
}
