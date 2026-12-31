package maintenance

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/auditfiles"
	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/sas"
)

const (
	maxFeedEntries = 512
	maxFeedBytes   = 128 << 20
)

var (
	errFeedUnreadable = errors.New("unreadable Sas mirror, check completed files and their SHA-256 names")
	errFeedLimit      = errors.New("Sas mirror exceeds 512 entries or 128 MiB, keep a smaller active mirror")
	errFeedHistory    = errors.New("cannot establish the last local Sas observation, check the private data directory")
	errFeedOlder      = errors.New("Sas mirror is older than its last local observation or conflicts with it, refresh the mirror")
	errFeedChanged    = errors.New("Sas mirror changed while reading it, retry")
	errFeedFuture     = errors.New("Sas mirror is ahead of this clock, check both clocks and retry")
	errFeedExpired    = errors.New("Sas mirror has expired, refresh the mirror")
)

// Explicit single observations and a watch-scoped feed are distinct inputs.
// A missing source keeps Relais able to report the response clock.
func (o options) observationSource(allowMissing bool) error {
	bundle, feed, watch, trust := o["bundle"] != "", o["feed"] != "", o["watch"] != "", o["trust"] != ""
	switch {
	case allowMissing && !bundle && !feed && !watch && !trust:
		return nil
	case bundle && trust && !feed && !watch:
		return nil
	case feed && watch && trust && !bundle:
		return nil
	}
	return errors.New("use either --bundle FILE or --feed DIR --watch FILE with --trust KEY")
}

func observationGap(err error) string {
	switch {
	case errors.Is(err, errFeedOlder), errors.Is(err, sas.ErrFeedConflict):
		return "sas_mirror_rollback_or_conflict"
	case errors.Is(err, sas.ErrFeedNoMatch):
		return "sas_mirror_no_match"
	case errors.Is(err, errFeedChanged):
		return "sas_mirror_changed_retry"
	case errors.Is(err, errFeedFuture):
		return "sas_mirror_ahead_of_clock"
	case errors.Is(err, errFeedExpired):
		return "sas_mirror_expired"
	case errors.Is(err, errFeedHistory):
		return "sas_mirror_history_unavailable"
	case errors.Is(err, errFeedLimit):
		return "sas_mirror_limit_exceeded"
	case errors.Is(err, errFeedUnreadable):
		return "sas_mirror_unreadable"
	default:
		return "unverified_or_expired_sas_observation"
	}
}

// Only completed, digest-named publications count. The listing order, mtimes
// and transfer timestamps never rank a result. Bound non-publications too.
func readMirror(ctx context.Context, dir string, visit func([]byte) bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// A terminal slash or /. causes lstat to follow the last component.
	// Do not clean through ".." across a symlink in a trusted parent.
	for {
		dir = strings.TrimRight(dir, "/")
		if !strings.HasSuffix(dir, "/.") {
			break
		}
		dir = strings.TrimSuffix(dir, "/.")
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return errFeedUnreadable
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return errFeedUnreadable
	}
	defer root.Close()
	stream, err := root.Open(".")
	if err != nil {
		return errFeedUnreadable
	}
	defer stream.Close()
	if got, err := stream.Stat(); err != nil || !os.SameFile(info, got) {
		return errFeedUnreadable
	}
	entries, left := 0, int64(maxFeedBytes)
	for {
		chunk, err := stream.ReadDir(32)
		if err != nil && !errors.Is(err, io.EOF) {
			return errFeedUnreadable
		}
		entries += len(chunk)
		if entries > maxFeedEntries {
			return errFeedLimit
		}
		for _, item := range chunk {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			name := item.Name()
			digest, done := strings.CutSuffix(name, ".dsse.json")
			if !done {
				continue
			}
			if !inventoryDigest.MatchString(digest) || !item.Type().IsRegular() {
				return errFeedUnreadable
			}
			raw, readErr := readAt(root, name, sas.MaxDocument, false)
			if readErr != nil || sas.Digest(raw) != digest {
				return errFeedUnreadable
			}
			left -= int64(len(raw))
			if left < 0 {
				return errFeedLimit
			}
			if !visit(raw) {
				return nil
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
	}
	// An atomic publication or rotation during enumeration can yield an
	// incomplete listing. Ask for a retry instead of certifying that view.
	after, err := os.Lstat(dir)
	if err != nil || !os.SameFile(info, after) || !info.ModTime().Equal(after.ModTime()) {
		return errFeedChanged
	}
	return ctx.Err()
}

func (r Runner) fromFeed(ctx context.Context, o options, pub ed25519.PublicKey) (sas.Verified, error) {
	w, err := r.publicList(o["watch"])
	if err != nil {
		return sas.Verified{}, err
	}
	var failure error
	records := func(yield func([]byte, error) bool) {
		failure = readMirror(ctx, o["feed"], func(raw []byte) bool { return yield(raw, nil) })
		if failure != nil {
			yield(nil, failure)
		}
	}
	now := r.Origin.Clock()
	v, err := sas.Newest(records, w, pub, runtime.GOOS+"/"+runtime.GOARCH, now, r.Origin.Public)
	if failure != nil {
		return sas.Verified{}, failure
	}
	var timing *sas.FeedTimeError
	if err != nil && !errors.As(err, &timing) {
		return sas.Verified{}, err
	}
	start, end := v.CollectionTimes()
	next := feedObservation{SchemaVersion: 1, StartedAt: start, EvaluatedAt: end, Digest: v.Digest()}
	if timing != nil {
		next.StartedAt, next.EvaluatedAt, next.Digest = timing.StartedAt, timing.EvaluatedAt, timing.Digest
		if timing.Future {
			next.AheadAt = now.UTC().Format(time.RFC3339)
		}
	}
	expired := timing != nil && !timing.Future
	if err = r.remember(ctx, w, sas.Digest(pub), next, expired); err != nil {
		return sas.Verified{}, err
	}
	if expired {
		return sas.Verified{}, errFeedExpired
	}
	if timing != nil {
		return sas.Verified{}, errFeedFuture
	}
	if err = v.CheckTime(r.Origin.Clock(), ""); err != nil {
		return sas.Verified{}, err
	}
	return v, nil
}

// The state remembers a lower bound, including reports of gaps. It cannot
// establish freshness or authorize anything without the actual signed bytes.
type feedObservation struct {
	SchemaVersion int    `json:"schema_version"`
	Scope         string `json:"scope_sha256"`
	StartedAt     string `json:"started_at"`
	EvaluatedAt   string `json:"evaluated_at"`
	Digest        string `json:"snapshot_sha256"`
	AheadAt       string `json:"ahead_at,omitempty"`
}

func (m feedObservation) valid(scope string) bool {
	started, e1 := cidelta.ParseUTCInstant(m.StartedAt)
	checked, e2 := cidelta.ParseUTCInstant(m.EvaluatedAt)
	if m.AheadAt != "" {
		at, err := cidelta.ParseUTCInstant(m.AheadAt)
		if err != nil || !at.Before(checked) {
			return false
		}
	}
	return m.SchemaVersion == 1 && m.Scope == scope && e1 == nil && e2 == nil && !started.After(checked) && checked.Before(started.Add(sas.Lifetime)) && inventoryDigest.MatchString(m.Digest)
}

// A badly dated report must not pin the mirror for years. Recovery needs
// a genuinely new, current observation after everything that could have
// been usable when we saw the future signature has expired. Never relax
// a position that has supplied verified evidence.
func (m feedObservation) clockRecovered(next feedObservation, now time.Time) bool {
	if m.AheadAt == "" || next.AheadAt != "" || next.StartedAt <= m.AheadAt {
		return false
	}
	seen, _ := cidelta.ParseUTCInstant(m.AheadAt)
	until := seen.Add(sas.Lifetime)
	ahead, _ := cidelta.ParseUTCInstant(m.StartedAt)
	return ahead.After(until) && !now.Before(until) && next.current(now)
}

func (m feedObservation) current(now time.Time) bool {
	started, err := cidelta.ParseUTCInstant(m.StartedAt)
	return err == nil && now.Before(started.Add(sas.Lifetime)) && now.UTC().Format(time.RFC3339) >= m.EvaluatedAt
}

func (m feedObservation) newerThan(prior feedObservation) bool {
	return m.StartedAt > prior.StartedAt || m.StartedAt == prior.StartedAt && m.EvaluatedAt > prior.EvaluatedAt
}

// Keep the start of the last usable collection as a lower bound even if
// the reader's clock went backwards before it saw a future-dated report.
func (m feedObservation) recoveryFloor() string {
	if m.AheadAt != "" {
		return min(m.AheadAt, m.StartedAt)
	}
	return m.StartedAt
}

func (r Runner) remember(ctx context.Context, w sas.Watch, key string, next feedObservation, expired bool) error {
	data := r.Host.Roots.Data
	if err := ctx.Err(); err != nil {
		return err
	}
	scope, err := json.Marshal(struct {
		Key   string
		Watch sas.Watch
	}{key, w})
	if err != nil || data == "" {
		return errFeedHistory
	}
	path := filepath.Join(data, "sas-feeds")
	if expired {
		// Report a rollback even when the previous generation has expired.
		// A first encounter with expired history creates no state.
		if _, statErr := os.Lstat(path); errors.Is(statErr, os.ErrNotExist) {
			return nil
		}
	}
	if os.MkdirAll(data, 0700) != nil {
		return errFeedHistory
	}
	root, err := privateDirectory(path, "Sas mirror history")
	if err != nil {
		return errFeedHistory
	}
	defer root.Close()
	lock, err := auditfiles.LockDirectory(ctx, root)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errFeedHistory
	}
	defer lock.Close()
	if err = ctx.Err(); err != nil {
		return err
	}
	now := r.Origin.Clock()
	next.Scope = sas.Digest(scope)
	name := next.Scope + ".json"
	if _, err = root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
		raw, readErr := readAt(root, name, 4096, true)
		var prior feedObservation
		if err != nil || readErr != nil || sas.Decode(raw, &prior) != nil || !prior.valid(next.Scope) {
			return errFeedHistory
		}
		if prior.Digest == next.Digest {
			if prior.StartedAt != next.StartedAt || prior.EvaluatedAt != next.EvaluatedAt {
				return errFeedHistory
			}
			// Never extend a hold or turn a verified result into a temporary one.
			if prior.AheadAt == "" || next.AheadAt != "" {
				return nil
			}
		} else if !next.newerThan(prior) && (expired || !prior.clockRecovered(next, now)) {
			return errFeedOlder
		}
		if next.AheadAt != "" {
			next.AheadAt = max(next.AheadAt, prior.recoveryFloor())
		}
	}
	if expired {
		return nil
	}
	if !next.valid(next.Scope) {
		return errFeedHistory
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return errFeedHistory
	}

	err = stageFile(ctx, root, raw, func(tmp string) error {
		if err := root.Rename(tmp, name); err != nil {
			return err
		}
		return lock.Sync()
	})
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errFeedHistory
	}
	return nil
}
