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
	case errors.Is(err, errFeedOlder):
		return "sas_mirror_rollback_or_conflict"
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
		return errors.New("Sas mirror changed while reading it, retry")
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
	v, err := sas.Newest(records, w, pub, runtime.GOOS+"/"+runtime.GOARCH, r.Origin.Clock(), r.Origin.Public)
	if failure != nil {
		return sas.Verified{}, failure
	}
	if err != nil {
		return sas.Verified{}, err
	}
	if err = r.remember(ctx, w, v); err != nil {
		return sas.Verified{}, err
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
}

func (m feedObservation) valid(scope string) bool {
	started, e1 := cidelta.ParseUTCInstant(m.StartedAt)
	checked, e2 := cidelta.ParseUTCInstant(m.EvaluatedAt)
	return m.SchemaVersion == 1 && m.Scope == scope && e1 == nil && e2 == nil && !started.After(checked) && inventoryDigest.MatchString(m.Digest)
}

func (r Runner) remember(ctx context.Context, w sas.Watch, v sas.Verified) error {
	data := r.Host.Roots.Data
	if err := ctx.Err(); err != nil {
		return err
	}
	scope, err := json.Marshal(struct {
		Key   string
		Watch sas.Watch
	}{v.KeyID(), w})
	if err != nil || data == "" || os.MkdirAll(data, 0700) != nil {
		return errFeedHistory
	}
	root, err := privateDirectory(filepath.Join(data, "sas-feeds"), "Sas mirror history")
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
	if err = v.CheckTime(r.Origin.Clock(), ""); err != nil {
		return err
	}
	start, end := v.CollectionTimes()
	next := feedObservation{1, sas.Digest(scope), start, end, v.Digest()}
	name := next.Scope + ".json"
	if _, err = root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
		raw, readErr := readAt(root, name, 4096, true)
		var prior feedObservation
		if err != nil || readErr != nil || sas.Decode(raw, &prior) != nil || !prior.valid(next.Scope) {
			return errFeedHistory
		}
		if prior == next {
			return nil
		}
		if start < prior.StartedAt || start == prior.StartedAt && end <= prior.EvaluatedAt {
			return errFeedOlder
		}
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
