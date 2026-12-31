package maintenance

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"

	"github.com/superbiche/safe/internal/sas"
)

// A successful collection can legitimately describe an unpublished fix.
// Never overwrite an earlier observation when delivering a report of gaps.
type publication struct {
	SchemaVersion int    `json:"schema_version"`
	File          string `json:"file"`
	BundleSHA256  string `json:"bundle_sha256"`
	ExpiresAt     string `json:"expires_at"`
	sas.ReleaseCounts
}

func storeBundle(ctx context.Context, dir string, signed []byte, s sas.Snapshot) (publication, error) {
	var zero publication
	root, err := privateDirectory(dir, "signed Sas results")
	if err != nil {
		return zero, err
	}
	defer root.Close()
	bad := errors.New("cannot store the signed result, check the private directory and existing file")
	digest := sas.Digest(signed)
	name := digest + ".dsse.json"
	if err := publishFile(ctx, root, name, signed); err != nil {
		if ctx.Err() != nil {
			return zero, ctx.Err()
		}
		return zero, bad
	}
	return publication{SchemaVersion: sas.Schema, File: name, BundleSHA256: digest, ExpiresAt: s.ExpiresAt, ReleaseCounts: s.Counts()}, nil
}

// Publish once per digest. Retries may reuse identical private bytes.
// Neither a symlink nor a partial file may replace a complete result.
func publishFile(ctx context.Context, root *os.Root, name string, content []byte) error {
	return stageFile(ctx, root, content, func(tmp string) error {
		err := root.Link(tmp, name)
		if errors.Is(err, os.ErrExist) {
			got, readErr := readAt(root, name, int64(len(content)), true)
			if readErr == nil && bytes.Equal(got, content) {
				return ctx.Err()
			}
		}
		return err
	})
}

// Fully write a private file before either a publish-once link or an atomic
// replacement of a private state record. Clean up after failed commits too.
func stageFile(ctx context.Context, root *os.Root, content []byte, commit func(string) error) error {
	tmp := ".partial-" + rand.Text()
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(tmp)
	if _, err = f.Write(content); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return commit(tmp)
}
