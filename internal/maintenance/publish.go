package maintenance

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"syscall"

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
	tmp := ".partial-" + rand.Text()
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return zero, bad
	}
	defer root.Remove(tmp)
	if _, err = f.Write(signed); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err != nil || closeErr != nil {
		return zero, bad
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	if err = root.Link(tmp, name); err != nil {
		if !errors.Is(err, os.ErrExist) || !sameBundle(root, name, signed) {
			return zero, bad
		}
	}
	return publication{SchemaVersion: sas.Schema, File: name, BundleSHA256: digest, ExpiresAt: s.ExpiresAt, ReleaseCounts: s.Counts()}, nil
}

// Re-signing identical input is idempotent. A collision, link or incomplete
// file never stands in for the expected envelope.
func sameBundle(root *os.Root, name string, signed []byte) bool {
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() != int64(len(signed)) {
		return false
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(opened, info) || !opened.Mode().IsRegular() {
		return false
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(len(signed))+1))
	return err == nil && bytes.Equal(b, signed)
}
