package catalog

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"syscall"
	"time"
)

// LookupStaged keeps a Composer archive only when the caller supplied a
// private directory. The hash and source come from the same streamed response.
func LookupStaged(ctx context.Context, req Request, now time.Time, dir *os.Root) (Release, error) {
	c := newCollector(nil)
	defer c.meta.CloseIdleConnections()
	defer c.archive.CloseIdleConnections()
	if dir == nil {
		return c.lookup(ctx, req, now)
	}
	return c.stageComposer(ctx, req, now, dir)
}

var ErrStage = errors.New("unverified local archive")

func (c collector) stageComposer(ctx context.Context, req Request, now time.Time, dir *os.Root) (Release, error) {
	if req.Ecosystem != ecosystemComposer {
		return Release{}, ErrRequest
	}
	name := ".partial-" + rand.Text()
	f, err := dir.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return Release{}, ErrStage
	}
	defer dir.Remove(name)
	c.stage = f
	release, err := c.lookup(ctx, req, now)
	closeErr := f.Close()
	if err != nil {
		return Release{}, err
	}
	if closeErr != nil || ctx.Err() != nil {
		return Release{}, ErrStage
	}
	// No replacement. Two watches may resolve to the same exact release.
	err = dir.Link(name, release.SHA256+".zip")
	if err == nil || errors.Is(err, os.ErrExist) && CheckArchive(dir, release) == nil {
		return release, nil
	}
	return Release{}, ErrStage
}

// CheckArchive binds local bytes to both digests of the verified observation.
// A missing Composer shasum cannot be replaced by a commit reference alone.
func CheckArchive(dir *os.Root, release Release) error {
	digest, err := hex.DecodeString(release.SHA256)
	if err != nil || len(digest) != sha256.Size || dir == nil || release.Ecosystem != ecosystemComposer {
		return ErrStage
	}
	name := release.SHA256 + ".zip"
	info, err := dir.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maxArchive {
		return ErrStage
	}
	f, err := dir.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ErrStage
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || !opened.Mode().IsRegular() {
		return ErrStage
	}
	h, legacy := sha256.New(), sha1.New()
	if copyBounded(io.MultiWriter(h, legacy), f, maxArchive) != nil ||
		hex.EncodeToString(h.Sum(nil)) != release.SHA256 ||
		"shasum:"+hex.EncodeToString(legacy.Sum(nil)) != release.Integrity {
		return ErrStage
	}
	return nil
}
