// Package grypedb reclaims incomplete Grype imports left by interrupted scans.
package grypedb

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"
)

var download = regexp.MustCompile(`^grype-db-download[0-9]+$`)

// Clean only visits the default cache under the recorded scanner home.
// A day of inactivity is much longer than the 15 minute tools-scan update.
// Neither the schema directories nor arbitrary trees are removal targets.
func Clean(home string, now time.Time) error {
	if !filepath.IsAbs(home) {
		return os.ErrInvalid
	}
	parent, err := os.OpenRoot(home)
	if err != nil {
		return ignoreMissing(err)
	}
	defer func() { parent.Close() }()
	for _, part := range []string{".cache", "grype", "db"} {
		info, err := parent.Lstat(part)
		if err != nil {
			return ignoreMissing(err)
		}
		if !info.IsDir() {
			return nil
		}
		child, err := parent.OpenRoot(part)
		if err != nil {
			return ignoreMissing(err)
		}
		parent.Close()
		parent = child
	}
	entries, err := fs.ReadDir(parent.FS(), ".")
	if err != nil {
		return err
	}
	var result error
	for _, entry := range entries {
		if entry.IsDir() && download.MatchString(entry.Name()) {
			result = errors.Join(result, ignoreMissing(cleanOne(parent, entry.Name(), now.Add(-24*time.Hour))))
		}
	}
	return result
}

func ignoreMissing(err error) error {
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func stale(info os.FileInfo, cutoff time.Time) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid()) && info.ModTime().Before(cutoff)
}

func cleanOne(db *os.Root, name string, cutoff time.Time) error {
	before, err := db.Lstat(name)
	if err != nil || !before.IsDir() || !stale(before, cutoff) {
		return err
	}
	dir, err := db.OpenRoot(name)
	if err != nil {
		return err
	}
	defer dir.Close()
	opened, err := dir.Stat(".")
	if err != nil || !os.SameFile(before, opened) {
		return err
	}

	// Refuse completed imports, unexpected contents and symlinks. Unlink
	// just the incomplete payload, never recursively delete a directory.
	entries, err := fs.ReadDir(dir.FS(), ".")
	if err != nil {
		return err
	}
	const payload = "vulnerability.db"
	if len(entries) > 0 {
		if len(entries) != 1 || entries[0].Name() != payload {
			return nil
		}
		file, err := dir.Lstat(payload)
		if err != nil || !file.Mode().IsRegular() || !stale(file, cutoff) {
			return err
		}
		if err := dir.Remove(payload); err != nil {
			return err
		}
	}
	return db.Remove(name)
}
