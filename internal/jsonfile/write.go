// Package jsonfile serializes writers and replaces private JSON files atomically.
package jsonfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// lockTimeout bounds each writer lock wait, matching safe-run's own
// host-allow writers.
var lockTimeout = 10 * time.Second

// WithLock runs fn under an exclusive flock on file+".lock".
func WithLock(file string, fn func() error) error {
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(file+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	deadline := time.Now().Add(lockTimeout)
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			return err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("another writer holds %s", file+".lock")
		}
		time.Sleep(50 * time.Millisecond)
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN) //nolint:errcheck
	return fn()
}

// WriteAtomic replaces file with v as indented JSON, mode 0600.
func WriteAtomic(file string, v any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return err
	}
	return writeAtomic(file, buf.Bytes(), nil)
}

// ReplaceSnapshot publishes the caller's exact JSON bytes while it holds
// the writer lock. An empty snapshot means the file must still be absent.
// Check for out-of-band edits after staging, including during rollback.
func ReplaceSnapshot(file string, previous, data []byte) error {
	if !json.Valid(data) {
		return os.ErrInvalid
	}
	return writeAtomic(file, data, func(name string) error {
		if len(previous) == 0 {
			return os.Link(name, file)
		}
		f, err := os.OpenFile(file, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Size() != int64(len(previous)) {
			return os.ErrInvalid
		}
		current, err := io.ReadAll(io.LimitReader(f, info.Size()+1))
		if err != nil || !bytes.Equal(current, previous) {
			return os.ErrInvalid
		}
		return os.Rename(name, file)
	})
}

func writeAtomic(file string, data []byte, publish func(string) error) error {
	parent, base := filepath.Split(file)
	if parent == "" {
		parent = "."
	}
	tmp, err := os.CreateTemp(parent, "."+base+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if publish != nil {
		return publish(name)
	}
	return os.Rename(name, file)
}
