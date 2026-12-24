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
	return withLock(f, fn)
}

// WithDirectoryLock runs fn under an exclusive flock on the directory of a
// store. It creates nothing: a store without a directory has nothing to edit.
func WithDirectoryLock(dir string, fn func() error) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return withLock(f, fn)
}

func withLock(f *os.File, fn func() error) error {
	deadline := time.Now().Add(lockTimeout)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			return err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%w %s", ErrBusy, f.Name())
		}
		time.Sleep(50 * time.Millisecond)
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN) //nolint:errcheck
	return fn()
}

// ErrBusy marks expiry of the shared writer deadline.
var ErrBusy = errors.New("another writer holds")

// ReadRegular follows operator links to regular files, never waiting on a
// FIFO even if a path changes between the initial check and open.
func ReadRegular(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	return io.ReadAll(f)
}

// EditSnapshot updates an existing store under the shell writer's lock.
// Unlike WithLock it must not create missing directories under --no-init.
// Split paths only at the last slash so symlink/.. keeps its kernel meaning.
func EditSnapshot(file string, edit func([]byte) (any, error)) error {
	return EditSnapshotThen(file, edit, nil)
}

// WithRegularLock shares the runner writer lock without following a link
// or blocking on a non-regular file. The caller owns parent creation.
func WithRegularLock(file string, fn func() error) error {
	lock := file + ".lock"
	if info, err := os.Lstat(lock); err == nil && !info.Mode().IsRegular() {
		return os.ErrInvalid
	}
	f, err := os.OpenFile(lock, os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return os.ErrInvalid
	}
	return withLock(f, fn)
}

// EditSnapshotThen runs committed after the rename, still under the writer
// lock. A notification cannot turn a published edit into a retryable failure.
func EditSnapshotThen(file string, edit func([]byte) (any, error), committed func()) error {
	return WithRegularLock(file, func() error {
		previous, err := ReadRegular(file)
		if err != nil {
			return err
		}
		if len(previous) == 0 {
			return os.ErrInvalid
		}
		value, err := edit(previous)
		if err != nil {
			return err
		}
		if err := ReplaceValue(file, previous, value); err != nil {
			return err
		}
		if committed != nil {
			committed()
		}
		return nil
	})
}

// WriteAtomic replaces file with v as indented JSON, mode 0600.
func WriteAtomic(file string, v any) error {
	data, err := Encode(v)
	if err != nil {
		return err
	}
	return writeAtomic(file, data, nil)
}

// Encode returns the exact bytes that WriteAtomic would publish.
func Encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ReplaceValue encodes a typed edit in the same format as WriteAtomic,
// then checks the locked snapshot before publishing it.
func ReplaceValue(file string, previous []byte, value any) error {
	data, err := Encode(value)
	if err != nil {
		return err
	}
	return ReplaceSnapshot(file, previous, data)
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
