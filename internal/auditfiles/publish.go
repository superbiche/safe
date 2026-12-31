// Package auditfiles owns private scratch and publication of finished audit artifacts.
package auditfiles

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type Document struct {
	Source, Destination string
}

// Keep the original directory spelling. Cleaning link/../result before the
// kernel resolves the link could publish in a different directory.
func split(path string) (string, string) {
	dir, name := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	return dir, name
}

// CheckResult checks the caller's destination before any work starts.
// Publication repeats the file type check against the opened directory.
func CheckResult(path string) string {
	const write, search = 2, 1
	dir, name := split(path)
	if name == "" || name == "." || name == ".." {
		return "regular"
	}
	if syscall.Access(dir, write|search) != nil {
		return "directory"
	}
	info, err := os.Lstat(path)
	switch {
	case os.IsNotExist(err):
		return "ready"
	case err != nil || !info.Mode().IsRegular():
		return "regular"
	case syscall.Access(path, write) != nil:
		return "writable"
	default:
		return "ready"
	}
}

// ValidateResult maps preflight failures to the public scan diagnostics.
func ValidateResult(path string) error {
	switch CheckResult(path) {
	case "ready":
		return nil
	case "directory":
		dir, _ := split(path)
		// Match dirname without changing the meaning of link/../file.
		if dir = strings.TrimRight(dir, "/"); dir == "" {
			dir = "/"
		}
		return fmt.Errorf("--result-out directory is not writable: %s", dir)
	case "regular":
		return fmt.Errorf("--result-out must name a regular file: %s", path)
	default:
		return fmt.Errorf("--result-out is not writable: %s", path)
	}
}

type staged struct {
	root       *os.Root
	dir, file  os.FileInfo
	name, temp string
}

func (s *staged) discard() {
	if s.temp != "" && s.intact() {
		_ = s.root.Remove(s.temp)
	}
}

func (s *staged) intact() bool {
	info, err := s.root.Lstat(s.temp)
	return err == nil && s.file != nil && os.SameFile(info, s.file)
}

func (s *staged) check() error {
	info, err := s.root.Lstat(s.name)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return os.ErrInvalid
	}
	return nil
}

// Copy raw bytes without re-encoding JSON or loading the inventory into
// memory. A failed copy, sync, or close must never reach the rename.
func (s *staged) prepare(ctx context.Context, source string, prepared *staged) error {
	if err := s.check(); err != nil {
		return err
	}
	// The caller copy must contain the same bytes as the daily document.
	open := os.OpenFile
	if prepared != nil {
		open, source = prepared.root.OpenFile, prepared.temp
	}
	in, err := open(source, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer in.Close()
	before, err := in.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Size() == 0 {
		return os.ErrInvalid
	}
	return s.write(func(out *os.File) error {
		n, err := io.Copy(out, io.LimitReader(cancelReader{ctx, in}, before.Size()+1))
		if err == nil {
			after, statErr := in.Stat()
			if statErr != nil || n != before.Size() || after.Size() != n || !before.ModTime().Equal(after.ModTime()) {
				err = errors.New("audit artifact changed during publication")
			}
		}
		return err
	})
}

func (s *staged) write(fill func(*os.File) error) error {
	temp := ".safe-publish." + rand.Text()
	out, err := s.root.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	s.file, err = out.Stat()
	if err != nil {
		out.Close()
		s.root.Remove(temp)
		return err
	}
	s.temp = temp
	err = fill(out)
	if err == nil {
		err = out.Sync()
	}
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	return err
}

type cancelReader struct {
	ctx context.Context
	r   io.Reader
}

func (r cancelReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// LockDirectory serializes writers on the directory itself. Close the returned
// descriptor to release the lock after a read-modify-write.
func LockDirectory(ctx context.Context, root *os.Root) (*os.File, error) {
	dir, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return dir, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) || time.Now().After(deadline) {
			dir.Close()
			return nil, err
		}
		select {
		case <-ctx.Done():
			dir.Close()
			return nil, ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}

// Publish prepares every requested output before replacing any. Each rename
// is atomic. Readers opening separate files can still span two generations.
// Return the failed document index so the caller can name the right path.
func Publish(ctx context.Context, docs []Document) (int, error) {
	if len(docs) == 0 {
		return 0, os.ErrInvalid
	}
	files := make([]*staged, 0, len(docs))
	for i, doc := range docs {
		dir, name := split(doc.Destination)
		root, err := os.OpenRoot(dir)
		if err != nil {
			return i, err
		}
		s := &staged{root: root, name: name}
		defer s.root.Close()
		defer s.discard()
		s.dir, err = root.Stat(".")
		if err != nil {
			return i, err
		}
		var prepared *staged
		for j, other := range files {
			if doc.Source == docs[j].Source {
				prepared = other
			}
			if name == other.name && os.SameFile(s.dir, other.dir) && doc.Source != docs[j].Source {
				return i, os.ErrInvalid
			}
		}
		if err := s.prepare(ctx, doc.Source, prepared); err != nil {
			return i, err
		}
		files = append(files, s)
	}
	if len(files) > 1 {
		lock, err := LockDirectory(ctx, files[0].root)
		if err != nil {
			return 0, err
		}
		defer lock.Close()
	}
	return commit(ctx, files)
}

func commit(ctx context.Context, files []*staged) (int, error) {
	for i, s := range files {
		if !s.intact() {
			return i, os.ErrInvalid
		}
		if err := s.check(); err != nil {
			return i, err
		}
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	// Once the first rename starts, finish even if cancellation arrives.
	for i, s := range files {
		if err := s.root.Rename(s.temp, s.name); err != nil {
			return i, err
		}
		s.temp = ""
	}
	return 0, nil
}
