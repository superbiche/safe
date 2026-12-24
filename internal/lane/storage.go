//go:build linux

package lane

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Storage is where the lane keeps the files of a package manager and its own
// records: under safe's data directory, outside every project.
type Storage struct{ Root string }

// NewStorage names the storage below a data root. It writes nothing.
func NewStorage(dataRoot string) (Storage, error) {
	root := Physical(dataRoot)
	if root == "" {
		return Storage{}, errors.New("safe's data directory is not an absolute path")
	}
	return Storage{root}, nil
}

// Dir is a directory of the storage: npm-cache, npm-logs, state.
func (s Storage) Dir(name string) string { return s.Root + "/project-lane/" + name }

// Prepare makes the directories, each a real directory of this user that
// nobody else can enter.
func (s Storage) Prepare(names ...string) error {
	if err := notLink(s.Root); err != nil {
		return err
	}
	for _, dir := range s.dirs(names) {
		if err := makePrivate(dir); err != nil {
			return err
		}
	}
	return nil
}

// Check reports whether Prepare would succeed, and writes nothing.
func (s Storage) Check(names ...string) error {
	if err := notLink(s.Root); err != nil {
		return err
	}
	for _, dir := range s.dirs(names) {
		if err := couldMake(dir); err != nil {
			return err
		}
	}
	return nil
}

func (s Storage) dirs(names []string) []string {
	dirs := []string{s.Root + "/project-lane"}
	for _, name := range names {
		dirs = append(dirs, s.Dir(name))
	}
	return dirs
}

func notLink(path string) error {
	info, err := os.Lstat(path)
	if err == nil && info.Mode()&os.ModeSymlink != 0 {
		return errors.New(path + " is a link")
	}
	return nil
}

func ownDir(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || !ok || int(stat.Uid) != os.Getuid() {
		return errors.New(path + " is not a directory of this user")
	}
	return nil
}

func makePrivate(path string) error {
	if err := notLink(path); err != nil {
		return err
	}
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	if err := ownDir(path); err != nil {
		return err
	}
	if err := os.Chmod(path, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode() != os.ModeDir|0o700 {
		return errors.New(path + " cannot be closed to other users")
	}
	return nil
}

func couldMake(path string) error {
	if _, err := os.Lstat(path); err == nil {
		return ownDir(path)
	}
	above := filepath.Dir(path)
	for above != "/" {
		if _, err := os.Lstat(above); err == nil {
			break
		}
		above = filepath.Dir(above)
	}
	info, err := os.Lstat(above)
	if err != nil || !info.IsDir() || syscall.Access(above, 2|1) != nil {
		return errors.New(above + " cannot take a new directory")
	}
	return nil
}

// Physical is the path with its links followed as far as it exists, empty for
// a path that is not absolute or cannot be followed.
func Physical(path string) string {
	if !filepath.IsAbs(path) {
		return ""
	}
	rest := ""
	for at := path; ; {
		resolved, err := filepath.EvalSymlinks(at)
		if err == nil {
			return filepath.Join(resolved, rest)
		}
		if !errors.Is(err, os.ErrNotExist) {
			return ""
		}
		if info, err := os.Lstat(at); err == nil && info.Mode()&os.ModeSymlink != 0 {
			// A link to nothing: what it names is where a write would go.
			target, err := os.Readlink(at)
			if err != nil {
				return ""
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(at), target)
			}
			at = target
			continue
		}
		rest = filepath.Join(filepath.Base(at), rest)
		at = filepath.Dir(at)
	}
}

// Inside reports whether a path is a directory or lies in it, by where both
// really are. A path that cannot be followed counts as inside.
func Inside(path, dir string) bool {
	path, dir = Physical(path), Physical(dir)
	return path == "" || dir == "" || path == dir || strings.HasPrefix(path, strings.TrimSuffix(dir, "/")+"/")
}

// Regular reports whether a path is a regular file and no link.
func Regular(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}

// Exists reports whether something, a broken link included, has that name.
func Exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// copyLimit is far above any manifest or lockfile, and keeps a file that grows
// while it is read from filling the disk.
const copyLimit = 512 << 20

// ReadFile reads a regular file whole. It never follows a link in the last
// element, and never waits on a pipe or a device.
func ReadFile(path string) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New(path + " is not a regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(file, copyLimit+1))
	if err == nil && len(raw) > copyLimit {
		err = errors.New(path + " is too large")
	}
	return raw, err
}

// Copy copies a regular file and reads the copy back: a command never goes on
// with a file that did not arrive.
func Copy(from, to string) error {
	raw, err := ReadFile(from)
	if err != nil {
		return err
	}
	return WriteFile(to, raw)
}

// WriteFile writes a file of the scratch directory and checks what arrived.
func WriteFile(path string, raw []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return err
	}
	arrived, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !bytes.Equal(arrived, raw) {
		return errors.New(path + " was not written whole")
	}
	return nil
}
