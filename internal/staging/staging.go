// Package staging materializes a selected project tree in private scratch.
package staging

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Both inputs use the same writer. The destination is a fresh child of
// the caller's private scratch directory. A failed tree is never published.
func build(dest string, fill func(*os.Root) error) error {
	if !filepath.IsAbs(dest) || filepath.Clean(dest) != dest {
		return fs.ErrInvalid
	}
	if _, err := os.Lstat(dest); !errors.Is(err, fs.ErrNotExist) {
		if err == nil {
			return fs.ErrExist
		}
		return err
	}
	temp, err := os.MkdirTemp(filepath.Dir(dest), ".stage-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temp)
	root, err := os.OpenRoot(temp)
	if err != nil {
		return err
	}
	err = fill(root)
	if closeErr := root.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(temp, dest)
}

func valid(name string) bool {
	return name != "." && filepath.IsLocal(name) && filepath.Clean(name) == name
}

func writeFile(root *os.Root, name string, r io.Reader, size int64, mode fs.FileMode, modified time.Time) error {
	if err := root.MkdirAll(filepath.Dir(name), 0700); err != nil {
		return err
	}
	// Keep owner execute permission for scripts. The copy is private even
	// when the original file was readable by other users.
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600|mode&0100)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, r)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if n != size {
		return errors.New("file size changed during staging")
	}
	if !modified.IsZero() {
		return root.Chtimes(name, modified, modified)
	}
	return nil
}

// Local uses discovery's absolute paths. A filtered npm file takes the
// place of the original before copying, including for locks read by npm
// that discovery omitted. The original bytes never enter this tree.
func Local(source, dest string, files []string, replacements map[string]string) error {
	if !filepath.IsAbs(source) {
		return fs.ErrInvalid
	}
	src, err := os.OpenRoot(source)
	if err != nil {
		return err
	}
	defer src.Close()
	prefix := strings.TrimSuffix(filepath.Clean(source), "/") + "/"
	return build(dest, func(out *os.Root) error {
		for _, file := range files {
			if _, replaced := replacements[file]; replaced {
				continue
			}
			rel, ok := strings.CutPrefix(file, prefix)
			if !ok || !valid(rel) {
				return fs.ErrInvalid
			}
			if err := copyLocal(src, rel, out, rel); err != nil {
				return fmt.Errorf("copy %s: %w", rel, err)
			}
		}
		for file, filtered := range replacements {
			rel, ok := strings.CutPrefix(file, prefix)
			if !ok || !valid(rel) || !filepath.IsAbs(filtered) || filepath.Base(filtered) != filepath.Base(rel) {
				return fs.ErrInvalid
			}
			switch filepath.Base(rel) {
			case "package-lock.json", "npm-shrinkwrap.json", "package.json":
			default:
				return fs.ErrInvalid
			}
			if err := copyFiltered(filtered, out, rel); err != nil {
				return fmt.Errorf("copy filtered %s: %w", rel, err)
			}
		}
		return nil
	})
}

func copyFiltered(path string, out *os.Root, rel string) error {
	src, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer src.Close()
	return copyLocal(src, filepath.Base(path), out, rel)
}

func copyLocal(src *os.Root, name string, out *os.Root, rel string) error {
	// Discovery never descends a symlink. Refuse a directory or file that
	// was replaced by one between selection and the copy.
	for dir := filepath.Dir(name); dir != "."; dir = filepath.Dir(dir) {
		info, err := src.Lstat(dir)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fs.ErrInvalid
		}
	}
	selected, err := src.Lstat(name)
	if err != nil {
		return err
	}
	if !selected.Mode().IsRegular() {
		return fs.ErrInvalid
	}
	f, err := src.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(selected, before) || !before.Mode().IsRegular() {
		return fs.ErrInvalid
	}
	if err := writeFile(out, rel, io.LimitReader(f, before.Size()+1), before.Size(), before.Mode(), before.ModTime()); err != nil {
		return err
	}
	after, err := src.Lstat(name)
	if err != nil {
		return err
	}
	if !os.SameFile(before, after) || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		return errors.New("source changed during staging")
	}
	return nil
}
