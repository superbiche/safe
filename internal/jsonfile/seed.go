package jsonfile

import (
	"errors"
	"io"
	"os"
	"path/filepath"
)

// Seed publishes a complete file without replacing a concurrent writer. Staging
// and linking in the destination directory also prevents a reader seeing a
// partially written file. A configured symlink to a file is valid.
func Seed(name, contents string) error {
	check := func() error {
		info, err := os.Stat(name)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return os.ErrInvalid
		}
		return nil
	}
	if err := check(); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	parent, _ := filepath.Split(name)
	f, err := os.CreateTemp(parent, ".safe-seed-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = io.WriteString(f, contents)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Link(f.Name(), name); errors.Is(err, os.ErrExist) {
		return check()
	}
	return err
}
