package auditfiles

import (
	"context"
	"os"
	"path/filepath"
)

// UpdatePair serializes a read/modify/write of two sibling reports. The
// callback may return two nil slices to leave both files untouched. As in
// Publish, preparation is all-or-nothing, but the renames are independent.
func UpdatePair(ctx context.Context, dir, first, second string, update func(*os.Root) ([]byte, []byte, error)) error {
	if first == second {
		return os.ErrInvalid
	}
	for _, name := range []string{first, second} {
		if !filepath.IsLocal(name) || name == "." || filepath.Base(name) != name {
			return os.ErrInvalid
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	lock, err := lockDirectory(ctx, root)
	if err != nil {
		return err
	}
	defer lock.Close()
	a, b, err := update(root)
	if err != nil || (a == nil && b == nil) {
		return err
	}
	if len(a) == 0 || len(b) == 0 {
		return os.ErrInvalid
	}
	files := []*staged{{root: root, name: first}, {root: root, name: second}}
	for i, data := range [][]byte{a, b} {
		s := files[i]
		defer s.discard()
		if err := s.check(); err != nil {
			return err
		}
		if err := s.write(func(f *os.File) error { _, err := f.Write(data); return err }); err != nil {
			return err
		}
	}
	_, err = commit(ctx, files)
	return err
}
