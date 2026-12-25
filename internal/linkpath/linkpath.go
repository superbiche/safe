// Package linkpath says where a link of a tree leads once the tree is in its
// place, while the tree is still somewhere else.
package linkpath

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Resolver follows paths among directories that are not in their place yet.
type Resolver struct {
	places []place
	dirs   map[string]bool // real directories already met
}

type place struct{ final, now string }

// New takes the directory where each tree is now by its final path. The parent
// of a final path is resolved here; it does not have to hold the tree.
func New(trees map[string]string) *Resolver {
	r := &Resolver{dirs: map[string]bool{}}
	for final, now := range trees {
		if parent, err := filepath.EvalSymlinks(filepath.Dir(final)); err == nil {
			final = filepath.Join(parent, filepath.Base(final))
		}
		r.places = append(r.places, place{final, now})
	}
	return r
}

// Follow resolves an absolute path as the kernel does: a ".." after a link
// leaves the directory that the link leads to, whatever the text of the path
// suggests. It returns where the path ends, without a link in it. A path that
// ends nowhere gives the first name that is missing, and fs.ErrNotExist.
func (r *Resolver) Follow(path string) (string, error) {
	at, rest := "/", path
	for links := 0; rest != ""; {
		var name string
		name, rest, _ = strings.Cut(rest, "/")
		switch name {
		case "", ".":
			continue
		case "..":
			at = filepath.Dir(at)
			continue
		}
		next := filepath.Join(at, name)
		if r.dirs[next] {
			at = next
			continue
		}
		info, err := os.Lstat(r.now(next))
		switch {
		case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
			return next, fs.ErrNotExist
		case err != nil:
			return next, err
		case info.IsDir():
			r.dirs[next] = true
		case info.Mode()&fs.ModeSymlink != 0:
			if links++; links > 40 {
				return next, syscall.ELOOP
			}
			text, err := os.Readlink(r.now(next))
			if err != nil {
				return next, err
			}
			if strings.HasPrefix(text, "/") {
				at = "/"
			}
			rest = text + "/" + rest
			continue
		}
		at = next
	}
	return at, nil
}

func (r *Resolver) now(path string) string {
	for _, p := range r.places {
		if path == p.final || strings.HasPrefix(path, p.final+"/") {
			return p.now + path[len(p.final):]
		}
	}
	return path
}
