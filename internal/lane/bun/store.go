//go:build linux

package bun

import (
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"

	"github.com/superbiche/safe/internal/projectlane"
)

// Bun holds an archive to the hash of the lockfile when it downloads it, and
// never again: a package that is in its cache is installed as it is. So no
// install of the lane has a cache that another command filled.
//
// The lane keeps each package it saw Bun extract, under the hash Bun held the
// archive to. An install gets a cache of its own that starts with links to the
// packages the judged lockfile names, each found by its hash; Bun downloads the
// others, and holds them to the lockfile.

type store struct{ root string }

// shelf is the directory of the packages with one hash, empty for a hash that is
// too weak to know a package by.
func (s store) shelf(integrity string) string {
	kind, sum, _ := strings.Cut(integrity, "-")
	raw, err := base64.StdEncoding.DecodeString(sum)
	if size := map[string]int{"sha256": 32, "sha384": 48, "sha512": 64}[kind]; err != nil || size == 0 || len(raw) != size {
		return ""
	}
	return s.root + "/" + kind + "-" + hex.EncodeToString(raw)
}

// folders are the package folders of a cache, or of a shelf, by their paths in
// it: name@version and what Bun adds to it, below the scope of the name.
func folders(root string) (names []string) {
	list := func(dir string) (entries []os.DirEntry) {
		entries, _ = os.ReadDir(filepath.Join(root, dir))
		return entries
	}
	for _, entry := range list("") {
		if !strings.HasPrefix(entry.Name(), "@") {
			names = append(names, entry.Name())
			continue
		}
		for _, below := range list(entry.Name()) {
			names = append(names, entry.Name()+"/"+below.Name())
		}
	}
	return names
}

// stock fills a new cache with what the store has of a lockfile. It reports
// whether that was anything.
func (s store) stock(cache string, l *lockfile) (found bool, err error) {
	if err := os.MkdirAll(cache, 0o700); err != nil {
		return false, err
	}
	for _, e := range l.packages {
		shelf := s.shelf(e.integrity)
		if e.kind != projectlane.KindRegistry || shelf == "" || e.bundled {
			continue
		}
		for _, name := range folders(shelf) {
			if !strings.HasPrefix(name, e.name+"@") {
				continue
			}
			if err := os.MkdirAll(filepath.Dir(cache+"/"+name), 0o700); err != nil {
				return found, err
			}
			if err := os.Symlink(shelf+"/"+name, cache+"/"+name); err != nil && !os.IsExist(err) {
				return found, err
			}
			found = true
		}
	}
	return found, nil
}

// harvest puts in the store what Bun extracted for an install that ended well.
// A folder goes there only when one package of the lockfile can be the one it
// is. Whatever is not kept is downloaded again.
func (s store) harvest(cache string, l *lockfile) {
	for _, name := range folders(cache) {
		from := cache + "/" + name
		if info, err := os.Lstat(from); err != nil || !info.IsDir() || strings.Contains(name, "_patch_hash=") {
			continue
		}
		shelf := s.shelf(l.integrityOf(name))
		if shelf == "" {
			continue
		}
		to := shelf + "/" + name
		if _, err := os.Lstat(to); err == nil || os.MkdirAll(filepath.Dir(to), 0o700) != nil {
			continue
		}
		if os.Rename(from, to) == nil {
			continue
		}
		// The store is on another file system.
		if half, err := os.MkdirTemp(s.root, ".half-"); err == nil {
			if os.CopyFS(half+"/package", os.DirFS(from)) == nil {
				os.Rename(half+"/package", to)
			}
			os.RemoveAll(half)
		}
	}
}

// integrityOf is the hash of the one package of the lockfile that Bun gives a
// cache folder of this name, empty when there is none or more than one. Bun
// writes a hash in the place of a pre-release or a build, so such a name is
// known by the numbers before it.
func (l *lockfile) integrityOf(folder string) (integrity string) {
	for _, e := range l.packages {
		rest, ok := strings.CutPrefix(folder, e.name+"@")
		if !ok || e.kind != projectlane.KindRegistry || e.bundled {
			continue
		}
		version, _, _ := strings.Cut(rest, "@@")
		core, plain := numbers(version)
		if ours, oursPlain := numbers(e.version); ours != core || oursPlain != plain || integrity == e.integrity {
			continue
		}
		if integrity != "" {
			return ""
		}
		integrity = e.integrity
	}
	return integrity
}

// numbers is a version up to its pre-release or its build. plain: it has
// neither.
func numbers(version string) (core string, plain bool) {
	at := strings.IndexAny(version, "-+")
	if at < 0 {
		return version, true
	}
	return version[:at], false
}
