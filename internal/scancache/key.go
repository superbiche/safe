// Package scancache implements the dependency-only report cache. Any
// uncertainty about the inputs or stored report costs a fresh scan.
package scancache

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/superbiche/safe/internal/discovery"
)

var errMiss = errors.New("scan cache miss")

// The order is part of the key. The auditor finds the tools: a package manager
// and a scanner are looked up in different places.
var tools = []string{"osv-scanner", "syft", "grype", "npm", "composer", "cargo-audit", "govulncheck", "pip-audit"}

// Discovery alone misses symlinks, registry selection, per-project settings
// and Python build metadata. Check each known root again after scanning.
var extra = append(discovery.EcosystemMarkers(),
	"npm-shrinkwrap.json", ".npmrc", "setup.cfg", "setup.py",
	"pom.xml", "gradle.lockfile", "build.gradle", "build.gradle.kts", ".safe-audit",
)

type Request struct{ Machine, Target string }

func (req Request) valid() bool {
	return req.Machine != "" && req.Target != "" && !strings.ContainsAny(req.Machine+req.Target, "\r\n")
}

type Inputs struct {
	Root         string
	Tools        map[string]string
	Files, Roots []string
	// NotEntered are the directories the scan left out: the report names them.
	NotEntered []string
	Filter     *Filter
}

type Filter struct {
	HasNamespace, Filtered bool
	Omitted                int
	Locks, Directories     map[string]string
	// Names are the registered private namespaces: they decide what the
	// scanners that ask public services were shown.
	Names []string
}

// The portable key omits the staging directory. The second digest compares
// the exact path set within this run only and never enters a cache entry.
type Binding struct{ Key, Paths string }

func (in Inputs) paths() ([]string, error) {
	files := slices.Clone(in.Files)
	for _, root := range in.Roots {
		if root == "" {
			return nil, errMiss
		}
		for _, name := range extra {
			path := root + "/" + name
			if _, err := os.Stat(path); err == nil {
				files = append(files, path)
			} else if !os.IsNotExist(err) {
				return nil, err
			}
		}
	}
	slices.Sort(files)
	return slices.Compact(files), nil
}

func (filter *Filter) effective(file string) (string, error) {
	if filter == nil {
		return file, nil
	}
	abs, err := filepath.Abs(file)
	if err != nil {
		return "", err
	}
	// npm reads <resolved project directory>/<lock name>. The filter indexes
	// that name even when it is a link to a file with a different basename.
	// Resolve the parent first so the staged copy and the original both count.
	if len(filter.Locks) != 0 {
		parent, err := filepath.EvalSymlinks(filepath.Dir(abs))
		if err != nil {
			return "", err
		}
		if staged := filter.Locks[filepath.Join(parent, filepath.Base(abs))]; staged != "" {
			return staged, nil
		}
	}
	abs, err = filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	if name := filter.Locks[abs]; name != "" {
		return name, nil
	}
	if dir := filter.Directories[filepath.Dir(abs)]; dir != "" && filepath.Base(abs) == "package.json" {
		staged := filepath.Join(dir, "package.json")
		if _, err := os.Stat(staged); err == nil {
			return staged, nil
		} else if !os.IsNotExist(err) {
			return "", err
		}
	}
	return file, nil
}

// Evidence follows links, just as the scanner does. A FIFO, directory or
// unreadable file cannot contribute a digest. Never block on a special file.
func digest(path string) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return "", errMiss
	}
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func (req Request) Bind(in Inputs) (Binding, error) {
	h := sha256.New()
	if !req.valid() || len(in.Tools) != len(tools) {
		return Binding{}, errMiss
	}
	fmt.Fprintf(h, "%s\n%s\ndeps\n", req.Machine, req.Target)
	if f := in.Filter; f != nil {
		if f.Omitted < 0 {
			return Binding{}, errMiss
		}
		fmt.Fprintf(h, "filter-private-npm\t%d\t%d\t%d\n", bit(f.HasNamespace), bit(f.Filtered), f.Omitted)
		for _, name := range f.Names {
			fmt.Fprintf(h, "private\t%q\n", name)
		}
	}
	for _, tool := range tools {
		path, ok := in.Tools[tool]
		if !ok || strings.ContainsAny(path, "\r\n") {
			return Binding{}, errMiss
		}
		if path == "" {
			fmt.Fprintf(h, "%s\t<absent>\n", tool)
			continue
		}
		info, err := os.Stat(path)
		if err != nil {
			return Binding{}, err
		}
		fmt.Fprintf(h, "%s\t%d:%d:%s\n", tool, info.Size(), info.ModTime().Unix(), path)
	}
	for _, dir := range in.NotEntered {
		fmt.Fprintf(h, "not-entered\t%q\n", strings.TrimPrefix(dir, in.Root+"/"))
	}
	files, err := in.paths()
	if err != nil || len(files) == 0 {
		return Binding{}, errMiss
	}
	paths := sha256.New()
	for _, file := range files {
		// The line-oriented key cannot reliably represent escaped filenames.
		if file == "" || strings.ContainsAny(file, "\r\n\\") {
			return Binding{}, errMiss
		}
		info, err := os.Lstat(file)
		if err != nil {
			return Binding{}, err
		}
		kind := "f"
		if info.Mode()&os.ModeSymlink != 0 {
			kind = "l"
		}
		rel := strings.TrimPrefix(file, in.Root+"/")
		if in.Root == "" {
			rel = file
		}
		effective, err := in.Filter.effective(file)
		if err != nil {
			return Binding{}, err
		}
		sum, err := digest(effective)
		if err != nil {
			return Binding{}, err
		}
		fmt.Fprintf(h, "%s  %s  %s\n", sum, kind, rel)
		// Workspace coverage also compares the on-disk lockfile.
		if effective != file {
			original, err := digest(file)
			if err != nil {
				return Binding{}, err
			}
			fmt.Fprintf(h, "orig\t%s\t%s\t%s\n", original, kind, rel)
		}
		fmt.Fprintf(paths, "%s\x00", file)
	}
	return Binding{fmt.Sprintf("%x", h.Sum(nil)), fmt.Sprintf("%x", paths.Sum(nil))}, nil
}

func bit(b bool) int {
	if b {
		return 1
	}
	return 0
}
