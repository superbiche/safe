package discovery

import (
	"bufio"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

type Inventory struct {
	Roots, Manifests, Lockfiles, Sources, Nested, Excludes []string

	outside map[string]bool // see OutsideWorkspace
}

type Options struct {
	Source   bool
	Fallback bool
	Home     string
	// FirstParty lists every regular file left after the same prunes and
	// ignores as Source, whatever its name or project.
	FirstParty bool
}

type walk struct {
	Inventory
	Options
	base  string
	roots map[string]bool
	top   *config
}

// Discover inventories regular files in filesystem order. At most one read
// of a directory is needed even if its .git or .safe-audit appears last.
func Discover(base string, opts Options) (Inventory, error) {
	if !filepath.IsAbs(base) {
		return Inventory{}, fs.ErrInvalid
	}
	opts.Home = filepath.Clean(opts.Home)
	w := walk{base: filepath.Clean(base), Options: opts, roots: map[string]bool{}}
	if err := w.visit(w.base, ".", nil, "", false); err != nil {
		return Inventory{}, err
	}
	if len(w.Roots) == 0 && opts.Fallback {
		w.addRoot(w.base)
	}
	// A source file may precede the manifest that establishes its project.
	if opts.Source && !opts.FirstParty {
		kept := w.Sources[:0]
		for _, file := range w.Sources {
			for dir := filepath.Dir(file); ; dir = filepath.Dir(dir) {
				if w.roots[dir] {
					kept = append(kept, file)
					break
				}
				if dir == w.base {
					break
				}
			}
		}
		w.Sources = kept
	}
	var nested []string
	for _, dir := range w.Nested {
		p := "./" + escape.Replace(w.relative(dir))
		nested = append(nested, p, p+"/**")
	}
	w.Excludes = append(nested, w.Excludes...)
	return w.Inventory, nil
}

func (w *walk) relative(path string) string {
	return strings.TrimPrefix(path, strings.TrimSuffix(w.base, "/")+"/")
}

func (w *walk) addRoot(dir string) {
	if !w.roots[dir] {
		w.roots[dir] = true
		w.Roots = append(w.Roots, dir)
	}
}

func regular(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, fs.ErrInvalid
	}
	return f, nil
}

// Read the small configuration once per directory. A symlinked configuration
// can govern the files beside it, but is never itself a staged manifest.
func loadConfig(path, dir, rel string) (*config, error) {
	c := &config{dir: dir}
	cfg, err := loadSettings(path, func(pattern string) error { return c.addIgnore(rel, pattern) })
	if err != nil || cfg == nil {
		return nil, err
	}
	return c, nil
}

// super is the closest directory above dir that carries a .git, or empty.
func (w *walk) visit(dir, rel string, cfg *config, super string, pruned bool) error {
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		// Like find, continue past inaccessible subtrees in a machine-wide walk.
		if rel != "." && (errors.Is(err, fs.ErrPermission) || errors.Is(err, fs.ErrNotExist)) {
			return nil
		}
		return err
	}
	entries, err := f.ReadDir(-1)
	f.Close()
	if err != nil {
		return err
	}
	var marker, configEntry fs.DirEntry
	for _, e := range entries {
		switch e.Name() {
		case ".git":
			marker = e
		case ".safe-audit":
			configEntry = e
		}
	}
	if marker != nil {
		if super != "" && (marker.IsDir() || !submodule(dir, super)) {
			w.Nested = append(w.Nested, dir)
			pruned = true
		}
		super = dir
	}
	if dir == w.Home {
		cfg = nil
	}
	var own *config
	if !pruned && configEntry != nil && !configEntry.IsDir() {
		own, err = loadConfig(filepath.Join(dir, ".safe-audit"), dir, rel)
		if err != nil {
			return err
		}
		if own != nil {
			cfg = own
		}
		if rel == "." {
			w.top = own
		}
	}
	if rel == "." {
		pruned = derived[filepath.Base(dir)] || w.top != nil && matches(w.top.byName, filepath.Base(dir))
	}
	for _, e := range entries {
		name := e.Name()
		if derived[name] {
			continue
		}
		path := filepath.Join(dir, name)
		relative := w.relative(path)
		skip := pruned || w.top != nil && (matches(w.top.byName, name) || matches(w.top.prune, relative))
		if e.IsDir() {
			// An authored ignore limits the inventory only. Repository ancestry
			// remains visible for the full-mode SBOM, even below an ignored path.
			if err := w.visit(path, relative, cfg, super, skip); err != nil {
				return err
			}
			continue
		}
		isManifest := manifest(name)
		if skip || !e.Type().IsRegular() || !(isManifest || w.FirstParty || w.Source && sourceFile(name)) {
			continue
		}
		if name == ".safe-audit" && own != nil {
			w.Excludes = append(w.Excludes, own.excludes...)
		}
		root := dir
		if cfg != nil {
			root = cfg.dir
			if matches(cfg.ignores, strings.TrimPrefix(path, strings.TrimSuffix(root, "/")+"/")) {
				continue
			}
		}
		if isManifest {
			w.Manifests = append(w.Manifests, path)
			// A shrinkwrap is lock evidence but historically does not by itself
			// opt its directory into a project audit.
			if name != "npm-shrinkwrap.json" {
				w.addRoot(root)
			}
			if locks[name] {
				w.Lockfiles = append(w.Lockfiles, path)
			}
		}
		if w.Source || w.FirstParty {
			w.Sources = append(w.Sources, path)
		}
	}
	return nil
}

// Write emits NUL-framed records. A successful empty inventory still has
// an end marker, so silence and interrupted output are distinguishable.
func (v Inventory) Write(out io.Writer) error {
	b := bufio.NewWriter(out)
	for _, list := range []struct {
		kind   string
		values []string
	}{
		{"nested", v.Nested}, {"exclude", v.Excludes}, {"root", v.Roots},
		{"manifest", v.Manifests}, {"lock", v.Lockfiles}, {"source", v.Sources},
	} {
		for _, value := range list.values {
			b.WriteString(list.kind + "\x00" + value + "\x00")
		}
	}
	b.WriteString("end\x00")
	return b.Flush()
}
