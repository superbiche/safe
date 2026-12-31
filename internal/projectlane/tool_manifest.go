package projectlane

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

const (
	toolManifestRead       = "read"
	toolManifestMissing    = "missing"
	toolManifestUnreadable = "unreadable"
	toolManifestUnresolved = "unresolved"

	maxToolManifestSymlinks = 40
	maxToolManifestSteps    = 512
)

var errInvalidToolManifest = errors.New("invalid tool manifest request")

// ToolManifest reports the declared package identity read at rest for one npm
// launcher or platform companion install key inside an open node_modules root.
//
// Status is one of "read", "missing", "unreadable", or "unresolved". Name and
// Version are populated only when Status is "read".
type ToolManifest struct {
	Name    string
	Version string
	Status  string
}

type dirLookupState uint8

const (
	dirAbsent dirLookupState = iota
	dirFound
	dirUnreadable
)

type rootDirWalker struct {
	ctx     context.Context
	modules *os.Root
	hops    int
	steps   int
}

// ToolManifests reads the declared package.json identities at rest for launcher
// and each companion install key under modules (an open top-level node_modules
// root). It returns launcher first, followed by one result per key in order.
//
// Companions are searched from the physical launcher directory's nested
// node_modules and then each nearest ancestor node_modules up to and including
// only modules. No runtime resolution or execution is performed.
//
// A broken link, unsupported entry or unreadable nearer package stops the
// search. Only an absent directory permits checking the next ancestor.
func ToolManifests(ctx context.Context, modules *os.Root, launcher string, keys []string) ([]ToolManifest, error) {
	if ctx == nil || modules == nil || !validToolKey(launcher) {
		return nil, errInvalidToolManifest
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for _, key := range keys {
		if !validToolKey(key) {
			return nil, errInvalidToolManifest
		}
	}
	if _, err := modules.Stat("."); err != nil {
		return nil, errInvalidToolManifest
	}

	results := make([]ToolManifest, 1+len(keys))
	physical, state, err := resolvePackageDir(ctx, modules, nil, launcher)
	if err != nil {
		return nil, err
	}
	switch state {
	case dirAbsent:
		results[0].Status = toolManifestMissing
	case dirUnreadable:
		results[0].Status = toolManifestUnreadable
	case dirFound:
		results[0], err = readToolManifest(ctx, modules, physical)
		if err != nil {
			return nil, err
		}
	}

	for i, key := range keys {
		if results[0].Status != toolManifestRead {
			results[i+1].Status = toolManifestUnresolved
			continue
		}
		results[i+1], err = readCompanionManifest(ctx, modules, physical, key)
		if err != nil {
			return nil, err
		}
	}
	return results, nil
}

// Names must be usable both as npm package names and as literal registry
// paths. The latter allows one separator for a scoped key and no dot paths.
func validToolKey(key string) bool { return ValidPackageName(key) && validPackageName(key) }

func readCompanionManifest(ctx context.Context, modules *os.Root, physical []string, key string) (ToolManifest, error) {
	// At level zero the supplied root itself is node_modules.
	for i := len(physical); i >= 0; i-- {
		rel := key
		if i != 0 {
			if physical[i-1] == "node_modules" {
				continue
			}
			rel = "node_modules/" + key
		}
		dir, state, err := resolvePackageDir(ctx, modules, physical[:i], rel)
		if err != nil {
			return ToolManifest{}, err
		}
		switch state {
		case dirFound:
			return readToolManifest(ctx, modules, dir)
		case dirUnreadable:
			return ToolManifest{Status: toolManifestUnreadable}, nil
		}
	}
	return ToolManifest{Status: toolManifestMissing}, nil
}

// os.Root confines all filesystem accesses. Track the physical path inside
// that root as well, since the spelling of a link can have different parents.
// Resolve ".." only after following the preceding directory, including links.
func resolvePackageDir(ctx context.Context, modules *os.Root, base []string, rel string) ([]string, dirLookupState, error) {
	w := rootDirWalker{ctx: ctx, modules: modules}
	cur := base
	for _, part := range strings.Split(rel, "/") {
		next, state, err := w.step(cur, part, true)
		if err != nil || state != dirFound {
			return nil, state, err
		}
		cur = next
	}
	return cur, dirFound, nil
}

func (w *rootDirWalker) step(base []string, name string, allowAbsent bool) ([]string, dirLookupState, error) {
	if err := w.ctx.Err(); err != nil {
		return nil, dirUnreadable, err
	}
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
		return nil, dirUnreadable, nil
	}
	w.steps++
	if w.steps > maxToolManifestSteps {
		return nil, dirUnreadable, nil
	}
	next := append(slices.Clone(base), name)
	rel := strings.Join(next, "/")
	info, err := w.modules.Lstat(rel)
	if err != nil {
		if allowAbsent && errors.Is(err, os.ErrNotExist) {
			return nil, dirAbsent, nil
		}
		return nil, dirUnreadable, nil
	}
	mode := info.Mode()
	if mode.IsDir() {
		return next, dirFound, nil
	}
	if mode&os.ModeSymlink != 0 {
		return w.followSymlink(base, rel)
	}
	return nil, dirUnreadable, nil
}

func (w *rootDirWalker) followSymlink(parent []string, linkRel string) ([]string, dirLookupState, error) {
	if err := w.ctx.Err(); err != nil {
		return nil, dirUnreadable, err
	}
	// The hop bound also breaks cycles.
	w.hops++
	if w.hops > maxToolManifestSymlinks {
		return nil, dirUnreadable, nil
	}
	target, err := w.modules.Readlink(linkRel)
	if err != nil || target == "" || filepath.IsAbs(target) || strings.ContainsAny(target, "\\\x00") {
		return nil, dirUnreadable, nil
	}

	cur := slices.Clone(parent)
	for _, part := range strings.Split(target, "/") {
		if err := w.ctx.Err(); err != nil {
			return nil, dirUnreadable, err
		}
		switch part {
		case "":
			return nil, dirUnreadable, nil
		case ".":
			w.steps++
			if w.steps > maxToolManifestSteps {
				return nil, dirUnreadable, nil
			}
		case "..":
			w.steps++
			if w.steps > maxToolManifestSteps || len(cur) == 0 {
				return nil, dirUnreadable, nil
			}
			cur = cur[:len(cur)-1]
		default:
			next, state, err := w.step(cur, part, false)
			if err != nil {
				return nil, dirUnreadable, err
			}
			if state != dirFound {
				return nil, dirUnreadable, nil
			}
			cur = next
		}
	}
	return cur, dirFound, nil
}

func readToolManifest(ctx context.Context, modules *os.Root, dir []string) (ToolManifest, error) {
	if err := ctx.Err(); err != nil {
		return ToolManifest{}, err
	}
	rel := filepath.Join(strings.Join(dir, "/"), "package.json")
	pre, err := modules.Lstat(rel)
	if err != nil || !pre.Mode().IsRegular() {
		return ToolManifest{Status: toolManifestUnreadable}, nil
	}
	f, err := modules.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ToolManifest{Status: toolManifestUnreadable}, nil
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(pre, info) || info.Size() > maxManifestBytes {
		return ToolManifest{Status: toolManifestUnreadable}, nil
	}
	if err := ctx.Err(); err != nil {
		return ToolManifest{}, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxManifestBytes+1))
	if err != nil || int64(len(raw)) > maxManifestBytes {
		return ToolManifest{Status: toolManifestUnreadable}, nil
	}
	if err := ctx.Err(); err != nil {
		return ToolManifest{}, err
	}
	name, version, err := manifestIdentity(raw)
	if err != nil || name == "" || version == "" {
		return ToolManifest{Status: toolManifestUnreadable}, nil
	}
	return ToolManifest{Name: name, Version: version, Status: toolManifestRead}, nil
}
