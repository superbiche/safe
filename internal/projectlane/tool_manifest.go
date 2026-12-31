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

type candidateNodeModules struct {
	parent []string
	addNM  bool
}

type rootDirWalker struct {
	ctx     context.Context
	modules *os.Root
	hops    int
	steps   int
	active  map[string]bool
}

// ToolManifests reads the declared package.json identities at rest for launcher
// and each companion install key under modules (an open top-level node_modules
// root). It returns launcher first, followed by one result per key in order.
//
// Companions are searched from the physical launcher directory's nested
// node_modules and then each nearest ancestor node_modules up to and including
// only modules. No runtime resolution or execution is performed.
//
// Assumptions:
//   - launcher and keys are valid canonical npm package names / install keys.
//   - A manifest with empty or absent name or version is treated as unreadable.
//   - Any non-directory, broken/escaping/looping symlink, or unusable manifest
//     at a nearer candidate stops ancestor search as "unreadable".
func ToolManifests(ctx context.Context, modules *os.Root, launcher string, keys []string) ([]ToolManifest, error) {
	if ctx == nil {
		return nil, errInvalidToolManifest
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if modules == nil {
		return nil, errInvalidToolManifest
	}
	launcherParts, ok := toolPackageParts(launcher)
	if !ok {
		return nil, errInvalidToolManifest
	}
	keyParts := make([][]string, len(keys))
	for i, key := range keys {
		parts, ok := toolPackageParts(key)
		if !ok {
			return nil, errInvalidToolManifest
		}
		keyParts[i] = parts
	}
	if _, err := modules.Stat("."); err != nil && errors.Is(err, os.ErrClosed) {
		return nil, errInvalidToolManifest
	}

	results := make([]ToolManifest, 1+len(keys))
	unresolved := func(status string) ([]ToolManifest, error) {
		results[0] = ToolManifest{Status: status}
		for i := range keys {
			results[1+i] = ToolManifest{Status: toolManifestUnresolved}
		}
		return results, nil
	}

	launcherDir, state, err := resolvePackageDir(ctx, modules, nil, launcherParts)
	if err != nil {
		return nil, err
	}
	switch state {
	case dirAbsent:
		return unresolved(toolManifestMissing)
	case dirUnreadable:
		return unresolved(toolManifestUnreadable)
	}

	launcherManifest, err := readToolManifest(ctx, modules, launcherDir)
	if err != nil {
		return nil, err
	}
	if launcherManifest.Status != toolManifestRead {
		return unresolved(launcherManifest.Status)
	}
	results[0] = launcherManifest

	candidates := ancestorNodeModules(launcherDir)
	for i, parts := range keyParts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		m, err := readCompanionManifest(ctx, modules, candidates, parts)
		if err != nil {
			return nil, err
		}
		results[1+i] = m
	}
	return results, nil
}

func readCompanionManifest(ctx context.Context, modules *os.Root, candidates []candidateNodeModules, keyParts []string) (ToolManifest, error) {
	for _, cand := range candidates {
		if err := ctx.Err(); err != nil {
			return ToolManifest{}, err
		}
		var nmDir []string
		if cand.addNM {
			var state dirLookupState
			var err error
			nmDir, state, err = resolvePackageDir(ctx, modules, cand.parent, []string{"node_modules"})
			if err != nil {
				return ToolManifest{}, err
			}
			switch state {
			case dirAbsent:
				continue
			case dirUnreadable:
				return ToolManifest{Status: toolManifestUnreadable}, nil
			}
		}

		pkgDir, state, err := resolvePackageDir(ctx, modules, nmDir, keyParts)
		if err != nil {
			return ToolManifest{}, err
		}
		switch state {
		case dirAbsent:
			continue
		case dirUnreadable:
			return ToolManifest{Status: toolManifestUnreadable}, nil
		case dirFound:
			return readToolManifest(ctx, modules, pkgDir)
		}
	}
	return ToolManifest{Status: toolManifestMissing}, nil
}

func ancestorNodeModules(launcherDir []string) []candidateNodeModules {
	candidates := make([]candidateNodeModules, 0, len(launcherDir)+1)
	for i := len(launcherDir); i >= 1; i-- {
		if launcherDir[i-1] == "node_modules" {
			continue
		}
		candidates = append(candidates, candidateNodeModules{
			parent: launcherDir[:i],
			addNM:  true,
		})
	}
	candidates = append(candidates, candidateNodeModules{})
	return candidates
}

func toolPackageParts(name string) ([]string, bool) {
	if !ValidPackageName(name) || !validPackageName(name) {
		return nil, false
	}
	if strings.HasPrefix(name, "@") {
		scope, pkg, ok := strings.Cut(name, "/")
		if !ok || !validRelComponent(scope) || !validRelComponent(pkg) {
			return nil, false
		}
		return []string{scope, pkg}, true
	}
	if !validRelComponent(name) {
		return nil, false
	}
	return []string{name}, true
}

func validRelComponent(part string) bool {
	return part != "" && part != "." && part != ".." && !strings.ContainsAny(part, "/\\\x00")
}

func joinRel(parts []string) (string, bool) {
	if len(parts) == 0 {
		return ".", true
	}
	for _, part := range parts {
		if !validRelComponent(part) {
			return "", false
		}
	}
	return strings.Join(parts, "/"), true
}

func resolvePackageDir(ctx context.Context, modules *os.Root, base, parts []string) ([]string, dirLookupState, error) {
	w := rootDirWalker{
		ctx:     ctx,
		modules: modules,
		active:  make(map[string]bool),
	}
	cur := slices.Clone(base)
	for _, part := range parts {
		next, state, err := w.step(cur, part, true)
		if err != nil {
			return nil, dirUnreadable, err
		}
		if state != dirFound {
			return nil, state, nil
		}
		cur = next
	}
	return cur, dirFound, nil
}

func (w *rootDirWalker) step(base []string, name string, allowAbsent bool) ([]string, dirLookupState, error) {
	if err := w.ctx.Err(); err != nil {
		return nil, dirUnreadable, err
	}
	if !validRelComponent(name) {
		return nil, dirUnreadable, nil
	}
	w.steps++
	if w.steps > maxToolManifestSteps {
		return nil, dirUnreadable, nil
	}
	next := append(slices.Clone(base), name)
	rel, ok := joinRel(next)
	if !ok {
		return nil, dirUnreadable, nil
	}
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
	if w.active[linkRel] {
		return nil, dirUnreadable, nil
	}
	w.hops++
	if w.hops > maxToolManifestSymlinks {
		return nil, dirUnreadable, nil
	}
	w.active[linkRel] = true
	defer delete(w.active, linkRel)

	target, err := w.modules.Readlink(linkRel)
	if err != nil || target == "" || strings.HasPrefix(target, "/") || filepath.IsAbs(target) || strings.ContainsAny(target, "\\\x00") {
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
	rel, ok := joinRel(append(slices.Clone(dir), "package.json"))
	if !ok {
		return ToolManifest{Status: toolManifestUnreadable}, nil
	}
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
