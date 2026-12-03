//go:build linux

package projectlane

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
)

// DiscoverWorkspaces inspects projectDir's root package.json and, when it
// declares `workspaces`, walks the static pattern prefixes via descriptor-
// relative O_NOFOLLOW calls to collect a strict superset of candidate member
// manifests. When snapshotDir is non-empty, each candidate manifest (and root
// package.json if absent there) is written into snapshotDir.
func DiscoverWorkspaces(projectDir, snapshotDir string, limits WorkspaceLimits) (WorkspaceDiscovery, error) {
	lim := limits.effective()
	doc := WorkspaceDiscovery{
		SchemaVersion: WorkspaceSchema,
		Patterns:      []string{},
		Candidates:    []WorkspaceCandidate{},
	}
	refuse := func(reason, detail string) (WorkspaceDiscovery, error) {
		doc.Ok = false
		doc.Reason = reason
		doc.Detail = detail
		return doc, nil
	}

	root, err := openDirPath(projectDir)
	if err != nil {
		return doc, fmt.Errorf("open project directory: %w", err)
	}
	defer root.Close()

	info, err := root.lstat("package.json")
	if err != nil {
		return refuse(ReasonWorkspaceUnreadable, fmt.Sprintf("root package.json: %v", err))
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return refuse(ReasonWorkspaceSymlink, "root package.json is a symbolic link")
	}
	if !info.Mode().IsRegular() {
		return refuse(ReasonWorkspaceUnreadable, "root package.json is not a regular file")
	}
	if info.Size() > lim.MaxManifestBytes {
		return refuse(ReasonWorkspaceCap, fmt.Sprintf("root package.json exceeded max_manifest_bytes (%d > %d)", info.Size(), lim.MaxManifestBytes))
	}
	rootRaw, _, err := root.readRegular("package.json", lim.MaxManifestBytes)
	if err != nil {
		return refuse(ReasonWorkspaceUnreadable, fmt.Sprintf("root package.json: %v", err))
	}

	hasWS, patterns, reason, detail := ParseWorkspacePatterns(rootRaw)
	doc.HasWorkspaces = hasWS
	if reason != "" {
		return refuse(reason, detail)
	}
	if !hasWS {
		doc.Ok = true
		return doc, nil
	}
	doc.Patterns = patterns

	walkRoots, reason, detail := computeWalkRoots(patterns, lim.MaxDepth)
	if reason != "" {
		return refuse(reason, detail)
	}

	var snap *dirHandle
	if snapshotDir != "" {
		snap, err = openDirPath(snapshotDir)
		if err != nil {
			return doc, fmt.Errorf("open snapshot directory: %w", err)
		}
		defer snap.Close()
		if snap.hasNo("package.json") {
			if _, err := snap.createExclusive("package.json", rootRaw, 0o600); err != nil {
				return doc, fmt.Errorf("snapshot root package.json: %w", err)
			}
		}
	}

	w := &wsWalker{
		root:       root,
		snap:       snap,
		lim:        lim,
		seen:       map[string]bool{},
		candidates: []WorkspaceCandidate{},
	}
	for _, wr := range walkRoots {
		if err := w.walkPrefix(wr); err != nil {
			if w.refuseReason != "" {
				return refuse(w.refuseReason, w.refuseDetail)
			}
			return doc, err
		}
	}
	sort.Slice(w.candidates, func(i, j int) bool { return w.candidates[i].Path < w.candidates[j].Path })
	doc.Candidates = w.candidates
	doc.Ok = true
	return doc, nil
}

type wsWalker struct {
	root         *dirHandle
	snap         *dirHandle
	lim          WorkspaceLimits
	dirsWalked   int
	seen         map[string]bool
	candidates   []WorkspaceCandidate
	refuseReason string
	refuseDetail string
}

var errWSRefused = errors.New("workspace discovery refused")

func (w *wsWalker) fail(reason, format string, args ...any) error {
	w.refuseReason = reason
	w.refuseDetail = fmt.Sprintf(format, args...)
	return errWSRefused
}

func (w *wsWalker) walkPrefix(wr walkRoot) error {
	if wr.prefix == "" {
		return w.walkDir(w.root, "", 0, wr)
	}
	parts := strings.Split(wr.prefix, "/")
	if len(parts) > w.lim.MaxDepth {
		return w.fail(ReasonWorkspaceCap, "workspace prefix %q exceeded max_depth (%d > %d)", wr.prefix, len(parts), w.lim.MaxDepth)
	}
	current, err := dupHandle(w.root.fd())
	if err != nil {
		return err
	}
	defer func() {
		if current != nil {
			current.Close()
		}
	}()
	rel := ""
	for i, part := range parts {
		if rel == "" {
			rel = part
		} else {
			rel += "/" + part
		}
		info, err := current.lstat(part)
		if errors.Is(err, os.ErrNotExist) {
			return nil // prefix directory absent: 0 matches
		}
		if err != nil {
			return w.fail(ReasonWorkspaceUnreadable, "%s: %v", rel, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return w.fail(ReasonWorkspaceSymlink, "%s is a symbolic link on a workspace path", rel)
		}
		if !info.IsDir() {
			return w.fail(ReasonWorkspaceUnreadable, "%s is not a directory", rel)
		}
		w.dirsWalked++
		if w.dirsWalked > w.lim.MaxDirs {
			return w.fail(ReasonWorkspaceCap, "workspace discovery exceeded max_dirs (%d > %d) at %s", w.dirsWalked, w.lim.MaxDirs, rel)
		}
		next, err := current.openDirNoFollow(part)
		if err != nil {
			return w.fail(ReasonWorkspaceUnreadable, "%s: %v", rel, err)
		}
		current.Close()
		current = next
		_ = i
	}
	return w.walkDir(current, rel, len(parts), wr)
}

func (w *wsWalker) walkDir(dir *dirHandle, rel string, depth int, wr walkRoot) error {
	// Check for package.json at this directory (root "" is never a member candidate).
	if rel != "" && !w.seen[rel] {
		info, err := dir.lstat("package.json")
		switch {
		case errors.Is(err, os.ErrNotExist):
		case err != nil:
			return w.fail(ReasonWorkspaceUnreadable, "%s/package.json: %v", rel, err)
		case info.Mode()&os.ModeSymlink != 0:
			return w.fail(ReasonWorkspaceSymlink, "%s/package.json is a symbolic link", rel)
		case !info.Mode().IsRegular():
			return w.fail(ReasonWorkspaceUnreadable, "%s/package.json is not a regular file", rel)
		default:
			if len(w.candidates)+1 > w.lim.MaxMembers {
				return w.fail(ReasonWorkspaceCap, "workspace discovery exceeded max_members (%d > %d) at %s", len(w.candidates)+1, w.lim.MaxMembers, rel)
			}
			if info.Size() > w.lim.MaxManifestBytes {
				return w.fail(ReasonWorkspaceCap, "%s/package.json exceeded max_manifest_bytes (%d > %d)", rel, info.Size(), w.lim.MaxManifestBytes)
			}
			raw, _, rerr := dir.readRegular("package.json", w.lim.MaxManifestBytes)
			if rerr != nil {
				return w.fail(ReasonWorkspaceUnreadable, "%s/package.json: %v", rel, rerr)
			}
			if w.snap != nil {
				if err := w.writeSnapshot(rel, raw); err != nil {
					return err
				}
			}
			bins, _, _, _ := ExtractMemberBins(raw)
			w.seen[rel] = true
			w.candidates = append(w.candidates, WorkspaceCandidate{
				Path:     rel,
				Manifest: rel + "/package.json",
				SHA256:   digestOf(raw),
				Bins:     bins,
			})
		}
	}

	if depth >= wr.depthLimit && !wr.unbounded {
		return nil
	}

	names, err := dir.names()
	if err != nil {
		return w.fail(ReasonWorkspaceUnreadable, "read directory %q: %v", rel, err)
	}
	sort.Strings(names)
	for _, name := range names {
		if name == "node_modules" || name == ".git" || name == "package.json" || (depth == 0 && strings.HasPrefix(name, stagingPrefix)) {
			continue
		}
		childRel := name
		if rel != "" {
			childRel = rel + "/" + name
		}
		info, err := dir.lstat(name)
		if err != nil {
			return w.fail(ReasonWorkspaceUnreadable, "%s: %v", childRel, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			// A symlink to a directory (or a dangling/unstatable symlink) sits
			// where a candidate member could be: refuse, never skip.
			targetInfo, serr := os.Stat(dir.procPath(name))
			if serr != nil || targetInfo.IsDir() {
				return w.fail(ReasonWorkspaceSymlink, "%s is a symbolic link where a workspace member directory could be", childRel)
			}
			continue
		}
		if !info.IsDir() {
			continue
		}
		if depth+1 > wr.depthLimit {
			// Reached only when wr.unbounded is true: refuse rather than silently truncating.
			return w.fail(ReasonWorkspaceCap, "workspace discovery exceeded max_depth (%d > %d) at %s", depth+1, w.lim.MaxDepth, childRel)
		}
		w.dirsWalked++
		if w.dirsWalked > w.lim.MaxDirs {
			return w.fail(ReasonWorkspaceCap, "workspace discovery exceeded max_dirs (%d > %d) at %s", w.dirsWalked, w.lim.MaxDirs, childRel)
		}
		child, err := dir.openDirNoFollow(name)
		if err != nil {
			return w.fail(ReasonWorkspaceUnreadable, "%s: %v", childRel, err)
		}
		err = w.walkDir(child, childRel, depth+1, wr)
		child.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func (w *wsWalker) writeSnapshot(rel string, raw []byte) error {
	current, err := dupHandle(w.snap.fd())
	if err != nil {
		return err
	}
	defer func() {
		if current != nil {
			current.Close()
		}
	}()
	for _, part := range strings.Split(rel, "/") {
		next, err := current.openDirNoFollow(part)
		if errors.Is(err, os.ErrNotExist) {
			if err := current.mkdir(part, 0o700); err != nil {
				return fmt.Errorf("snapshot mkdir %s: %w", rel, err)
			}
			next, err = current.openDirNoFollow(part)
		}
		if err != nil {
			return fmt.Errorf("snapshot dir %s: %w", rel, err)
		}
		current.Close()
		current = next
	}
	if _, err := current.createExclusive("package.json", raw, 0o600); err != nil {
		return fmt.Errorf("snapshot write %s/package.json: %w", rel, err)
	}
	return nil
}
