//go:build linux

package projectlane

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"syscall"

	"github.com/superbiche/safe/internal/strictjson"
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

	return discoverWorkspacesFromRoot(root, rootRaw, snapshotDir, lim)
}

// ProjectHasWorkspaces inspects only projectDir/package.json (without walking
// any member directories) to report whether the project itself declares
// `workspaces` (a falsy value declares none: see ParseWorkspacePatterns). Used
// before ancestor inspection so a workspace root (W) keeps its conservative
// ancestor rule while a non-workspace project (N) takes the pinned standalone rule.
func ProjectHasWorkspaces(projectDir string, limits WorkspaceLimits) (WorkspaceDiscovery, error) {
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
	if patterns != nil {
		doc.Patterns = patterns
	}
	doc.Ok = true
	return doc, nil
}

// DiscoverWorkspaceAncestor inspects an ancestor directory's package.json to
// decide whether it declares workspaces and, if so, collects a bounded
// candidate snapshot into snapshotDir without following symlinks.
//
// When strict is false (used for a non-workspace project N pinned with
// --no-workspaces), shapes that npm's @npmcli/config loadLocalPrefix ignores
// (directory/special file, dangling symlink or symlink to non-regular
// target, EACCES/EPERM, non-JSON, non-object JSON, object without "workspaces",
// or JS-falsy workspaces: null/false/""/0) return ok=true, has_workspaces=false,
// and `skipped` names the shape: the gate refuses a shape of the entry that
// contradicts what its listing saw (see the Skipped constants).
// Shapes where npm might read workspaces or where safe cannot verify (symlink
// to a regular file, >16 MiB manifest, other read error, valid JSON object with
// "workspaces" that strictjson rejects such as BOM/duplicate keys, malformed
// truthy workspaces, or discovery failures/caps) return ok=false ("cannot tell").
//
// When strict is true (used for a workspace root W, which carries no pin),
// only a readable regular strict-JSON manifest with no workspaces, or a falsy
// value there (null/false/""/0), returns ok=true, has_workspaces=false; every unreadable or symlink or malformed
// shape returns ok=false naming the exact problem.
//
// An entry that is not there is "cannot tell" in both modes, never a shape npm
// ignores. The gate asks only about an ancestor whose package.json entry it has
// just listed (a project with no such ancestor never comes here), so an entry
// that is absent now changed under the check, and may be back when npm runs.
// Skipped, it let a workspace root be served, without a pin, under a root whose
// manifest was moved aside for the time of this read (ticket 2123, review round 1).
func DiscoverWorkspaceAncestor(ancestorDir, snapshotDir string, strict bool, limits WorkspaceLimits) (WorkspaceDiscovery, error) {
	lim := limits.effective()
	doc := WorkspaceDiscovery{
		SchemaVersion: WorkspaceSchema,
		Patterns:      []string{},
		Candidates:    []WorkspaceCandidate{},
	}
	skip := func(why string) (WorkspaceDiscovery, error) {
		doc.Ok = true
		doc.HasWorkspaces = false
		doc.Skipped = why
		return doc, nil
	}
	refuse := func(reason, detail string) (WorkspaceDiscovery, error) {
		doc.Ok = false
		doc.Reason = reason
		doc.Detail = detail
		return doc, nil
	}

	root, err := openDirPath(ancestorDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			return refuse(ReasonWorkspaceUnreadable, AncestorDirectoryVanished)
		}
		if !strict && errors.Is(err, os.ErrPermission) {
			return skip(SkippedDirectoryPermission)
		}
		return refuse(ReasonWorkspaceUnreadable, fmt.Sprintf("ancestor directory: %v", err))
	}
	defer root.Close()

	info, err := root.lstat("package.json")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			return refuse(ReasonWorkspaceUnreadable, AncestorManifestVanished)
		}
		if !strict && errors.Is(err, os.ErrPermission) {
			return skip(SkippedManifestPermission)
		}
		return refuse(ReasonWorkspaceUnreadable, fmt.Sprintf("ancestor package.json: %v", err))
	}
	if info.Mode()&os.ModeSymlink != 0 {
		targetInfo, serr := os.Stat(root.procPath("package.json"))
		if strict {
			if serr != nil && (errors.Is(serr, os.ErrNotExist) || errors.Is(serr, syscall.ENOTDIR) || errors.Is(serr, syscall.ELOOP)) {
				return refuse(ReasonWorkspaceSymlink, "ancestor package.json is a dangling symbolic link")
			}
			return refuse(ReasonWorkspaceSymlink, "ancestor package.json is a symbolic link")
		}
		if serr != nil {
			if errors.Is(serr, os.ErrNotExist) || errors.Is(serr, syscall.ENOTDIR) || errors.Is(serr, syscall.ELOOP) {
				return skip(SkippedDanglingSymlink)
			}
			if errors.Is(serr, os.ErrPermission) {
				return skip(SkippedSymlinkTargetPermission)
			}
			return refuse(ReasonWorkspaceUnreadable, fmt.Sprintf("ancestor package.json: %v", serr))
		}
		if !targetInfo.Mode().IsRegular() {
			return skip(SkippedSymlinkToNonRegular)
		}
		return refuse(ReasonWorkspaceSymlink, "ancestor package.json is a symbolic link to a regular file")
	}
	if !info.Mode().IsRegular() {
		if strict {
			if info.IsDir() {
				return refuse(ReasonWorkspaceUnreadable, "ancestor package.json is a directory")
			}
			return refuse(ReasonWorkspaceUnreadable, "ancestor package.json is not a regular file")
		}
		return skip(SkippedNotRegular)
	}
	if info.Size() > lim.MaxManifestBytes {
		return refuse(ReasonWorkspaceCap, fmt.Sprintf("ancestor package.json exceeded max_manifest_bytes (%d > %d)", info.Size(), lim.MaxManifestBytes))
	}
	rootRaw, _, err := root.readRegular("package.json", lim.MaxManifestBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			return refuse(ReasonWorkspaceUnreadable, AncestorManifestVanished)
		}
		if !strict && errors.Is(err, os.ErrPermission) {
			return skip(SkippedManifestPermission)
		}
		if strings.Contains(err.Error(), "is larger than") {
			return refuse(ReasonWorkspaceCap, fmt.Sprintf("ancestor package.json exceeded max_manifest_bytes (> %d)", lim.MaxManifestBytes))
		}
		return refuse(ReasonWorkspaceUnreadable, fmt.Sprintf("ancestor package.json: %v", err))
	}

	if strict {
		return discoverWorkspacesFromRoot(root, rootRaw, snapshotDir, lim)
	}

	// Non-strict (for N): match @npmcli/config loadLocalPrefix + json-parse-even-better-errors.
	// Strip optional leading UTF-8 BOM before checking whether standard JSON parses.
	// The values stay raw: only the syntax and the member names are asked here. Decoding them would
	// fail on a number no float64 holds (1e400), which JSON.parse reads as Infinity, and the ancestor
	// would pass for "not JSON", so for no workspace root at all (ticket 3598).
	bomStripped := bytes.TrimPrefix(rootRaw, []byte{0xEF, 0xBB, 0xBF})
	var parsed json.RawMessage
	if err := json.Unmarshal(bomStripped, &parsed); err != nil {
		if strings.Contains(err.Error(), "exceeded max depth") {
			return refuse(ReasonWorkspaceMalformed, fmt.Sprintf("ancestor package.json: %v", err))
		}
		return skip(SkippedNotJSON)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(parsed, &obj); err != nil || obj == nil {
		return skip(SkippedNotObject)
	}
	if _, hasKey := obj["workspaces"]; !hasKey {
		return skip(SkippedNoWorkspacesKey)
	}
	// "workspaces" key is present: never silently skip if strictjson disagrees with raw JSON
	// (e.g. BOM or duplicate keys) because npm's JSON.parse would succeed and read it.
	members, serr := strictjson.ParseObject(rootRaw)
	if serr != nil {
		return refuse(ReasonWorkspaceMalformed, fmt.Sprintf("ancestor package.json: %v", serr))
	}
	if verr := strictjson.RejectVariants(members, "workspaces"); verr != nil {
		return refuse(ReasonWorkspaceMalformed, fmt.Sprintf("ancestor package.json: %v", verr))
	}
	if falsyWorkspaces(members["workspaces"]) {
		return skip(SkippedFalsyWorkspaces)
	}
	return discoverWorkspacesFromRoot(root, rootRaw, snapshotDir, lim)
}

func discoverWorkspacesFromRoot(root *dirHandle, rootRaw []byte, snapshotDir string, lim WorkspaceLimits) (WorkspaceDiscovery, error) {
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
		var err error
		snap, err = openDirPath(snapshotDir)
		if err != nil {
			return doc, fmt.Errorf("open snapshot directory: %w", err)
		}
		defer snap.Close()
		if snap.hasNo("package.json") {
			if err := snap.createExclusiveScratch("package.json", rootRaw, 0o600); err != nil {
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
	if err := current.createExclusiveScratch("package.json", raw, 0o600); err != nil {
		return fmt.Errorf("snapshot write %s/package.json: %w", rel, err)
	}
	return nil
}
