package projectlane

import (
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/superbiche/safe/internal/strictjson"
)

// Workspace discovery caps: single source of truth, named in refusals and docs.
const (
	WorkspaceSchema           = 1
	WorkspaceMaxDirs          = 20000
	WorkspaceMaxDepth         = 16
	WorkspaceMaxMembers       = 512
	WorkspaceMaxManifestBytes = maxManifestBytes
)

// Workspace refusal reason codes.
const (
	ReasonWorkspaceMalformed  = "workspace_malformed"
	ReasonWorkspacePattern    = "workspace_pattern_unsafe"
	ReasonWorkspaceSymlink    = "workspace_symlink"
	ReasonWorkspaceCap        = "workspace_cap_exceeded"
	ReasonWorkspaceUnreadable = "workspace_unreadable"
)

// The details of an ancestor whose package.json the gate listed and that is gone
// when it is read (DiscoverWorkspaceAncestor). The gate matches these two strings
// to print a line that says so and names the way out, which is to retry.
const (
	AncestorManifestVanished  = "ancestor package.json vanished during the check"
	AncestorDirectoryVanished = "ancestor directory vanished during the check"
)

// Why the non-strict reading of an ancestor answered "declares no workspaces"
// (WorkspaceDiscovery.Skipped). The first six are shapes of the entry, as found at
// the read. One reading cannot tell a shape that stands from one that held only
// for the time of the read (a link whose target was moved aside and put back, a
// manifest made unreadable and readable again), so the gate holds each of them
// against what its own listing saw a moment before, and refuses when the two
// disagree (ticket 2123, review round 2: a member was served while the target of
// the root's linked manifest was away). The last four are readings of a regular
// manifest's content, which no listing can contradict.
const (
	SkippedDirectoryPermission     = "directory_permission"
	SkippedManifestPermission      = "manifest_permission"
	SkippedDanglingSymlink         = "dangling_symlink"
	SkippedSymlinkTargetPermission = "symlink_target_permission"
	SkippedSymlinkToNonRegular     = "symlink_to_non_regular"
	SkippedNotRegular              = "not_regular"
	SkippedNotJSON                 = "not_json"
	SkippedNotObject               = "not_object"
	SkippedNoWorkspacesKey         = "no_workspaces_key"
	SkippedFalsyWorkspaces         = "falsy_workspaces"
)

// WorkspaceLimits overrides the discovery caps (zero values use the constants).
type WorkspaceLimits struct {
	MaxDirs          int
	MaxDepth         int
	MaxMembers       int
	MaxManifestBytes int64
}

func (l WorkspaceLimits) effective() WorkspaceLimits {
	if l.MaxDirs <= 0 {
		l.MaxDirs = WorkspaceMaxDirs
	}
	if l.MaxDepth <= 0 {
		l.MaxDepth = WorkspaceMaxDepth
	}
	if l.MaxMembers <= 0 {
		l.MaxMembers = WorkspaceMaxMembers
	}
	if l.MaxManifestBytes <= 0 {
		l.MaxManifestBytes = WorkspaceMaxManifestBytes
	}
	return l
}

// WorkspaceCandidate is one in-project directory holding a regular package.json
// discovered beneath the workspace pattern prefixes.
type WorkspaceCandidate struct {
	Path     string   `json:"path"`
	Manifest string   `json:"manifest"`
	SHA256   string   `json:"sha256"`
	Bins     []string `json:"bins,omitempty"`
}

// WorkspaceDiscovery is the document `safe-core project-workspaces` prints.
type WorkspaceDiscovery struct {
	SchemaVersion int                  `json:"schema_version"`
	Ok            bool                 `json:"ok"`
	HasWorkspaces bool                 `json:"has_workspaces"`
	Patterns      []string             `json:"patterns"`
	Candidates    []WorkspaceCandidate `json:"candidates"`
	Reason        string               `json:"reason"`
	Detail        string               `json:"detail"`
	// Skipped says why DiscoverWorkspaceAncestor, in its non-strict mode, answered
	// "declares no workspaces" for an ancestor it did not read as a workspace manifest.
	Skipped string `json:"skipped,omitempty"`
}

// ValidWorkspaceRel reports whether rel is a clean, project-relative member
// path: a chain of '/'-separated segments, each made of ASCII letters, digits
// and '.', '_', '-', '@', '+', '~', none starting with '-', and none equal to
// ".", "..", "node_modules", ".git", or (at segment 0) starting with ".safe-bind-".
func ValidWorkspaceRel(rel string) bool {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.HasSuffix(rel, "/") {
		return false
	}
	for i, segment := range strings.Split(rel, "/") {
		if segment == "" || segment == "." || segment == ".." || segment == "node_modules" || segment == ".git" {
			return false
		}
		if segment[0] == '-' {
			return false
		}
		if i == 0 && strings.HasPrefix(segment, ".safe-bind-") {
			return false
		}
		for j := 0; j < len(segment); j++ {
			c := segment[j]
			isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
			isDigit := c >= '0' && c <= '9'
			isPunct := c == '.' || c == '_' || c == '-' || c == '@' || c == '+' || c == '~'
			if !isAlpha && !isDigit && !isPunct {
				return false
			}
		}
	}
	return true
}

// parsedWorkspacePattern holds one validated pattern and its walk scope.
type parsedWorkspacePattern struct {
	raw        string
	negated    bool
	prefix     string // static directory prefix to walk from ("" = project root)
	depthLimit int    // 0 means use WorkspaceLimits.MaxDepth
}

// ParseWorkspacePatterns extracts and validates the root manifest's `workspaces`
// field (array of strings or Yarn object form `{"packages":[...]}`).
// Returns (hasWorkspaces, patterns, reason, detail).
//
// An absent field and a JavaScript falsy value (null, false, "", 0) are the same
// answer, "declares no workspaces", for every manifest the lane reads: the
// project's own, an ancestor of a project, an ancestor of a workspace root
// (ticket 2135). Truthiness is the test npm applies to an ancestor (@npmcli/config
// loadLocalPrefix: `if (!pkg?.workspaces) continue`), whatever the project below
// it is, so a falsy ancestor selects no member and is never a reason to refuse.
// For the project's OWN manifest npm has no such test: npm 11 and 12 stop there
// with EWORKSPACESCONFIG (a TypeError for null) before they write anything. No
// member can come out of it, so the lane has nothing to refuse for and leaves
// the word to npm, as it always did for null. A truthy value of another shape
// (true, a number, a bare string) stays refused.
func ParseWorkspacePatterns(manifestRaw []byte) (bool, []string, string, string) {
	members, err := strictjson.ParseObject(manifestRaw)
	if err != nil {
		return false, nil, ReasonWorkspaceMalformed, fmt.Sprintf("root package.json: %v", err)
	}
	if err := strictjson.RejectVariants(members, "workspaces"); err != nil {
		return false, nil, ReasonWorkspaceMalformed, fmt.Sprintf("root package.json: %v", err)
	}
	raw, ok := members["workspaces"]
	if !ok || falsyWorkspaces(raw) {
		return false, nil, "", ""
	}
	var listRaw json.RawMessage
	trimmed := strings.TrimSpace(string(raw))
	switch {
	case strings.HasPrefix(trimmed, "["):
		listRaw = raw
	case strings.HasPrefix(trimmed, "{"):
		obj, err := strictjson.ParseObject(raw)
		if err != nil {
			return true, nil, ReasonWorkspaceMalformed, fmt.Sprintf("workspaces object: %v", err)
		}
		if err := strictjson.RejectVariants(obj, "packages"); err != nil {
			return true, nil, ReasonWorkspaceMalformed, fmt.Sprintf("workspaces object: %v", err)
		}
		pkgRaw, has := obj["packages"]
		if !has || strings.TrimSpace(string(pkgRaw)) == "null" {
			return true, []string{}, "", ""
		}
		listRaw = pkgRaw
	default:
		return true, nil, ReasonWorkspaceMalformed, "workspaces must be an array of pattern strings or an object with a packages array"
	}
	var patterns []string
	if err := json.Unmarshal(listRaw, &patterns); err != nil {
		return true, nil, ReasonWorkspaceMalformed, "workspaces patterns must be strings"
	}
	if patterns == nil {
		patterns = []string{}
	}
	for _, p := range patterns {
		if _, reason, detail := parseOneWorkspacePattern(p); reason != "" {
			return true, nil, reason, detail
		}
	}
	return true, patterns, "", ""
}

// falsyWorkspaces reports whether a `workspaces` value is falsy to JavaScript:
// null, false, "" or a number equal to zero, however it is spelled (-0, 0.0). A
// value that cannot be read, or a number no float64 holds, is not.
func falsyWorkspaces(raw json.RawMessage) bool {
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return false
	}
	switch v := value.(type) {
	case nil:
		return true
	case bool:
		return !v
	case string:
		return v == ""
	case float64:
		return v == 0
	default:
		return false
	}
}

func parseOneWorkspacePattern(raw string) (parsedWorkspacePattern, string, string) {
	if raw == "" || !isASCII(raw) {
		return parsedWorkspacePattern{}, ReasonWorkspacePattern, fmt.Sprintf("workspace pattern %q is empty or non-ASCII", raw)
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return parsedWorkspacePattern{}, ReasonWorkspacePattern, fmt.Sprintf("workspace pattern %q contains control characters", raw)
		}
	}
	s := raw
	negated := false
	for strings.HasPrefix(s, "!") {
		negated = !negated
		s = s[1:]
	}
	// npm normalises backslashes to slashes and treats a leading slash as root-relative.
	s = strings.ReplaceAll(s, "\\", "/")
	for strings.HasPrefix(s, "/") {
		s = s[1:]
	}
	for strings.HasPrefix(s, "./") {
		s = s[2:]
	}
	s = strings.TrimRight(s, "/")
	if s == "" || s == "." {
		return parsedWorkspacePattern{}, ReasonWorkspacePattern, fmt.Sprintf("workspace pattern %q selects the project root or is empty", raw)
	}
	segments := strings.Split(s, "/")
	hasGlobStar := false
	hasBrace := false
	firstGlob := len(segments)
	for i, seg := range segments {
		if seg == ".." {
			return parsedWorkspacePattern{}, ReasonWorkspacePattern, fmt.Sprintf("workspace pattern %q reaches outside the project root", raw)
		}
		if seg == "node_modules" {
			return parsedWorkspacePattern{}, ReasonWorkspacePattern, fmt.Sprintf("workspace pattern %q targets node_modules", raw)
		}
		if seg == ".git" || (i == 0 && strings.HasPrefix(seg, ".safe-bind-")) {
			return parsedWorkspacePattern{}, ReasonWorkspacePattern, fmt.Sprintf("workspace pattern %q targets reserved directory %q", raw, seg)
		}
		if seg == "**" || strings.Contains(seg, "**") {
			hasGlobStar = true
		}
		if strings.ContainsAny(seg, "{}()") {
			hasBrace = true
		}
		if firstGlob == len(segments) && isGlobSegment(seg) {
			firstGlob = i
		}
	}
	// Clean literal prefix segments (skipping empty or "." segments).
	var prefixParts []string
	for i := 0; i < firstGlob; i++ {
		if segments[i] == "" || segments[i] == "." {
			continue
		}
		prefixParts = append(prefixParts, segments[i])
	}
	prefix := strings.Join(prefixParts, "/")
	depthLimit := 0
	if !hasGlobStar && !hasBrace {
		nonEmpty := 0
		for _, seg := range segments {
			if seg != "" && seg != "." {
				nonEmpty++
			}
		}
		depthLimit = nonEmpty
	}
	return parsedWorkspacePattern{
		raw:        raw,
		negated:    negated,
		prefix:     prefix,
		depthLimit: depthLimit,
	}, "", ""
}

func isGlobSegment(seg string) bool {
	return strings.ContainsAny(seg, "*?[]{}()!+@")
}

// walkRoot is one (prefix, depthLimit) root to walk. When unbounded is true,
// encountering a subdirectory past depthLimit refuses with ReasonWorkspaceCap
// rather than silently stopping.
type walkRoot struct {
	prefix     string
	depthLimit int
	unbounded  bool
}

// computeWalkRoots returns a minimal set of non-overlapping static prefixes
// that is a strict superset of everything positive patterns can match.
func computeWalkRoots(patterns []string, maxDepth int) ([]walkRoot, string, string) {
	var parsed []parsedWorkspacePattern
	for _, p := range patterns {
		pp, reason, detail := parseOneWorkspacePattern(p)
		if reason != "" {
			return nil, reason, detail
		}
		if pp.negated {
			continue
		}
		if pp.depthLimit > maxDepth {
			return nil, ReasonWorkspaceCap, fmt.Sprintf("workspace pattern %q exceeds max_depth (%d > %d)", p, pp.depthLimit, maxDepth)
		}
		parsed = append(parsed, pp)
	}
	if len(parsed) == 0 {
		return nil, "", ""
	}
	type spec struct {
		limit     int
		unbounded bool
	}
	byPrefix := map[string]spec{}
	merge := func(cur spec, add spec) spec {
		if add.unbounded {
			cur.unbounded = true
			cur.limit = maxDepth
		} else if !cur.unbounded && add.limit > cur.limit {
			cur.limit = add.limit
		}
		return cur
	}
	for _, pp := range parsed {
		s := spec{limit: pp.depthLimit, unbounded: pp.depthLimit == 0}
		if s.unbounded {
			s.limit = maxDepth
		}
		byPrefix[pp.prefix] = merge(byPrefix[pp.prefix], s)
	}
	// If any pattern walks from root "", collapse everything into root.
	if rootSpec, hasRoot := byPrefix[""]; hasRoot {
		for _, s := range byPrefix {
			rootSpec = merge(rootSpec, s)
		}
		return []walkRoot{{prefix: "", depthLimit: rootSpec.limit, unbounded: rootSpec.unbounded}}, "", ""
	}
	prefixes := make([]string, 0, len(byPrefix))
	for p := range byPrefix {
		prefixes = append(prefixes, p)
	}
	sort.Strings(prefixes)
	var roots []walkRoot
	for _, p := range prefixes {
		s := byPrefix[p]
		merged := false
		for i := range roots {
			if strings.HasPrefix(p, roots[i].prefix+"/") {
				cur := merge(spec{limit: roots[i].depthLimit, unbounded: roots[i].unbounded}, s)
				roots[i].depthLimit, roots[i].unbounded = cur.limit, cur.unbounded
				merged = true
				break
			}
		}
		if !merged {
			roots = append(roots, walkRoot{prefix: p, depthLimit: s.limit, unbounded: s.unbounded})
		}
	}
	return roots, "", ""
}

// MemberBin is a declared bin file relative to a workspace member directory.
type MemberBin struct {
	Member string `json:"member"`
	Rel    string `json:"rel"`
}

// BadMemberBin is one member `bin` declaration that the lane refuses at
// admission instead of dropping silently.
type BadMemberBin struct {
	Entry  string // "bin" or "bin.<cmd>"
	Text   string
	Reason string
}

// ExtractMemberBins extracts the cleaned relative bin paths declared by a
// member manifest's `bin` field (string or object form). It never silently
// drops an entry it will not stub: any invalid `bin` shape or path is returned
// in badBins so admission refuses it, and `directories.bin` is flagged
// explicitly via hasDirectoriesBin even when `bin` is also declared.
func ExtractMemberBins(manifestRaw []byte) (bins []string, hasDirectoriesBin bool, badBins []BadMemberBin, err error) {
	members, err := strictjson.ParseObject(manifestRaw)
	if err != nil {
		return nil, false, nil, err
	}
	if err := strictjson.RejectVariants(members, "bin", "directories"); err != nil {
		return nil, false, nil, err
	}
	if dirRaw, ok := members["directories"]; ok && strings.TrimSpace(string(dirRaw)) != "null" {
		dirs, derr := strictjson.ParseObject(dirRaw)
		if derr == nil {
			if err := strictjson.RejectVariants(dirs, "bin"); err != nil {
				return nil, false, nil, err
			}
			if binDir, has := dirs["bin"]; has && strings.TrimSpace(string(binDir)) != "null" && strings.TrimSpace(string(binDir)) != `""` {
				hasDirectoriesBin = true
			}
		}
	}
	binRaw, ok := members["bin"]
	if !ok || strings.TrimSpace(string(binRaw)) == "null" {
		return nil, hasDirectoriesBin, nil, nil
	}
	seen := map[string]bool{}
	checkOne := func(entry, file string) {
		for _, r := range file {
			if r < 0x20 || r == 0x7f {
				badBins = append(badBins, BadMemberBin{Entry: entry, Text: file, Reason: "member bin path contains a control character; correct the manifest"})
				return
			}
		}
		norm := strings.ReplaceAll(file, "\\", "/")
		if strings.HasPrefix(norm, "/") {
			badBins = append(badBins, BadMemberBin{Entry: entry, Text: file, Reason: "member bin path is absolute (must be relative inside the member); correct the manifest"})
			return
		}
		for _, rawSeg := range strings.Split(norm, "/") {
			if rawSeg == ".." {
				badBins = append(badBins, BadMemberBin{Entry: entry, Text: file, Reason: "member bin path contains a .. segment; correct the manifest"})
				return
			}
		}
		cleaned := path.Clean(norm)
		if cleaned == "" || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
			badBins = append(badBins, BadMemberBin{Entry: entry, Text: file, Reason: "member bin path leaves or does not name a file inside the member; correct the manifest"})
			return
		}
		for _, seg := range strings.Split(cleaned, "/") {
			if seg == "node_modules" {
				badBins = append(badBins, BadMemberBin{Entry: entry, Text: file, Reason: "member bin path traverses node_modules; correct the manifest"})
				return
			}
		}
		if cleaned == "package.json" || strings.HasPrefix(cleaned, ".safe-bind-") {
			badBins = append(badBins, BadMemberBin{Entry: entry, Text: file, Reason: "member bin path names a reserved manifest or staging path; correct the manifest"})
			return
		}
		if !seen[cleaned] {
			seen[cleaned] = true
			bins = append(bins, cleaned)
		}
	}
	trimmed := strings.TrimSpace(string(binRaw))
	switch {
	case strings.HasPrefix(trimmed, `"`):
		var one string
		if err := json.Unmarshal(binRaw, &one); err != nil {
			badBins = append(badBins, BadMemberBin{Entry: "bin", Text: trimmed, Reason: "member bin is not a valid string; correct the manifest"})
			return nil, hasDirectoriesBin, badBins, nil
		}
		checkOne("bin", one)
	case strings.HasPrefix(trimmed, "{"):
		obj, perr := strictjson.ParseObject(binRaw)
		if perr != nil {
			badBins = append(badBins, BadMemberBin{Entry: "bin", Text: trimmed, Reason: "member bin object is malformed (" + perr.Error() + "); correct the manifest"})
			return nil, hasDirectoriesBin, badBins, nil
		}
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			var file string
			if err := json.Unmarshal(obj[k], &file); err != nil {
				badBins = append(badBins, BadMemberBin{Entry: "bin." + k, Text: strings.TrimSpace(string(obj[k])), Reason: "member bin entry is not a string; correct the manifest"})
				continue
			}
			checkOne("bin."+k, file)
		}
	default:
		badBins = append(badBins, BadMemberBin{Entry: "bin", Text: trimmed, Reason: "member bin must be a string or an object of strings; correct the manifest"})
	}
	sort.Strings(bins)
	return bins, hasDirectoriesBin, badBins, nil
}
