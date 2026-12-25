//go:build linux

package npm

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/superbiche/safe/internal/gate/npmgate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
)

// Which directories are workspaces is npm's decision, by its own
// @npmcli/map-workspaces. The lane gives it a copy: it lists the manifests the
// patterns can reach, without following a link, and a member npm names outside
// that list is a disagreement that stops the command.

// member is one workspace of the project.
type member struct {
	path, name string
	// digest is the manifest's, as it was copied; bins are the files its bin
	// links name.
	digest string
	bins   []string
}

// mapped is the answer of npm's module.
type mapped struct {
	Members []struct{ Name, Path string } `json:"members"`
	Rejects string                        `json:"error_code"`
}

var (
	errProbe        = errors.New("npm's @npmcli/map-workspaces probe failed or returned an unexpected shape")
	errDisagreement = errors.New("workspace discovery and @npmcli/map-workspaces disagreed")
)

// mapWorkspaces asks npm which of the copied manifests are workspaces.
func (rt *runtime) mapWorkspaces(copied string, found projectlane.WorkspaceDiscovery) (mapped, error) {
	raw, err := lane.ReadFile(copied + "/package.json")
	if err != nil {
		return mapped{}, errProbe
	}
	var answer mapped
	switch rt.probe(rt.scratch+"/neutral", "workspaces", map[string]any{"cwd": copied, "pkg": json.RawMessage(raw)}, &answer) {
	case 4:
		if answer.Rejects == "" {
			return mapped{}, errProbe
		}
		return answer, nil
	case 0:
	default:
		return mapped{}, errProbe
	}
	seen := map[string]bool{}
	for _, m := range answer.Members {
		if m.Name == "" || m.Path == "" || strings.HasPrefix(m.Path, "/") || strings.HasPrefix(m.Path, "../") {
			return mapped{}, errProbe
		}
		if seen[m.Path] || !slices.ContainsFunc(found.Candidates, func(c projectlane.WorkspaceCandidate) bool { return c.Path == m.Path }) {
			return mapped{}, errDisagreement
		}
		seen[m.Path] = true
	}
	return answer, nil
}

// workspaces finds the project's members and applies the selection of the
// command line to them.
func (c *command) workspaces(r *lane.Run) *lane.Stop {
	found, err := projectlane.DiscoverWorkspaces(r.Project, c.snapshot, projectlane.WorkspaceLimits{})
	if err != nil {
		return lane.Broken("workspace discovery failed ("+err.Error()+")", "rerun install.sh or repair package.json and retry")
	}
	if !found.Ok {
		stop := lane.Refuse(host.Policy, "workspace discovery ("+found.Reason+": "+found.Detail+") is not covered by the project lane", "correct the workspace configuration or symlinks in the project and retry")
		if found.Reason == projectlane.ReasonWorkspacePattern || found.Reason == projectlane.ReasonWorkspaceCap {
			return r.Standing(stop, nil)
		}
		// A link, or a file that cannot be read, need not be committed.
		return stop
	}
	if !found.HasWorkspaces {
		// To take none of them is to say what is so.
		if c.choice.any && (!c.choice.none || len(c.choice.named) > 0) {
			return r.Unsupported("a workspace selection on a project whose package.json declares no workspaces").As(lane.CommandForm)
		}
		return nil
	}
	if c.alone {
		return lane.Refuse(host.Policy, "package.json declared workspaces after the ancestor check (concurrent modification)", "retry the command")
	}
	c.rooted = true
	answer, err := c.rt.mapWorkspaces(c.snapshot, found)
	switch {
	case errors.Is(err, errDisagreement):
		return lane.Broken(err.Error()+" on the member set", "retry or report this workspace pattern")
	case err != nil:
		return lane.Broken(err.Error(), "rerun install.sh or run safe doctor, then retry")
	case answer.Rejects != "":
		return rejected(answer.Rejects)
	}
	for _, m := range answer.Members {
		if !projectlane.ValidWorkspaceRel(m.Path) {
			return r.Standing(r.Unsupported("workspace member path "+laneredact.Text(m.Path)+" (unsupported characters or leading -)").As(lane.ProjectShape), []string{m.Path + "/package.json"})
		}
	}
	if r.Verb == "update" && c.saves {
		return lane.Refuse(host.Policy, "npm update with --save/-S in a workspace rewrites manifests across all workspace members regardless of -w/--workspaces, which the lane cannot bound to a selection",
			"run npm update without --save to update only the lockfile, or edit the intended package.json ranges directly and run npm install").As(lane.CommandForm)
	}
	for _, m := range answer.Members {
		at := slices.IndexFunc(found.Candidates, func(c projectlane.WorkspaceCandidate) bool { return c.Path == m.Path })
		candidate := found.Candidates[at]
		c.members = append(c.members, member{m.Path, m.Name, candidate.SHA256, candidate.Bins})
		if !r.Plan.LockOnly && !realDirectory(r.Project+"/"+m.Path+"/node_modules") {
			return r.Unsupported(m.Path + "/node_modules is a symbolic link or not a directory")
		}
	}
	return c.choose(r)
}

// rejected says what npm found wrong with the project's workspaces.
func rejected(code string) *lane.Stop {
	what, todo := "workspace configuration rejected by npm ("+code, "fix package.json and workspace member manifests and retry"
	switch code {
	case "EDUPLICATEWORKSPACE":
		what, todo = what+": two or more workspace members share the same name", "give each workspace member a unique name in its package.json and retry"
	case "EWORKSPACESCONFIG":
		what, todo = what+": invalid workspaces field in package.json", "fix the workspaces field in package.json and retry"
	case "EJSONPARSE":
		what, todo = "workspace member manifest rejected by npm ("+code+": malformed JSON in a workspace member package.json", "repair the malformed workspace member package.json and retry"
	}
	return lane.Refuse(host.Policy, what+")", todo)
}

// realDirectory: absent, or a directory that is no link.
func realDirectory(path string) bool {
	info, err := os.Lstat(path)
	return os.IsNotExist(err) || err == nil && info.IsDir()
}

func (c *command) paths() (paths []string) {
	for _, m := range c.members {
		paths = append(paths, m.path)
	}
	return paths
}

// choose applies -w and --workspaces. selected are the workspaces the command
// is for; targets the places its packages go to, "" for the root package.
func (c *command) choose(r *lane.Run) *lane.Stop {
	refuse := func(what string) *lane.Stop { return r.Unsupported(what).As(lane.CommandForm) }
	switch {
	case len(c.choice.named) > 0 && (c.choice.all || c.choice.none):
		return refuse("combining -w/--workspace with --workspaces/--no-workspaces")
	case c.choice.none:
		c.targets = []string{""}
		return nil
	case c.choice.all:
		c.selected = c.paths()
	case len(c.choice.named) > 0:
		chosen := map[string]bool{}
		for _, value := range c.choice.named {
			matches, why := c.match(value)
			if why != "" {
				return refuse("workspace selection " + laneredact.Text(value) + " " + why)
			}
			for _, path := range matches {
				chosen[path] = true
			}
		}
		for _, path := range c.paths() {
			if chosen[path] {
				c.selected = append(c.selected, path)
			}
		}
	default:
		return nil
	}
	if c.choice.root == "with" {
		c.targets = []string{""}
	}
	c.targets = append(c.targets, c.selected...)
	return nil
}

// match reads one selection as npm's get-workspaces does: a member's name, its
// path, or the directory right above it. A form npm gives another meaning is
// refused.
func (c *command) match(value string) (paths []string, why string) {
	switch {
	case strings.ContainsAny(value, `*?[]{}()!\`):
		return nil, "(contains a glob or escape character that the lane does not evaluate as npm does)"
	case strings.HasPrefix(value, "/"):
		return nil, "(an absolute path; use the member name or a project-relative path)"
	case slices.Contains(strings.Split(value, "/"), ".."):
		return nil, "(contains a .. segment; use the member name or a clean relative path)"
	}
	path := value
	for strings.Contains(path, "//") {
		path = strings.ReplaceAll(path, "//", "/")
	}
	for strings.HasPrefix(path, "./") {
		path = path[2:]
	}
	path = strings.TrimRight(path, "/")
	for _, m := range c.members {
		below, ok := strings.CutPrefix(m.path, path+"/")
		if m.name == value || path != "" && (m.path == path || ok && !strings.Contains(below, "/")) {
			paths = append(paths, m.path)
		}
	}
	if paths == nil {
		return nil, "matches no workspace member"
	}
	return paths, ""
}

// --- the directories above the project -----------------------------------------

// npm reads the package.json of every directory above the project, up to the
// root of the filesystem: a workspace root there makes the project one of its
// members, and npm then works on that root, for that member. So does the lane.
// A project that declares no
// workspaces and is outside all of them is served with --no-workspaces on every
// npm of the lane: npm then never looks above its working directory, whatever
// appears there during the command.
//
// A workspace root cannot take that option, which switches its own workspaces
// off. For it the probe script reads the configuration once more in the
// process that becomes npm, and refuses when npm's prefix is not the working
// directory. What is left open is the time from there to npm's own reading.
//
// The pin rests on one fact: no npm of the lane installs onto a node_modules
// that is there. With that option, npm would leave packages in it that the
// lockfile does not name.

// ancestor is a directory above the project, and what a listing saw of its
// package.json, through a link when it is one.
type ancestor struct {
	dir                       string
	exists, regular, readable bool
}

func ancestors(project string) (found []ancestor) {
	for dir := project; dir != "/"; {
		dir = filepath.Dir(dir)
		path := filepath.Join(dir, "package.json")
		if !lane.Exists(path) {
			continue
		}
		info, err := os.Stat(path)
		found = append(found, ancestor{dir, err == nil, err == nil && info.Mode().IsRegular(), syscall.Access(path, 4) == nil})
	}
	return found
}

const breakageAbove = "rerun install.sh or run safe doctor, then retry"

func (c *command) above(r *lane.Run) *lane.Stop {
	root := false
	if lane.Regular(r.Project + "/package.json") {
		own, err := projectlane.ProjectHasWorkspaces(r.Project, projectlane.WorkspaceLimits{})
		root = err == nil && own.HasWorkspaces
	}
	if !root && c.settled() {
		c.alone = true
		return nil
	}
	outside, dir := "", ""
	for _, a := range ancestors(r.Project) {
		c.looked++
		declares, member, stop := c.memberOf(r, a, c.looked, root)
		switch {
		case stop != nil:
			return stop
		case member != "" && (c.entered || c.settled()):
			// The project declares workspaces itself, so nothing can keep the
			// lane's npm from working on the root above it.
			return r.Standing(lane.Refuse(host.Policy, "a project inside the workspace root "+laneredact.Text(a.dir), "run the command from "+laneredact.Text(a.dir)+" and select the workspace member with -w <member>"), nil, a.dir)
		case member != "":
			return c.enter(r, a.dir, member)
		}
		if declares && outside == "" {
			outside, dir = laneredact.Text(a.dir), a.dir
		}
	}
	if root && outside != "" {
		return r.Standing(lane.Refuse(host.Policy, "a workspace root under the workspace root "+outside+", outside its members (the lane serves a workspace root only when no directory above it declares workspaces)",
			"commit both manifests, move this workspace outside "+outside+", or remove workspaces from "+outside+"/package.json, then retry"), nil, dir)
	}
	c.alone = !root
	return nil
}

// settled: the command names its directory, or takes no workspaces. npm then
// looks at nothing above.
func (c *command) settled() bool {
	return c.prefixed || slices.Contains(c.words, "--no-workspaces") || slices.Contains(c.words, "--workspaces=false")
}

// enter goes to the workspace root above the member the command was typed in,
// and selects that member, unless the command makes a choice of its own.
func (c *command) enter(r *lane.Run, root, member string) *lane.Stop {
	seen := npmgate.Parse(c.words).Seen
	if !seen["workspace"] && !seen["workspaces"] {
		c.words = slices.Insert(slices.Clone(c.words), 1, "-w", member)
	}
	c.entered = true
	if stop := r.Move(root); stop != nil {
		return stop
	}
	if stop := environment(r); stop != nil {
		return stop
	}
	return c.above(r)
}

// memberOf reports whether an ancestor declares workspaces, and which of them
// the project is. It stops the command when that cannot be told. root: the
// project declares workspaces itself. It cannot be pinned, so for it every
// ancestor must be readable.
func (c *command) memberOf(r *lane.Run, a ancestor, i int, root bool) (declares bool, member string, stop *lane.Stop) {
	dir, copied := laneredact.Text(a.dir), filepath.Join(r.Scratch, "ancestor-"+string(rune('a'+i%26))+strings.Repeat("a", i/26))
	if err := os.Mkdir(copied, 0o700); err != nil {
		return false, "", lane.Broken("cannot prepare ancestor workspace check for "+dir, "fix temporary storage and retry")
	}
	unchecked := lane.Broken("cannot check ancestor workspace root "+dir, breakageAbove)
	found, err := projectlane.DiscoverWorkspaceAncestor(a.dir, copied, root, projectlane.WorkspaceLimits{})
	if err != nil {
		return false, "", unchecked
	}
	if why := a.changed(found); why != "" {
		return false, "", lane.Refuse(host.Policy, "ancestor manifest "+dir+"/package.json changed between the lane's listing and its reading ("+why+"), so the lane cannot tell whether "+dir+" is a workspace root",
			"retry the command once nothing is moving or rewriting "+dir+" or its package.json")
	}
	if found.Ok && found.Skipped == projectlane.SkippedDirectoryPermission && a.readable {
		// npm reads the manifest by its path all the same.
		return false, "", lane.Refuse(host.Policy, "the lane cannot open ancestor directory "+dir+", whose package.json is readable by its path, so the lane cannot tell whether "+dir+" is a workspace root",
			"give this user read access to "+dir+", move the project outside "+dir+", or put this project on the one-shot route (safe run one-shot-project add)")
	}
	if !found.Ok {
		return false, "", unreadableAbove(dir, found, root)
	}
	if !found.HasWorkspaces {
		return false, "", nil
	}
	answer, err := c.rt.mapWorkspaces(copied, found)
	switch {
	case errors.Is(err, errDisagreement):
		return false, "", lane.Broken("cannot check ancestor workspace root "+dir+" ("+err.Error()+")", "retry or report this workspace pattern")
	case err != nil:
		return false, "", unchecked
	case answer.Rejects != "":
		return false, "", lane.Refuse(host.Policy, "ancestor workspace root "+dir+" was rejected by npm ("+answer.Rejects+"), so the lane cannot tell whether this project is a member",
			"fix the workspace configuration or member manifests under "+dir+", or move the project outside "+dir)
	}
	rel, _ := filepath.Rel(a.dir, r.Project)
	for _, m := range answer.Members {
		if m.Path == rel {
			return true, rel, nil
		}
	}
	return true, "", nil
}

// changed compares the two looks at one manifest. A shape that npm ignores
// and that the first look contradicts was there only for the time of the
// reading: npm may find the other one.
func (a ancestor) changed(found projectlane.WorkspaceDiscovery) string {
	switch {
	case !found.Ok && found.Detail == projectlane.AncestorManifestVanished:
		return "it was there, then gone"
	case !found.Ok && found.Detail == projectlane.AncestorDirectoryVanished:
		return "its directory was there, then gone or replaced"
	case !found.Ok || found.HasWorkspaces:
		return ""
	}
	switch found.Skipped {
	case projectlane.SkippedDanglingSymlink, projectlane.SkippedSymlinkTargetPermission:
		if a.exists {
			return "its link's target was there, then not"
		}
	case projectlane.SkippedSymlinkToNonRegular, projectlane.SkippedNotRegular:
		if a.regular {
			return "it was a regular file, then not"
		}
	case projectlane.SkippedManifestPermission:
		if a.readable {
			return "it was readable, then not"
		}
	}
	return ""
}

// unreadableAbove is the refusal of a manifest above the project that leaves
// the question open.
func unreadableAbove(dir string, found projectlane.WorkspaceDiscovery, root bool) *lane.Stop {
	manifest, detail := dir+"/package.json", laneredact.Text(found.Detail)
	why := "(" + found.Reason + ": " + detail + ")"
	if root {
		const unverified = ", so the lane cannot verify this workspace root has no workspace ancestor"
		away := ", or move this workspace outside " + dir
		switch {
		case found.Detail == "ancestor package.json is a dangling symbolic link":
			return lane.Refuse(host.Policy, "ancestor manifest "+manifest+" is a dangling symbolic link"+unverified, "remove or repair "+manifest+away)
		case found.Detail == "ancestor package.json is a symbolic link":
			return lane.Refuse(host.Policy, "ancestor manifest "+manifest+" is a symbolic link"+unverified, "replace "+manifest+" with a regular file (or remove it)"+away)
		case found.Detail == "ancestor package.json is a directory", found.Detail == "ancestor package.json is not a regular file":
			return lane.Refuse(host.Policy, "ancestor manifest "+manifest+" is not a regular file ("+detail+")"+unverified, "remove or replace "+manifest+away)
		case found.Reason == projectlane.ReasonWorkspaceCap:
			return lane.Refuse(host.Policy, "cannot tell whether this workspace root is a member of "+dir+" "+why, "narrow or remove workspaces in "+manifest+away)
		case found.Reason == projectlane.ReasonWorkspaceMalformed && strings.HasPrefix(found.Detail, "root package.json:"):
			return lane.Refuse(host.Policy, "ancestor manifest "+manifest+" cannot be parsed ("+detail+")"+unverified, "fix or remove "+manifest+away)
		case found.Reason == projectlane.ReasonWorkspaceUnreadable && strings.HasPrefix(found.Detail, "ancestor package.json:"):
			return lane.Refuse(host.Policy, "ancestor manifest "+manifest+" cannot be read ("+detail+")"+unverified, "fix permissions on "+manifest+away)
		}
		return lane.Refuse(host.Policy, "cannot tell whether this workspace root is a member of "+dir+" "+why, "fix "+manifest+" or the workspace tree under "+dir+away)
	}
	const oneShot = ", or put this project on the one-shot route (safe run one-shot-project add)"
	away := ", move the project outside " + dir
	unknown := "cannot tell whether this project is a workspace member of " + dir + " " + why
	switch {
	case found.Detail == "ancestor package.json is a symbolic link to a regular file":
		return lane.Refuse(host.Policy, "ancestor manifest "+manifest+" is a symbolic link, so the lane cannot tell whether "+dir+" is a workspace root", "replace "+manifest+" with a regular file"+away+oneShot)
	case found.Reason == projectlane.ReasonWorkspaceCap:
		return lane.Refuse(host.Policy, unknown, "narrow or remove workspaces in "+manifest+away+oneShot)
	case found.Reason == projectlane.ReasonWorkspaceMalformed:
		return lane.Refuse(host.Policy, unknown, "fix "+manifest+", or move the project outside "+dir)
	}
	return lane.Refuse(host.Policy, unknown, "fix "+manifest+" or the workspace tree under "+dir+away+oneShot)
}

// --- manifests npm rewrote ------------------------------------------------------

// rewritten sorts the manifests into those the plan changed, which are
// published, and the others. A workspace the command did not name must come
// out as it went in.
func (c *command) rewritten(r *lane.Run) *lane.Stop {
	if !c.rooted {
		c.changed = []string{"package.json"}
		return nil
	}
	rootMay, may := false, map[string]bool{}
	if r.Verb == "install" && len(c.specs) > 0 {
		named := len(c.choice.named) > 0 || c.choice.all
		rootMay = !named || c.choice.root == "with"
		for _, path := range c.selected {
			may[path] = true
		}
	}
	for _, path := range append([]string{""}, c.paths()...) {
		rel := filepath.Join(path, "package.json")
		if sameContent(c.snapshot+"/"+rel, c.projection+"/"+rel) {
			c.kept = append(c.kept, rel)
			continue
		}
		if path == "" && rootMay || may[path] {
			c.changed = append(c.changed, rel)
			continue
		}
		if path == "" {
			rel = "root package.json"
		}
		if r.Verb == "update" {
			return lane.Refuse(host.Policy, "npm update with save enabled rewrote "+rel+" (in a workspace npm update --save rewrites manifests across the whole workspace regardless of selection)",
				"run npm update without --save to update only the lockfile, or edit the intended package.json ranges directly and run npm install; nothing was written")
		}
		return lane.Refuse(host.Policy, "the projection modified "+rel+" outside what this workspace selection may change", "retry with the intended workspace selection; nothing was written")
	}
	return nil
}

func sameContent(a, b string) bool {
	first, err := lane.ReadFile(a)
	if err != nil {
		return false
	}
	second, err := lane.ReadFile(b)
	return err == nil && string(first) == string(second)
}

// droppedMembers are the directories that a lockfile links as workspaces and
// that are none any more.
func droppedMembers(lockfile string, now []string) (dropped []string) {
	raw, err := lane.ReadFile(lockfile)
	if err != nil {
		return nil
	}
	var doc struct {
		Packages map[string]json.RawMessage `json:"packages"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return nil
	}
	for key, entry := range doc.Packages {
		name, ok := strings.CutPrefix(key, "node_modules/")
		if parts := strings.Split(name, "/"); !ok || len(parts) > 2 || len(parts) == 2 && !strings.HasPrefix(name, "@") {
			continue
		}
		var link struct {
			Link     bool   `json:"link"`
			Resolved string `json:"resolved"`
		}
		if json.Unmarshal(entry, &link) != nil || !link.Link || !projectlane.ValidWorkspaceRel(link.Resolved) {
			continue
		}
		target := strings.TrimSpace(string(doc.Packages[link.Resolved]))
		if strings.HasPrefix(target, "{") && !slices.Contains(now, link.Resolved) && !slices.Contains(dropped, link.Resolved) {
			dropped = append(dropped, link.Resolved)
		}
	}
	slices.Sort(dropped)
	return dropped
}
