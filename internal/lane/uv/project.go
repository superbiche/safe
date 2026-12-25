//go:build linux

package uv

import (
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/tomlread"
)

// manifest is a pyproject.toml.
type manifest struct{ tomlread.Table }

func readManifest(path string) (manifest, error) {
	raw, err := lane.ReadFile(path)
	if err != nil {
		return manifest{}, err
	}
	doc, err := tomlread.Parse(raw)
	return manifest{doc}, err
}

func (m manifest) uv() tomlread.Table { return m.Table.Table("tool", "uv") }

// sources are the entries of [tool.uv.sources], one table for each source of a
// name.
func (m manifest) sources() (names []string, entries []tomlread.Table) {
	table := m.uv().Table("sources")
	for _, name := range sortedKeys(table) {
		list := []any{table[name]}
		if several, ok := table[name].([]any); ok {
			list = several
		}
		for _, item := range list {
			if entry, ok := item.(tomlread.Table); ok {
				names, entries = append(names, name), append(entries, entry)
			}
		}
	}
	return names, entries
}

// locate names the directory uv starts in and the one that has the nearest
// pyproject.toml. Without one, uv itself says what is wrong.
func (c *command) locate(r *lane.Run) *lane.Stop {
	unread := lane.Refuse(host.Policy, "the project directory cannot be read", "retry from the project root")
	dir, err := syscall.Getwd()
	if r.Gate.Dir != "" || c.line.directory != "" {
		dir, err = filepath.EvalSymlinks(r.Gate.Path(c.line.directory))
	}
	if err == nil {
		dir, err = filepath.Abs(dir)
	}
	if err != nil {
		return unread
	}
	c.directory, c.start = dir, dir
	if c.line.project != "" {
		if c.start, err = filepath.EvalSymlinks(join(dir, c.line.project)); err != nil {
			return unread
		}
	}
	if strings.ContainsAny(c.start+dir, "\n") {
		return lane.Refuse(host.Policy, "the project's path contains a newline", "run the command from a directory whose path has no newline")
	}
	for at := c.start; ; at = filepath.Dir(at) {
		if lane.Exists(at + "/pyproject.toml") {
			r.Project = at
			return nil
		}
		if at == "/" {
			return &lane.Stop{Route: lane.HandOver}
		}
	}
}

// enclosingWorkspace is the workspace root above project when an ancestor
// pyproject.toml declares [tool.uv.workspace], or project itself.
func enclosingWorkspace(project string) string {
	if raw, err := lane.ReadFile(project + "/pyproject.toml"); err == nil {
		if doc, err := tomlread.Parse(raw); err == nil && doc.Table("tool", "uv", "workspace") != nil {
			return project
		}
	}
	for dir := filepath.Dir(project); ; dir = filepath.Dir(dir) {
		if raw, err := lane.ReadFile(dir + "/pyproject.toml"); err == nil {
			if doc, err := tomlread.Parse(raw); err == nil && doc.Table("tool", "uv", "workspace") != nil {
				return dir
			}
		}
		if dir == "/" {
			return project
		}
	}
}

// findRoot asks uv for the root of the workspace: which directories a
// workspace has is uv's rule. The command itself would say the same thing
// about a project uv cannot read.
func (c *command) findRoot(r *lane.Run) *lane.Stop {
	said, out, code := c.rt.start(c.start, nil, "workspace", "dir")
	if code != 0 {
		if strings.Contains(string(said), "marked as unmanaged") {
			return &lane.Stop{Route: lane.HandOver}
		}
		if stop := c.askVersion(r); stop != nil {
			return stop // an older uv has no such command
		}
		return failed(r, "uv cannot read the project", said, code, "fix the cause uv printed and retry")
	}
	root := strings.TrimRight(string(out), "\n")
	real, err := filepath.EvalSymlinks(root)
	if err != nil || !lane.Inside(r.Project, real) {
		return lane.Refuse(host.Policy, "uv names a workspace root that does not hold this project ("+laneredact.Text(root)+")", "run the command from the project's own directory, without links in its path")
	}
	r.Project = real
	return nil
}

// at is the place of a file in the projection: the project and what it names
// beside it stand there under the same absolute paths, so that a relative path
// between them says the same.
func (c *command) at(name string) string { return c.projection + name }

// rel is a path in the project from its root, and ok false for one outside.
func rel(root, name string) (string, bool) {
	if name == root {
		return "", true
	}
	return strings.CutPrefix(name, root+"/")
}

// aLink stands for the digest of an input that is a link or a special file.
const aLink = "link"

// take copies one input to the projection, and to the snapshot when it is the
// project's. Every later step reads the copies; publication compares the files
// once more with what was read here.
func (c *command) take(r *lane.Run, name string) *lane.Stop {
	if _, done := c.taken[name]; done {
		return nil
	}
	inside, own := rel(r.Project, name)
	if !own {
		inside = name
	}
	if !lane.Exists(name) {
		c.taken[name] = "absent"
		return nil
	}
	if !lane.Regular(name) {
		c.taken[name] = aLink
		return c.beyond(r, "a "+inside+" that is a link or a special file")
	}
	raw, err := lane.ReadFile(name)
	if err != nil {
		return lane.Broken("cannot snapshot "+inside, "verify the project files and retry")
	}
	c.taken[name] = lane.Digest(raw)
	copies := []string{c.at(name)}
	if own {
		copies = append(copies, c.snapshot+"/"+inside)
	}
	for _, to := range copies {
		if lane.WriteFile(to, raw) != nil {
			return lane.Broken("cannot snapshot "+inside, "fix temporary storage and retry")
		}
	}
	return nil
}

// copyProject takes the one copy every later step reads: the files at the
// root, the manifests of the workspace, and those of the projects beside it
// that the plan names by a path.
func (c *command) copyProject(r *lane.Run) *lane.Stop {
	for _, name := range []string{"pyproject.toml", "uv.lock", "uv.toml", ".python-version", ".python-versions"} {
		if stop := c.take(r, r.Project+"/"+name); stop != nil {
			return stop
		}
	}
	if request, file := pinned(c.start, r.Project); request != "" {
		if stop := c.take(r, file); stop != nil {
			return stop
		}
		if !pin.MatchString(request) {
			inside, _ := rel(r.Project, file)
			r.Collect("a "+path.Base(file)+" that names a program instead of a version, which uv would start", inside)
		}
	}
	said, out, code := c.rt.start(c.start, nil, "workspace", "list", "--paths")
	if code != 0 {
		return failed(r, "uv cannot read the workspace", said, code, "fix the cause uv printed and retry")
	}
	for member := range strings.Lines(string(out)) {
		member = strings.TrimRight(member, "\n")
		inside, own := rel(r.Project, member)
		if !own {
			return c.beyond(r, "a workspace member outside the project's root ("+member+")")
		}
		c.members = append(c.members, inside)
		if stop := c.take(r, path.Join(member, "pyproject.toml")); stop != nil {
			return stop
		}
	}
	now, _ := c.read(r, r.Project)
	same := reflect.DeepEqual(now.uv()["workspace"], c.headManifest(r, r.Project).uv()["workspace"])
	for _, member := range c.members {
		dir := path.Join(r.Project, member)
		m, _ := c.read(r, dir)
		there := c.commit(r, r.Project, "pyproject.toml").Found && (member == "" || same || c.hadLocked(r, pkg{name: normal(m.Table.Table("project").Text("name"))}))
		if stop := c.follow(r, dir, there); stop != nil {
			return stop
		}
	}
	c.hasLock = c.taken[r.Project+"/uv.lock"] != "absent"
	r.Plan.Lockfile, r.Plan.Manifest = c.at(r.Project+"/uv.lock"), c.at(r.Project+"/pyproject.toml")
	if c.hasLock {
		r.Plan.Before = c.snapshot + "/uv.lock"
	}
	if info, err := os.Lstat(r.Project + "/" + treeName); err == nil && !info.IsDir() && !r.Plan.LockOnly {
		return c.here(r, "a "+treeName+" that is a symbolic link or not a directory")
	}
	return nil
}

// follow copies the manifests of the projects that a manifest names by a path,
// and notes the sources the lane does not judge. there: the committed project
// came to this directory too.
func (c *command) follow(r *lane.Run, dir string, there bool) *lane.Stop {
	head := c.headManifest(r, dir)
	m, err := readManifest(c.at(dir + "/pyproject.toml"))
	if err != nil {
		return c.beyond(r, "a "+dir+"/pyproject.toml that safe cannot read ("+err.Error()+")")
	}
	names, entries := m.sources()
	for i, entry := range entries {
		before := there && (c.loose(r, dir) || head.hadSource(names[i], entry))
		switch {
		case entry["git"] != nil:
			c.collect("a package from git ("+names[i]+")", before)
		case entry["url"] != nil:
			c.collect("a package from an address of its own ("+names[i]+")", before)
		case entry["path"] != nil:
			target := path.Clean(join(dir, entry.Text("path")))
			info, err := os.Stat(target)
			switch {
			case err != nil:
				continue // uv says so
			case !info.IsDir():
				c.collect("a package from a file ("+names[i]+")", before)
				continue
			case !lane.Exists(target + "/pyproject.toml"):
				c.collect("a package of a directory without a pyproject.toml ("+names[i]+"), which only a build can read", before)
				continue
			}
			if _, known := c.taken[target+"/pyproject.toml"]; known {
				continue
			}
			if stop := c.take(r, target+"/pyproject.toml"); stop != nil {
				return stop
			}
			if stop := c.follow(r, target, before); stop != nil {
				return stop
			}
		}
	}
	return nil
}

// unchanged reports the first input that is no longer what was read. The
// transaction does so for the files of the project; these are the others.
func (c *command) unchanged(r *lane.Run) *lane.Stop {
	for _, name := range sortedKeys(c.taken) {
		if _, own := rel(r.Project, name); own {
			continue
		}
		found := "absent"
		if raw, err := lane.ReadFile(name); err == nil {
			found = lane.Digest(raw)
		} else if lane.Exists(name) {
			found = ""
		}
		if found != c.taken[name] {
			return lane.Refuse(host.Policy, laneredact.Text(name)+" changed while the command was judged; nothing was published", "retry")
		}
	}
	return nil
}

// manifests are the copied pyproject.toml of the project, from its root.
func (c *command) manifests(r *lane.Run) (names []string) {
	for name, digest := range c.taken {
		if inside, own := rel(r.Project, name); own && digest != "absent" && path.Base(name) == "pyproject.toml" {
			names = append(names, inside)
		}
	}
	slices.Sort(names)
	return names
}
