//go:build linux

package composer

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/linkpath"
	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/projectlane"
)

// A package can come from elsewhere than Packagist's releases: a branch, a
// repository of the project's own, a directory of the project. The lane judges
// none of them by a public record, since there is none. It says which they
// are, and asks only about what the command brings from a source that the
// project did not have.

var (
	archiveFile  = regexp.MustCompile(`(?i)\.(?:zip|tar|tgz|gz|bz2|xz|phar)\z`)
	sharedForges = []string{"github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "raw.githubusercontent.com", "codeload.github.com"}
)

// sourceOf is what the versions of one package have in common in their
// addresses: the repository that a forge's archive or a clone is of, and
// otherwise the host with the first part of the path, which is an account or a
// section of it.
func sourceOf(address string) string {
	home := privtrust.ComposerHome(address)
	if !archiveFile.MatchString(home) {
		return home
	}
	host, below, _ := strings.Cut(strings.TrimPrefix(home, "https://"), "/")
	parts, keep := strings.Split(below, "/"), 1
	if slices.Contains(sharedForges, host) {
		keep = 2
	}
	if parts[0] == "api" || len(parts) <= keep {
		return home
	}
	return "https://" + host + "/" + strings.Join(parts[:keep], "/")
}

// sameSource reports whether two entries are one package from one source, at
// any commit. A branch is a source of its own.
func (p pkg) sameSource(other pkg) bool {
	why, from := p.unattested(), sourceOf(p.address())
	return p.name == other.name && why == other.unattested() && from != "" && from == sourceOf(other.address()) &&
		(why != projectlane.UnattestedBranch || p.version == other.version)
}

// states are the lockfiles a plan is compared with, and the repositories that
// the project has committed.
type states struct {
	before, disk *lockfile
	declared     []repository
}

func (c *command) states(r *lane.Run) *states {
	if c.known != nil {
		return c.known
	}
	read := func(file string) *lockfile {
		if raw, err := lane.ReadFile(file); file != "" && err == nil {
			if lock, err := readLock(raw); err == nil {
				return lock
			}
		}
		return &lockfile{}
	}
	c.known = &states{before: read(r.Baseline().File), disk: read(r.Plan.Before)}
	if committed, err := lane.ReadCommitted(r.Gate.Host, r.Project, "composer.json"); err == nil && committed.Found {
		if doc, err := decodeLast(committed.Raw); err == nil {
			c.known.declared, _ = repositories(doc)
		}
	}
	return c.known
}

// established reports whether the project already takes an entry from where
// this plan does. An entry that the lockfile on disk has and the baseline does
// not came from an uncommitted change, not from this command's resolution: a
// forge serves the commits of any fork under the address of the repository.
func (s *states) established(p pkg) bool {
	before, had := s.before.find(p.name)
	if had && p.same(before) {
		return true
	}
	if disk, ok := s.disk.find(p.name); ok && p.same(disk) {
		return false
	}
	return had && p.sameSource(before) || p.unattested() == projectlane.UnattestedSource &&
		slices.ContainsFunc(s.declared, func(from repository) bool { return from.serves(p.address()) })
}

// --- repositories ---------------------------------------------------------------

// repository is one entry of "repositories" that the lane follows.
type repository struct {
	kind, url string
	// addresses are the ones an inline package names.
	addresses []string
}

func (from repository) serves(address string) bool {
	switch from.kind {
	case "path":
		return false
	case "package":
		return slices.Contains(from.addresses, address)
	case "composer":
		return privtrust.UnderComposerOrigin(address, strings.TrimSuffix(from.url, "/packages.json"))
	}
	home := privtrust.ComposerHome(from.url)
	return home != "" && home == privtrust.ComposerHome(address)
}

var gitKinds = []string{"vcs", "git", "github", "gitlab", "bitbucket", "git-bitbucket", "forgejo"}

// repositories reads the ones a document names besides Packagist, and says
// which of them the lane does not follow.
func repositories(doc object) (followed []repository, others []string) {
	other := func(what string) {
		if !slices.Contains(others, what) {
			others = append(others, what)
		}
	}
	one := func(value any) {
		raw, _ := value.(map[string]any)
		entry := object(raw)
		from := repository{kind: entry.text("type"), url: entry.text("url")}
		if entry["options"] != nil && from.kind != "path" {
			other("a " + from.kind + " repository with options of its own")
			return
		}
		switch {
		case raw == nil, from.kind == "" && len(entry) == 1 && (entry["packagist.org"] == false || entry["packagist"] == false):
			// Packagist is off, or a word that Composer refuses itself.
		case from.kind == "":
			other("a repository without a type")
		case from.kind == "composer" && packagistHome.MatchString(from.url):
		case from.kind == "composer" && strings.HasPrefix(from.url, "https://") && privtrust.ComposerHome(from.url) != "",
			slices.Contains(gitKinds, from.kind) && privtrust.ComposerHome(from.url) != "":
			followed = append(followed, from)
		case from.kind == "path":
			if _, ok := inProject(from.url); !ok {
				other("a path repository outside the project")
				return
			}
			followed = append(followed, from)
		case from.kind == "package":
			for _, item := range inlined(entry["package"]) {
				from.addresses = append(from.addresses, item.object("dist").text("url"), item.object("source").text("url"))
			}
			from.addresses = slices.DeleteFunc(from.addresses, func(address string) bool { return address == "" })
			followed = append(followed, from)
		case from.kind == "composer" || slices.Contains(gitKinds, from.kind):
			other("a " + from.kind + " repository without TLS or SSH")
		default:
			other("a repository of the type " + from.kind)
		}
	}
	switch list := doc["repositories"].(type) {
	case []any:
		for _, value := range list {
			one(value)
		}
	case map[string]any:
		for _, value := range list {
			one(value)
		}
	}
	slices.Sort(others)
	return followed, others
}

func inlined(value any) (all []object) {
	if one, ok := value.(map[string]any); ok {
		return []object{one}
	}
	list, _ := value.([]any)
	for _, item := range list {
		if one, ok := item.(map[string]any); ok {
			all = append(all, one)
		}
	}
	return all
}

var packagistHome = regexp.MustCompile(`\Ahttps://(?:repo\.)?packagist\.org/?\z`)

// --- directories of the project -------------------------------------------------

// inProject is the entry of the project's directory that a path goes through.
// ok is false for a path that leaves the project, or that has a wildcard there.
func inProject(address string) (first string, ok bool) {
	clean := path.Clean(address)
	first, _, _ = strings.Cut(clean, "/")
	return first, address != "" && filepath.IsLocal(clean) && clean != "." && first != "vendor" && !strings.ContainsAny(address, `\~$%`) &&
		!strings.ContainsAny(first, "*?[{")
}

var errOutsideProject = errors.New("leaves the project")

func withinDir(target, root string) bool {
	return strings.HasPrefix(target, strings.TrimSuffix(root, "/")+"/")
}

// followInside resolves target as the kernel does and returns its physical
// path when it stays strictly inside root. A missing path that leaves root
// through a link still returns errOutsideProject.
func followInside(root, target string) (string, error) {
	links := linkpath.New(nil)
	realRoot, err := links.Follow(root)
	if err != nil {
		return "", err
	}
	resolved, err := links.Follow(target)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	if !withinDir(resolved, realRoot) {
		return "", errOutsideProject
	}
	if err != nil {
		return "", err
	}
	return resolved, nil
}

// projectPath resolves rel below project as the kernel does and returns its
// physical path when it stays strictly inside project.
func projectPath(project, rel string) (string, error) {
	links := linkpath.New(nil)
	realRoot, err := links.Follow(project)
	if err != nil {
		return "", err
	}
	resolved, err := links.Follow(realRoot + "/" + path.Clean(rel))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	if !withinDir(resolved, realRoot) {
		return "", errOutsideProject
	}
	if err != nil {
		return "", err
	}
	return resolved, nil
}

// show has the copies of the project, and the staging directory, give Composer
// a directory of the project that path packages are in. from names what asks
// for it.
func (c *command) show(r *lane.Run, address string, from ...string) {
	first, ok := inProject(address)
	if !ok {
		return // what asks for it says so itself
	}
	info, err := os.Lstat(r.Project + "/" + first)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return // Composer says that it is missing
	case err != nil:
		r.Collect("a path repository that cannot be read ("+laneredact.Text(address)+")", from...)
		return
	case !info.IsDir():
		r.Collect("a path repository through a link ("+laneredact.Text(address)+")", from...)
		return
	}
	if !c.checkPathAddress(r, address, path.Clean(address), from...) {
		return
	}
	if !slices.Contains(c.links, first) {
		c.links = append(c.links, first)
	}
	for _, copied := range []string{c.projection, c.frozen} {
		// One that exists is this very link, or a file of the plan that no path
		// package is in.
		_ = os.Symlink(r.Project+"/"+first, copied+"/"+first)
	}
}

// checkPathAddress checks that a path repository address (literal or glob) and
// any manifest inside it stay strictly inside the project when links are
// followed as the kernel does.
func (c *command) checkPathAddress(r *lane.Run, address, clean string, from ...string) bool {
	fail := func(err error) bool {
		if errors.Is(err, errOutsideProject) {
			r.Collect("a path repository outside the project ("+laneredact.Text(address)+")", from...)
		} else {
			r.Collect("a path repository that cannot be read ("+laneredact.Text(address)+")", from...)
		}
		return false
	}
	checkDir := func(dir string) bool {
		if _, err := followInside(r.Project, dir+"/composer.json"); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fail(err)
		}
		return true
	}
	if !strings.ContainsAny(clean, "*?[{") {
		dir, err := projectPath(r.Project, clean)
		if errors.Is(err, fs.ErrNotExist) {
			return true
		}
		if err != nil {
			return fail(err)
		}
		return checkDir(dir)
	}
	parts := strings.Split(clean, "/")
	split := slices.IndexFunc(parts, func(seg string) bool { return strings.ContainsAny(seg, "*?[{") })
	prefixDir, err := projectPath(r.Project, strings.Join(parts[:split], "/"))
	if errors.Is(err, fs.ErrNotExist) {
		return true
	}
	if err != nil {
		return fail(err)
	}
	dirs := []string{prefixDir}
	for _, seg := range parts[split:] {
		var next []string
		for _, base := range dirs {
			matches, err := filepath.Glob(base + "/" + seg)
			if err != nil {
				return fail(err)
			}
			for _, match := range matches {
				resolved, err := followInside(r.Project, match)
				if errors.Is(err, fs.ErrNotExist) {
					continue
				}
				if err != nil {
					return fail(err)
				}
				next = append(next, resolved)
			}
		}
		dirs = next
	}
	for _, dir := range dirs {
		if info, err := os.Lstat(dir); err == nil && info.IsDir() {
			if !checkDir(dir) {
				return false
			}
		}
	}
	return true
}

// watch adds the manifests of the path packages of a plan to the files the
// command rests on. A path package whose directory or manifest leaves the
// project or cannot be read is a cause, never a silence.
func (c *command) watch(r *lane.Run, lock *lockfile) map[string]string {
	odd := map[string]string{}
	root, rootErr := linkpath.New(nil).Follow(r.Project)
	collect := func(p pkg, why string) {
		r.Collect(why, "composer.lock", "composer.json")
		odd[p.name] = why
	}
	for _, p := range lock.packages {
		if !p.local() || p.problem() != "" {
			continue
		}
		if rootErr != nil {
			collect(p, "a path repository that cannot be read ("+laneredact.Text(p.url)+")")
			continue
		}
		if _, err := projectPath(root, p.url); err != nil {
			if errors.Is(err, errOutsideProject) {
				collect(p, "a path repository outside the project ("+laneredact.Text(p.url)+")")
			} else {
				collect(p, "a path repository that cannot be read ("+laneredact.Text(p.url)+")")
			}
			continue
		}
		manifestPath, err := projectPath(root, path.Join(p.url, "composer.json"))
		if err != nil {
			if errors.Is(err, errOutsideProject) {
				collect(p, "a path repository whose composer.json leaves the project ("+laneredact.Text(p.url)+")")
			} else {
				collect(p, "a path repository whose composer.json cannot be read ("+laneredact.Text(p.url)+")")
			}
			continue
		}
		raw, err := lane.ReadFile(manifestPath)
		if err != nil {
			collect(p, "a path repository whose composer.json cannot be read ("+laneredact.Text(p.url)+")")
			continue
		}
		rel := strings.TrimPrefix(manifestPath, strings.TrimSuffix(root, "/")+"/")
		c.live[rel] = lane.Digest(raw)
	}
	return odd
}

// checkLocal holds an installed path package to its directory. A link is
// written for the staging directory, one level below the project: the check
// gives it the address it needs once the tree is in place.
func checkLocal(project, vendor string, p pkg) *projectlane.TreeProblem {
	wrong := func(kind, why string) *projectlane.TreeProblem {
		t := trouble(p, kind, why)
		return &t
	}
	realVendor, err := filepath.EvalSymlinks(vendor)
	if err != nil {
		return wrong(projectlane.TreeUnreadable, err.Error())
	}
	links := linkpath.New(map[string]string{project + "/vendor": realVendor})
	root, err := links.Follow(project)
	if err != nil {
		return wrong(projectlane.TreeUnreadable, err.Error())
	}
	wantDir, err := links.Follow(root + "/" + path.Clean(p.url))
	if err != nil {
		if !withinDir(wantDir, root) {
			return wrong(projectlane.TreePathOutside, "its directory leaves the project")
		}
		return wrong(projectlane.TreeWrongOrigin, "its directory in the project cannot be read ("+err.Error()+")")
	}
	if !withinDir(wantDir, root) {
		return wrong(projectlane.TreePathOutside, "its directory leaves the project")
	}
	if wantInfo, err := os.Lstat(wantDir); err != nil || !wantInfo.IsDir() {
		return wrong(projectlane.TreeWrongOrigin, "its directory in the project is not a directory")
	}
	at := vendor + "/" + p.name
	info, err := os.Lstat(at)
	if err != nil {
		return wrong(projectlane.TreeMissing, "")
	}
	if info.Mode()&os.ModeSymlink == 0 {
		if !info.IsDir() {
			return wrong(projectlane.TreeWrongOrigin, "it is not a directory")
		}
		if differs, err := copyOf(at, wantDir, root, links, p.path()); err != nil {
			return wrong(projectlane.TreeUnreadable, err.Error())
		} else if differs != "" {
			return wrong(projectlane.TreeWrongOrigin, differs)
		}
		return nil
	}
	target, err := os.Readlink(at)
	if err != nil {
		return wrong(projectlane.TreeUnreadable, err.Error())
	}
	if filepath.IsAbs(target) {
		resolved, err := links.Follow(target)
		if err != nil || !withinDir(resolved, root) || resolved != wantDir {
			return wrong(projectlane.TreeWrongOrigin, "it is a link to "+target+", not to its directory in the project")
		}
		return nil
	}
	shorter, ok := strings.CutPrefix(target, "../../../")
	if !ok {
		return wrong(projectlane.TreeWrongOrigin, "it is a link to "+target+", which the lane cannot place")
	}
	// Resolve where the rewritten link will lead once vendor/ is in place.
	resolved, err := links.Follow(root + "/vendor/" + path.Dir(p.name) + "/../../" + shorter)
	if err != nil || !withinDir(resolved, root) || resolved != wantDir {
		return wrong(projectlane.TreeWrongOrigin, "it is a link to "+target+", not to its directory in the project")
	}
	if err := errors.Join(os.Remove(at), os.Symlink("../../"+shorter, at)); err != nil {
		return wrong(projectlane.TreeUnreadable, err.Error())
	}
	return nil
}

// copyOf names the first file of a mirrored directory that its source does not
// have. Composer leaves out what the package excludes from its archives.
func copyOf(dir, source, root string, links *linkpath.Resolver, pkgPath string) (differs string, err error) {
	err = filepath.WalkDir(dir, func(at string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		rel := strings.TrimPrefix(at, dir+"/")
		if entry.Type()&os.ModeSymlink != 0 {
			have, haveErr := os.Readlink(at)
			if haveErr != nil {
				differs = rel + " cannot be read"
				return filepath.SkipAll
			}
			dest, destErr := links.Follow(root + "/" + pkgPath + "/" + rel)
			if (destErr != nil && !errors.Is(destErr, fs.ErrNotExist)) || !withinDir(dest, root) {
				differs = rel + " leaves the project"
				return filepath.SkipAll
			}
			parent, parentErr := followInside(root, filepath.Dir(source+"/"+rel))
			if parentErr != nil {
				differs = rel + " is not as in the project"
				return filepath.SkipAll
			}
			want, wantErr := os.Readlink(parent + "/" + filepath.Base(rel))
			if wantErr != nil || have != want {
				differs = rel + " is not as in the project"
				return filepath.SkipAll
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			differs = rel + " is not a regular file"
			return filepath.SkipAll
		}
		srcFile, srcErr := followInside(root, source+"/"+rel)
		if srcErr != nil {
			if errors.Is(srcErr, errOutsideProject) {
				differs = rel + " leaves the project"
			} else {
				differs = rel + " is not as in the project"
			}
			return filepath.SkipAll
		}
		have, haveErr := regularDigest(at)
		want, wantErr := regularDigest(srcFile)
		if haveErr != nil || wantErr != nil || have != want {
			differs = rel + " is not as in the project"
			return filepath.SkipAll
		}
		return nil
	})
	return differs, err
}

func regularDigest(path string) (string, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New(path + " is not a regular file")
	}
	return streamDigest(file)
}

// --- clones ---------------------------------------------------------------------

const gitLimit = 5 * time.Minute

// git runs git in a directory, in the environment of the lane's Composer, with
// nothing of the clone's own configuration that starts a program.
func (rt *runtime) git(ctx context.Context, dir string, args ...string) (out []byte, code int) {
	words := append([]string{"git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null"}, args...)
	cmd := &exec.Cmd{Path: rt.gitProgram(), Args: words, Dir: dir, Env: append(slices.Clone(rt.env), "GIT_OPTIONAL_LOCKS=0", "GIT_CEILING_DIRECTORIES="+filepath.Dir(dir))}
	return capture(ctx, cmd)
}

// checkClone holds a package that was cloned to its commit: git's own objects
// say what every file has to be.
func (c *command) checkClone(ctx context.Context, vendor string, p pkg) *projectlane.TreeProblem {
	wrong := func(kind, why string) *projectlane.TreeProblem {
		t := trouble(p, kind, why)
		return &t
	}
	dir, err := filepath.EvalSymlinks(vendor + "/" + p.name)
	if err != nil {
		return wrong(projectlane.TreeMissing, "")
	}
	if info, err := os.Lstat(dir + "/.git"); err != nil || !info.IsDir() {
		return wrong(projectlane.TreeWrongOrigin, "it is not the clone that composer.lock names")
	}
	head, code := c.rt.git(ctx, dir, "rev-parse", "--verify", "HEAD^{commit}")
	if code != 0 || strings.TrimSpace(string(head)) != p.cloneRef {
		return wrong(projectlane.TreeWrongOrigin, "its clone is not at the commit "+p.cloneRef)
	}
	changed, code := c.rt.git(ctx, dir, "status", "--porcelain", "--ignored", "--untracked-files=all")
	if code != 0 {
		return wrong(projectlane.TreeUnreadable, "git cannot compare the clone with its commit")
	}
	if len(changed) > 0 {
		first, _, _ := strings.Cut(string(changed), "\n")
		return wrong(projectlane.TreeWrongOrigin, "its clone is not as in its commit ("+strings.TrimSpace(first)+")")
	}
	return nil
}

// --- the project scan -------------------------------------------------------------

// ForScan gives the project scan a composer.lock without the packages whose
// names are sent to no public service: the ones of other repositories, the
// project's own directories and the ones registered as private.
func (c *command) ForScan(r *lane.Run, name string, raw []byte) (filtered []byte, hidden int) {
	if name != "composer.lock" {
		return raw, 0
	}
	view, stop := r.Private()
	doc, err := decodeObject(raw)
	if err != nil || stop != nil {
		return nil, 1
	}
	for _, section := range []string{"packages", "packages-dev"} {
		kept := []any{}
		for _, item := range doc.list(section) {
			entry, _ := item.(map[string]any)
			p, err := readPackage(entry)
			if err != nil || p.unattested() == projectlane.UnattestedSource || p.local() || registered(view, p.name) {
				hidden++
				continue
			}
			kept = append(kept, item)
		}
		if doc[section] != nil {
			doc[section] = kept
		}
	}
	if hidden == 0 {
		return raw, 0
	}
	if filtered, err = json.Marshal(doc); err != nil {
		return nil, hidden
	}
	return filtered, hidden
}

func registered(view *privtrust.View, name string) bool {
	return view != nil && view.Match(ecosystem, name).Lane != "none"
}
