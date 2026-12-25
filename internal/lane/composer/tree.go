//go:build linux

package composer

import (
	"archive/tar"
	"archive/zip"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
)

// A composer.lock names no digest, so the installed tree is held to the plan
// in three steps:
//
//   - vendor/composer/installed.json says exactly the packages of the plan,
//     each with its version, address and commit;
//   - vendor/ has those packages and nothing else, and each has exactly the
//     files of the archive that Composer fetched into safe's own cache for
//     that address;
//   - the content of an archive is recorded on this machine the first time it
//     is installed, and is the same every time after.
//
// A package that was cloned is held to its commit, which git itself can show
// (sources.go). One that the project patches is held to its archive first, and
// what the patches make of it is recorded like an archive (patches.go).
//
// What stays unproved: that the archive the forge served the first time holds
// that commit. It rests on TLS and on the forge. A commit's own digest cannot
// show it, since an archive may leave out files of its commit.

// assumptions say what the check takes as given.
var assumptions = []string{
	"install_command_trusted: the install command is the operator's Composer with plugins and scripts off; it runs with the installing user's filesystem access and its writes are not confined",
	"archive_rests_on_the_forge: composer.lock names a commit and no digest; the first archive of a commit is taken as the forge serves it over TLS, and later ones must have the same content",
	"own_directories_are_the_projects: a path package is a directory of the project, and is not compared with anything but itself",
	"generated_files_rest_on_composer: the autoloader and the proxies in vendor/bin are what Composer writes, and are not compared with anything",
}

// limits are what a passing check does not attest.
var limits = []string{
	"the content of each package is that of the archive the forge served; that the archive holds the commit is not proved",
	"a clone is held to its commit by git's objects, a path package to its directory in the project, and a patched package to its archive before the patches",
	"the files Composer generates (the autoloader, vendor/bin) are not compared",
}

const installedFile = "vendor/composer/installed.json"

// treeCheck compares what was installed with the plan.
func (c *command) treeCheck(r *lane.Run) func(context.Context, map[string]string) (projectlane.TreeReport, error) {
	store := archiveStore{r.Storage.Dir("composer-archives")}
	return func(ctx context.Context, trees map[string]string) (projectlane.TreeReport, error) {
		report := projectlane.TreeReport{Limits: limits}
		vendor, ok := trees[""]
		wanted, absent := c.selected()
		report.Absent = absent
		if !ok {
			return report, errors.New("Composer installed no vendor directory")
		}
		cloned := map[string]bool{}
		report.Problems = append(c.inventory(vendor, wanted, cloned), strays(vendor, wanted)...)
		if len(report.Problems) > 0 {
			return report, nil
		}
		contents := make([][]kept, len(wanted))
		found := make([]*projectlane.TreeProblem, len(wanted))
		var readers sync.WaitGroup
		turn := make(chan struct{}, 8)
		for i, p := range wanted {
			if p.kind == "metapackage" {
				continue
			}
			if p.local() {
				found[i] = checkLocal(r.Project, vendor, p)
				continue
			}
			readers.Go(func() {
				turn <- struct{}{}
				defer func() { <-turn }()
				if ctx.Err() == nil {
					contents[i], found[i] = c.hold(ctx, vendor, p, cloned[p.name], store, r.Scratch)
				}
			})
		}
		readers.Wait()
		if ctx.Err() != nil {
			return report, ctx.Err()
		}
		for i, p := range wanted {
			report.Checked++
			if found[i] != nil {
				report.Problems = append(report.Problems, *found[i])
			}
			if p.kind != "metapackage" {
				report.Present = append(report.Present, projectlane.TreePresent{Name: p.name, Version: p.version, Path: p.path()})
			}
		}
		if len(report.Problems) > 0 {
			return report, nil
		}
		for i, p := range wanted {
			for _, one := range contents[i] {
				if err := store.keep(one.of, one.digest); err != nil {
					return report, fmt.Errorf("the content of %s cannot be recorded: %w", p.spec(), err)
				}
			}
			if all := c.patches[p.name]; len(all) > 0 {
				names := make([]string, len(all))
				for i, one := range all {
					names[i] = one.rel
				}
				r.Say("%s", laneredact.Text("patched "+p.spec()+", once its files were compared with its source, with "+strings.Join(names, ", ")))
			}
		}
		return report, nil
	}
}

// selected are the packages this command installs, and how many it leaves out.
func (c *command) selected() (wanted []pkg, absent int) {
	for _, p := range c.plan.packages {
		if p.dev && c.line.noDev {
			absent++
			continue
		}
		wanted = append(wanted, p)
	}
	return wanted, absent
}

func trouble(p pkg, problem, detail string) projectlane.TreeProblem {
	return projectlane.TreeProblem{Path: p.path(), Problem: problem, Name: p.name, Version: p.version, Detail: detail}
}

// inventory holds Composer's own record of the tree to the plan.
// cloned gets the names of the packages it says were cloned.
func (c *command) inventory(vendor string, wanted []pkg, cloned map[string]bool) (problems []projectlane.TreeProblem) {
	unreadable := func(why string) []projectlane.TreeProblem {
		return []projectlane.TreeProblem{{Path: installedFile, Problem: projectlane.TreeUnreadable, Detail: why}}
	}
	raw, err := lane.ReadFile(vendor + "/composer/installed.json")
	if err != nil {
		return unreadable("Composer wrote no record of what it installed")
	}
	doc, err := decodeObject(raw)
	if err != nil {
		return unreadable("it is not one JSON document")
	}
	if doc["dev"] != !c.line.noDev {
		return unreadable("it was not installed with the development packages the command asked for")
	}
	installed := map[string]object{}
	for _, item := range doc.list("packages") {
		entry, _ := item.(map[string]any)
		installed[strings.ToLower(object(entry).text("name"))] = entry
	}
	for _, p := range wanted {
		entry, ok := installed[p.name]
		delete(installed, p.name)
		dist, source := entry.object("dist"), entry.object("source")
		cloned[p.name] = entry.text("installation-source") == "source"
		switch {
		case !ok:
			problems = append(problems, trouble(p, projectlane.TreeMissing, ""))
		case entry.text("version") != p.version:
			problem := trouble(p, projectlane.TreeWrongVersion, "")
			problem.FoundName, problem.FoundVersion = p.name, entry.text("version")
			problems = append(problems, problem)
		case p.kind == "metapackage":
		case cloned[p.name] && (p.url != "" || p.clone == "" || !commit.MatchString(p.cloneRef) || source.text("url") != p.clone || source.text("reference") != p.cloneRef),
			!cloned[p.name] && (p.url == "" || dist.text("url") != p.url || dist.text("reference") != p.reference || entry.text("installation-source") != "dist"):
			problems = append(problems, trouble(p, projectlane.TreeWrongOrigin, "Composer records another source for it"))
		case path.Join("composer", entry.text("install-path")) != p.name:
			problems = append(problems, trouble(p, projectlane.TreePathOutside, "Composer installed it at "+entry.text("install-path")))
		}
	}
	for name, entry := range installed {
		problems = append(problems, projectlane.TreeProblem{Path: "vendor/" + name, Problem: projectlane.TreeNotInLockfile, FoundName: name, FoundVersion: entry.text("version")})
	}
	return problems
}

// generated are the files Composer writes in vendor/composer.
var generated = regexp.MustCompile(`\A(?:autoload_[a-z0-9_]+\.php|installed\.(?:json|php)|InstalledVersions\.php|ClassLoader\.php|LICENSE|platform_check\.php|include_paths\.php)\z`)

// strays finds what no package of the plan and no Composer put in vendor.
func strays(vendor string, wanted []pkg) (problems []projectlane.TreeProblem) {
	owners, bins := map[string]bool{"bin": true, "composer": true}, map[string]bool{}
	names, locals := map[string]bool{}, map[string]bool{}
	for _, p := range wanted {
		if p.kind == "metapackage" {
			continue
		}
		owner, _, _ := strings.Cut(p.name, "/")
		owners[owner], names[p.name], locals[p.name] = true, true, p.local()
		for _, bin := range p.bins {
			bins[path.Base(bin)] = true
		}
	}
	stray := func(rel, why string) {
		problems = append(problems, projectlane.TreeProblem{Path: "vendor/" + rel, Problem: projectlane.TreeNotInLockfile, Detail: why})
	}
	entries, err := os.ReadDir(vendor)
	if err != nil {
		return []projectlane.TreeProblem{{Path: "vendor", Problem: projectlane.TreeUnreadable, Detail: err.Error()}}
	}
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() {
			if name != "autoload.php" || !entry.Type().IsRegular() {
				stray(name, "no package of the plan has it")
			}
			continue
		}
		if !owners[name] {
			stray(name, "no package of the plan has it")
			continue
		}
		below, err := os.ReadDir(vendor + "/" + name)
		if err != nil {
			problems = append(problems, projectlane.TreeProblem{Path: "vendor/" + name, Problem: projectlane.TreeUnreadable, Detail: err.Error()})
		}
		for _, entry := range below {
			inner := name + "/" + entry.Name()
			switch {
			case names[inner] && (entry.IsDir() || locals[inner] && entry.Type()&os.ModeSymlink != 0):
			case name == "composer" && entry.Type().IsRegular() && generated.MatchString(entry.Name()):
			case name == "bin" && !entry.IsDir() && bins[strings.TrimSuffix(entry.Name(), ".bat")]:
			default:
				stray(inner, "no package of the plan has it")
			}
		}
	}
	return problems
}

// --- the archives -------------------------------------------------------------

// kept is a content to record: of a package, or of one with its patches.
type kept struct {
	of     pkg
	digest string
}

// hold compares a package with its source, puts its patches in, and returns
// the contents to record. git's objects speak for a clone, so nothing of one
// is recorded.
func (c *command) hold(ctx context.Context, vendor string, p pkg, cloned bool, store archiveStore, scratch string) (all []kept, problem *projectlane.TreeProblem) {
	if cloned {
		problem = c.checkClone(ctx, vendor, p)
	} else {
		var content string
		if content, problem = c.compare(vendor, p, store); problem == nil {
			all = append(all, kept{p, content})
		}
	}
	if problem != nil || len(c.patches[p.name]) == 0 {
		return all, problem
	}
	content, problem := c.apply(ctx, scratch, vendor, p, cloned)
	if problem != nil {
		return nil, problem
	}
	of := c.patched(p)
	if problem := store.differs(p, of, content, "patched"); problem != nil {
		return nil, problem
	}
	return append(all, kept{of, content}), nil
}

// compare holds the files of a package to the archive Composer fetched for it,
// and returns the digest of their content.
func (c *command) compare(vendor string, p pkg, store archiveStore) (content string, problem *projectlane.TreeProblem) {
	fail := func(kind, detail string) (string, *projectlane.TreeProblem) {
		t := trouble(p, kind, detail)
		return "", &t
	}
	archive := c.cached(p.fetched())
	if !lane.Exists(archive) {
		archive = c.cached(p)
	}
	files, err := readArchive(archive, p.archive)
	if err != nil {
		return fail(projectlane.TreeUnreadable, "its archive in safe's cache cannot be read ("+err.Error()+")")
	}
	differs, err := files.differ(vendor + "/" + p.name)
	if err != nil {
		return fail(projectlane.TreeUnreadable, err.Error())
	}
	if differs != "" {
		return fail(projectlane.TreeWrongOrigin, differs)
	}
	content = files.digest()
	return content, store.differs(p, p, content, "its archive")
}

// cached is where Composer keeps the archive of a package.
func (c *command) cached(p pkg) string {
	key := sha1.Sum([]byte(p.url))
	return fmt.Sprintf("%s/files/%s/%s.%s", c.rt.cache, p.name, hex.EncodeToString(key[:]), p.archive)
}

// fetched is an entry with the address Composer asks for: it puts the commit
// into the ones of the forges it knows, in whatever form a repository gave
// them.
func (p pkg) fetched() pkg {
	if p.reference == "" {
		return p
	}
	for _, form := range rewritten {
		if m := form.from.FindStringSubmatchIndex(p.url); m != nil {
			p.url = strings.ReplaceAll(string(form.from.ExpandString(nil, form.to, p.url, m)), "REF", p.reference)
			break
		}
	}
	return p
}

var rewritten = []struct {
	from *regexp.Regexp
	to   string
}{
	{regexp.MustCompile(`(?i)\Ahttps?://(?:www\.)?github\.com/([^/]+)/([^/]+)/(zip|tar)ball/.+\z`), "https://api.github.com/repos/${1}/${2}/${3}ball/REF"},
	{regexp.MustCompile(`(?i)\Ahttps?://(?:www\.)?github\.com/([^/]+)/([^/]+)/archive/.+\.(zip|tar)(?:\.gz)?\z`), "https://api.github.com/repos/${1}/${2}/${3}ball/REF"},
	{regexp.MustCompile(`(?i)\Ahttps?://api\.github\.com/repos/([^/]+)/([^/]+)/(zip|tar)ball(?:/.+)?\z`), "https://api.github.com/repos/${1}/${2}/${3}ball/REF"},
	{regexp.MustCompile(`(?i)\Ahttps?://(?:www\.)?bitbucket\.org/([^/]+)/([^/]+)/get/.+\.(zip|tar\.gz|tar\.bz2)\z`), "https://bitbucket.org/${1}/${2}/get/REF.${3}"},
	{regexp.MustCompile(`(?i)\Ahttps?://(?:www\.)?gitlab\.com/api/v[34]/projects/([^/]+)/repository/archive\.(zip|tar\.gz|tar\.bz2|tar)\?sha=.+\z`), "https://gitlab.com/api/v4/projects/${1}/repository/archive.${2}?sha=REF"},
	// The operator's own forges (github-domains, gitlab-domains).
	{regexp.MustCompile(`(?i)\A(https?://[^/]+/.*/repos/[^/]+/[^/]+/(?:zip|tar)ball)(?:/.+)?\z`), "${1}/REF"},
	{regexp.MustCompile(`(?i)\A(https?://[^/]+/.*api/v[34]/projects/[^/]+/repository/archive\.(?:zip|tar\.gz|tar\.bz2|tar)\?sha=).+\z`), "${1}REF"},
}

// contents are the files of an archive by path, each as "<sha256>" or, for a
// link, "link <target>".
type contents map[string]string

func (f contents) digest() string {
	sum := sha256.New()
	for _, name := range slices.Sorted(mapKeys(f)) {
		fmt.Fprintf(sum, "%s  %q\n", f[name], name)
	}
	return hex.EncodeToString(sum.Sum(nil))
}

func mapKeys(f contents) func(func(string) bool) {
	return func(yield func(string) bool) {
		for name := range f {
			if !yield(name) {
				return
			}
		}
	}
}

// differ names the first difference between the files and a directory.
func (f contents) differ(dir string) (what string, err error) {
	seen := 0
	info, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "it is not a directory", nil
	}
	err = filepath.WalkDir(dir, func(at string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		rel := strings.TrimPrefix(at, dir+"/")
		want, ok := f[rel]
		if !ok {
			what = rel + " is not in its archive"
			return filepath.SkipAll
		}
		seen++
		var have string
		switch {
		case entry.Type()&os.ModeSymlink != 0:
			target, err := os.Readlink(at)
			if err != nil {
				return err
			}
			have = "link " + target
		case entry.Type().IsRegular():
			if have, err = fileDigest(at); err != nil {
				return err
			}
			// PHP's own extraction writes a link as a file with its target in it.
			if target, isLink := strings.CutPrefix(want, "link "); isLink {
				want = textDigest(target)
			}
		}
		if have != want {
			what = rel + " is not as in its archive"
			return filepath.SkipAll
		}
		return nil
	})
	if err == nil && what == "" && seen != len(f) {
		for _, name := range slices.Sorted(mapKeys(f)) {
			if _, err := os.Lstat(dir + "/" + name); err != nil {
				return name + " of its archive is missing", nil
			}
		}
	}
	return what, err
}

func textDigest(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func fileDigest(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	return streamDigest(file)
}

func streamDigest(r io.Reader) (string, error) {
	sum := sha256.New()
	if _, err := io.Copy(sum, r); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// readArchive reads the files of an archive as Composer unpacks them: a single
// directory at the top is left out of the paths.
func readArchive(path, kind string) (contents, error) {
	files := contents{}
	add := func(name string, mode fs.FileMode, r io.Reader) error {
		if mode.IsDir() {
			return nil
		}
		name = strings.TrimPrefix(name, "./")
		if !filepath.IsLocal(name) || strings.Contains(name, "\\") || filepath.Clean(name) != name {
			return fmt.Errorf("it has an entry with the path %q", name)
		}
		if _, twice := files[name]; twice {
			return fmt.Errorf("it has %q twice", name)
		}
		switch {
		case mode&os.ModeSymlink != 0:
			target, err := io.ReadAll(io.LimitReader(r, 4097))
			if err != nil || len(target) > 4096 {
				return fmt.Errorf("the link %q cannot be read", name)
			}
			files[name] = "link " + string(target)
		case mode.IsRegular():
			sum, err := streamDigest(r)
			if err != nil {
				return err
			}
			files[name] = sum
		default:
			return fmt.Errorf("%q is a special file", name)
		}
		return nil
	}
	read := readZip
	if kind == "tar" {
		read = readTar
	}
	if err := read(path, add); err != nil {
		return nil, err
	}
	return files.unwrapped(), nil
}

type entryReader func(name string, mode fs.FileMode, r io.Reader) error

func readZip(path string, add entryReader) error {
	archive, err := zip.OpenReader(path)
	if err != nil {
		return err
	}
	defer archive.Close()
	for _, entry := range archive.File {
		if entry.Mode().IsDir() {
			continue
		}
		content, err := entry.Open()
		if err != nil {
			return err
		}
		err = add(entry.Name, entry.Mode(), content)
		content.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func readTar(path string, add entryReader) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	var magic [3]byte
	if _, err := io.ReadFull(file, magic[:]); err != nil {
		return err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	var plain io.Reader = file
	switch {
	case magic[0] == 0x1f && magic[1] == 0x8b:
		if plain, err = gzip.NewReader(file); err != nil {
			return err
		}
	case string(magic[:]) == "BZh":
		plain = bzip2.NewReader(file)
	}
	archive := tar.NewReader(plain)
	for {
		header, err := archive.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		switch header.Typeflag {
		case tar.TypeXGlobalHeader, tar.TypeDir:
			continue
		case tar.TypeSymlink:
			err = add(header.Name, os.ModeSymlink, strings.NewReader(header.Linkname))
		default:
			err = add(header.Name, header.FileInfo().Mode(), archive)
		}
		if err != nil {
			return err
		}
	}
}

// metadata are the entries Composer looks past when it counts what is at the
// top of an archive.
var metadata = regexp.MustCompile(`\A(?:\._.*|\.DS_Store|__MACOSX|\.AppleDouble|\.fseventsd|\.Spotlight-V100|\.Trashes|(?i:thumbs\.db|desktop\.ini))\z`)

func (f contents) unwrapped() contents {
	top := ""
	for name := range f {
		first, _, below := strings.Cut(name, "/")
		if metadata.MatchString(first) {
			continue
		}
		if !below || top != "" && top != first {
			return f
		}
		top = first
	}
	inner := contents{}
	for name, content := range f {
		if rel, ok := strings.CutPrefix(name, top+"/"); ok {
			inner[rel] = content
		}
	}
	return inner
}

// --- what was seen the first time ------------------------------------------------

// archiveStore has one small file for each archive ever installed here: the
// digest of its content.
type archiveStore struct{ dir string }

func (s archiveStore) file(p pkg) string {
	return s.dir + "/" + textDigest(p.name+"\n"+p.version+"\n"+p.url+"\n"+p.hash())
}

func (s archiveStore) read(p pkg) (string, error) {
	raw, err := lane.ReadFile(s.file(p))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	content, _, _ := strings.Cut(string(raw), " ")
	if len(content) != 64 {
		return "", errors.New("it is not a digest")
	}
	return content, nil
}

// differs compares a content with the one recorded for the same thing: what is
// a package, or one with its patches.
func (s archiveStore) differs(p, of pkg, content, what string) *projectlane.TreeProblem {
	before, err := s.read(of)
	switch {
	case err != nil:
		t := trouble(p, projectlane.TreeUnreadable, "the content recorded for it cannot be read ("+err.Error()+")")
		return &t
	case before != "" && before != content:
		t := trouble(p, projectlane.TreeWrongOrigin, what+" has another content than the one recorded for the same commit the first time; compare the two, and remove "+s.file(of)+" only if the new one is right")
		return &t
	}
	return nil
}

// keep records a content the first time. The file is complete under its name
// or not there: another command can record the same one.
func (s archiveStore) keep(p pkg, content string) error {
	name := s.file(p)
	if lane.Exists(name) {
		return nil
	}
	file, err := os.CreateTemp(s.dir, ".new-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = fmt.Fprintf(file, "%s %s\n", content, p.spec())
	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}
	return os.Rename(file.Name(), name)
}
