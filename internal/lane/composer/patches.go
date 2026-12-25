//go:build linux

package composer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/linkpath"
	"github.com/superbiche/safe/internal/projectlane"
)

// cweagans/composer-patches changes a package once Composer unpacked it. The
// lane holds the package to its archive first, then puts the same patches in
// as the plugin does, and records the result as it records an archive: the
// same patches on the same archive give the same files every time.
//
// From 2.0 on the plugin applies what patches.lock.json lists, whatever the
// configuration says by then, and names each patch by its SHA-256. The lane
// takes the patches that are files of the project. A patch behind an address,
// and every patch of 1.x, which has no lock, is left to today's gate.

const (
	patchesPlugin = "cweagans/composer-patches"
	patchesLock   = "patches.lock.json"
)

type patch struct {
	rel, liveRel, digest string
	depth                int
	content              []byte
}

// patchesOf reads what the plugin would apply. why says what of it the lane
// does not follow, in words that follow the plugin's name, and files where
// that is written.
func (c *command) patchesOf(r *lane.Run, own manifest, lock *lockfile, plugin pkg) (all map[string][]patch, why string, files []string) {
	extra, files := own.object.object("extra"), []string{"composer.json", patchesLock}
	settings := extra.object("composer-patches")
	raw, err := lane.ReadFile(r.Project + "/" + patchesLock)
	locked := err == nil
	if locked {
		c.copyOf(patchesLock, raw)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, "has a " + patchesLock + " that cannot be read", files
	}
	major, minor, _ := release(strings.TrimPrefix(plugin.version, "v"))
	if major < 2 || !locked {
		file := settings.text("patches-file")
		if major < 2 {
			file = extra.text("patches-file")
		} else if file == "" {
			file = "patches.json"
		}
		if file != "" && lane.Exists(r.Project+"/"+file) {
			files = append(files, file)
			if raw, err := lane.ReadFile(r.Project + "/" + file); err == nil {
				c.copyOf(file, raw)
			}
		}
		brought := (major >= 2 || extra.is("enable-patching")) && slices.ContainsFunc(lock.packages, func(p pkg) bool { return p.patches })
		if len(extra.object("patches")) == 0 && (file == "" || !lane.Exists(r.Project+"/"+file)) && !brought && !locked {
			return nil, "", nil
		}
		if major < 2 {
			return nil, "applies patches that no lockfile names", files
		}
		return nil, "has patches and no " + patchesLock, files
	}
	doc, err := decodeObject(raw)
	if err != nil {
		return nil, "has a " + patchesLock + " that cannot be read", files
	}
	all = map[string][]patch{}
	c.live[patchesLock] = lane.Digest(raw)
	for name := range doc.object("patches") {
		for _, item := range inlined(doc.object("patches")[name]) {
			one, why := c.readPatch(r.Project, strings.ToLower(name), item)
			if why != "" {
				if one.rel != "" {
					files = append(files, one.rel)
				}
				return nil, why, files
			}
			c.live[one.liveRel] = "sha256:" + one.digest
			all[strings.ToLower(name)] = append(all[strings.ToLower(name)], one)
		}
	}
	if len(all) == 0 {
		return nil, "", nil
	}
	if major != 2 || minor != 0 {
		return nil, "applies patches in a version that the lane has not read", files
	}
	for name := range settings {
		// These two only say which patches go in the lock.
		if name != "patches-file" && name != "ignore-dependency-patches" {
			return nil, "has the setting " + name, files
		}
	}
	return all, "", nil
}

// copyOf keeps a file with the copies of the project: a shape it causes is
// compared with the committed one there.
func (c *command) copyOf(rel string, raw []byte) {
	// A copy that could not be made reads as a file that was not read, which is
	// no established state.
	_ = lane.WriteFile(c.snapshot+"/"+rel, raw)
}

func (c *command) readPatch(project, name string, item object) (one patch, why string) {
	address := item.text("url")
	if _, ok := inProject(address); !ok || strings.Contains(address, ":") {
		return one, "applies a patch that is not a file of the project"
	}
	one = patch{rel: path.Clean(address), digest: item.text("sha256"), depth: 1}
	if item.object("extra")["freeform"] != nil {
		return one, "applies a patch with a program of its own"
	}
	if name == "drupal/core" {
		one.depth = 2
	}
	if value, given := item["depth"].(json.Number); given {
		depth, err := strconv.Atoi(value.String())
		if err != nil || depth < 0 || depth > 9 {
			return one, "applies a patch at an odd depth"
		}
		one.depth = depth
	}
	root, err := linkpath.New(nil).Follow(project)
	if err != nil {
		return one, "applies a patch that cannot be read (" + one.rel + ")"
	}
	real, err := projectPath(root, one.rel)
	if err != nil {
		if errors.Is(err, errOutsideProject) {
			return one, "applies a patch that is not a file of the project"
		}
		return one, "applies a patch that cannot be read (" + one.rel + ")"
	}
	raw, err := lane.ReadFile(real)
	if err != nil {
		return one, "applies a patch that cannot be read (" + one.rel + ")"
	}
	c.copyOf(one.rel, raw)
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != one.digest {
		return one, "applies a patch that is not the one of " + patchesLock + " (" + one.rel + ")"
	}
	one.liveRel = strings.TrimPrefix(real, strings.TrimSuffix(root, "/")+"/")
	one.content = raw
	return one, ""
}

var addsFiles = regexp.MustCompile(`(?m)^(?:new file mode|deleted file mode|rename (?:from|to)|copy (?:from|to)|(?:---|\+\+\+) /dev/null)`)

// moves reports whether a patch adds, removes or renames files, which an
// autoloader with a class map has to know.
func (one patch) moves() bool { return addsFiles.Match(one.content) }

// apply puts the patches in a package that was just held to its source, and
// returns the digest of what it is afterwards.
func (c *command) apply(ctx context.Context, scratch, vendor string, p pkg, cloned bool) (content string, problem *projectlane.TreeProblem) {
	fail := func(kind, why string) (string, *projectlane.TreeProblem) {
		t := trouble(p, kind, why)
		return "", &t
	}
	dir, err := filepath.EvalSymlinks(vendor + "/" + p.name)
	if err != nil {
		return fail(projectlane.TreeMissing, "")
	}
	if !cloned {
		// The settings of a repository that came with the archive would have git
		// start programs.
		if lane.Exists(dir + "/.git") {
			return fail(projectlane.TreeWrongOrigin, "it brings a git repository of its own, so the lane puts no patch in it")
		}
		// Outside a repository of its own, git would take the project's.
		if _, code := c.rt.git(ctx, dir, "init", "--quiet", "--template="); code != 0 {
			return fail(projectlane.TreeUnreadable, "git cannot prepare it for its patches")
		}
	}
	for i, one := range c.patches[p.name] {
		file := scratch + "/" + textDigest(p.name) + "-" + strconv.Itoa(i) + ".patch"
		if err := os.WriteFile(file, one.content, 0o600); err != nil {
			return fail(projectlane.TreeUnreadable, err.Error())
		}
		at := "-p" + strconv.Itoa(one.depth)
		said, code := c.rt.git(ctx, dir, "apply", "--check", "--verbose", at, file)
		if code == 0 && !bytes.HasPrefix(said, []byte("Skipped")) {
			_, code = c.rt.git(ctx, dir, "apply", at, file)
		} else {
			code = max(code, 1)
		}
		if code != 0 {
			return fail(projectlane.TreeWrongOrigin, "the patch "+one.rel+" does not apply to it")
		}
	}
	if !cloned {
		if err := os.RemoveAll(dir + "/.git"); err != nil {
			return fail(projectlane.TreeUnreadable, err.Error())
		}
	}
	files, err := readTree(dir)
	if err != nil {
		return fail(projectlane.TreeUnreadable, err.Error())
	}
	return files.digest(), nil
}

// patched names a package with its patches in the record of contents.
func (c *command) patched(p pkg) pkg {
	for _, one := range c.patches[p.name] {
		p.url += "\n+ " + strconv.Itoa(one.depth) + " " + one.digest
	}
	return p
}

// readTree reads the files of a directory as readArchive does an archive's.
func readTree(dir string) (contents, error) {
	files := contents{}
	err := filepath.WalkDir(dir, func(at string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel := strings.TrimPrefix(at, dir+"/")
		switch {
		case entry.IsDir() && rel == ".git":
			return filepath.SkipDir
		case entry.IsDir():
			return nil
		case entry.Type()&os.ModeSymlink != 0:
			target, err := os.Readlink(at)
			files[rel] = "link " + target
			return err
		}
		files[rel], err = fileDigest(at)
		return err
	})
	return files, err
}

// capture runs a program until it or ctx ends and returns what it said on both
// outputs. It stops nothing else: several packages are read at once.
func capture(ctx context.Context, cmd *exec.Cmd) (out []byte, code int) {
	var said bytes.Buffer
	cmd.Stdout, cmd.Stderr = &said, &said
	code = lane.Limited(ctx)(cmd, gitLimit)
	return said.Bytes(), code
}
