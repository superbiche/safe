//go:build linux

package projectlane

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sync"
	"syscall"

	"github.com/superbiche/safe/internal/nodetree"
)

// A command that changes one package of a large tree starts its installation
// from a copy of the tree the lane installed before, so that the manager only
// puts down the difference. What the operator built in the other packages stays
// too, as it does with the manager itself. The copy never shares a file with
// the project's tree: until the publication the project is as it was.
//
// The manager knows a package by its name and version. Where one of them has
// other bytes in the judged plan the copy would hide it, so there is none and
// the installation is a whole one.

// seedWorkers copy at the same time: a tree is many small files.
const seedWorkers = 8

// seed fills the staging directory. It is only a shorter way: whatever keeps it
// from a whole copy leaves an empty place, and the manager installs everything.
func (t *transaction) seed() error {
	layout := t.req.Layout
	if layout == nil || layout.Key == "" || layout.Fresh || layout.NoSeed || t.liveTree == nil {
		return nil
	}
	known, ok := knownTree(t.req.StateDir, t.req.Project, t.root, t.liveTree)
	if !ok || known.Mark != layout.Mark {
		return nil
	}
	for id, hash := range layout.Artifacts {
		if before, had := known.Artifacts[id]; had && before != hash {
			return nil
		}
	}
	t.seeded = true
	err := t.carry(t.liveTree, "")
	for _, mt := range t.memberTrees {
		if err == nil && mt.liveTree != nil {
			err = t.carry(mt.liveTree, mt.member)
		}
	}
	if err == nil {
		err = t.noteCarried()
	}
	if err != nil {
		return t.unseed()
	}
	return nil
}

func (t *transaction) carry(from *dirHandle, member string) error {
	dir, err := t.stagingParent(member)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := dir.mkdir(t.root, 0o755); err != nil {
		return err
	}
	return copyTree(t.ctx, from.procPath(""), dir.procPath(t.root))
}

// unseed takes the copy, or what the manager made of it, out of the staging
// directory.
func (t *transaction) unseed() error {
	t.seeded, t.report.Carried, t.report.Verification, t.report.Install = false, nil, nil, InstallReport{}
	t.stagedTree.Close()
	t.stagedTree, t.treeID = nil, nil
	members := []string{""}
	for _, mt := range t.memberTrees {
		mt.stagedTree.Close()
		mt.stagedDir.Close()
		mt.stagedTree, mt.stagedDir, mt.treeID = nil, nil, nil
		members = append(members, mt.member)
	}
	for _, member := range members {
		dir, err := t.staging.walk(member)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err == nil {
			if !dir.hasNo(t.root) {
				err = removeAllAt(dir, t.root, t.projectID, t.projectMount)
			}
			dir.Close()
		}
		if err != nil {
			return fmt.Errorf("the copy of the tree cannot be removed: %w", err)
		}
	}
	return nil
}

var errNotATree = errors.New("a special file, or an interrupted copy")

// copyTree copies directories, regular files and links, with their modes and
// the times of the files. Anything else is no part of a tree.
func copyTree(ctx context.Context, from, to string) error {
	files := make(chan string, 256)
	failed := make(chan error, seedWorkers)
	var workers sync.WaitGroup
	for range seedWorkers {
		workers.Go(func() {
			for name := range files {
				if err := copyFile(from+"/"+name, to+"/"+name); err != nil {
					select {
					case failed <- err:
					default:
					}
				}
			}
		})
	}
	walk := func(name string, entry fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case name == ".":
			return nil
		case ctx.Err() != nil || len(failed) > 0:
			return errNotATree
		case path.Dir(name) == "." && slices.Contains(nodetree.Caches, name):
			if entry.IsDir() {
				return fs.SkipDir
			}
			return nil
		case entry.IsDir():
			info, err := entry.Info()
			if err != nil {
				return err
			}
			return os.Mkdir(to+"/"+name, info.Mode().Perm()|0o700)
		case entry.Type() == fs.ModeSymlink:
			text, err := os.Readlink(from + "/" + name)
			if err != nil {
				return err
			}
			return os.Symlink(text, to+"/"+name)
		case entry.Type().IsRegular():
			files <- name
			return nil
		}
		return errNotATree
	}
	err := fs.WalkDir(os.DirFS(from), ".", walk)
	close(files)
	workers.Wait()
	select {
	case first := <-failed:
		err = errors.Join(err, first)
	default:
	}
	return err
}

func copyFile(from, to string) error {
	in, err := os.OpenFile(from, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, info.Mode().Perm()|0o200)
	if err != nil {
		return err
	}
	// Between two files the kernel copies, and shares the blocks where the file
	// system can.
	_, err = io.Copy(out, in)
	return errors.Join(err, out.Chmod(info.Mode().Perm()), out.Close(), os.Chtimes(to, info.ModTime(), info.ModTime()))
}

// noteCarried records the identity of the manifests in the copy, before the
// manager touches it: a package that still has the same file afterwards was
// carried over, and one the manager put down has another.
func (t *transaction) noteCarried() error {
	t.report.Carried = map[string]string{}
	note := func(tree, prefix string) error {
		return fs.WalkDir(os.DirFS(tree), ".", func(name string, entry fs.DirEntry, err error) error {
			if err == nil && path.Base(name) == "package.json" && entry.Type().IsRegular() {
				t.report.Carried[path.Join(prefix, name)] = FileIdentity(tree + "/" + name)
			}
			return err
		})
	}
	if err := note(t.staging.procPath(t.root), t.root); err != nil {
		return err
	}
	for _, mt := range t.memberTrees {
		if mt.liveTree != nil {
			if err := note(filepath.Join(t.staging.procPath(mt.member), t.root), path.Join(mt.member, t.root)); err != nil {
				return err
			}
		}
	}
	return nil
}
