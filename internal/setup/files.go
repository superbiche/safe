package setup

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// staging holds the files that will replace others: each is written whole
// beside its destination, so that the rename that puts it there cannot stop
// half way, and no reader sees a part of it.
type staging struct {
	files []stagedFile
}

type stagedFile struct{ from, to string }

// add writes one file. fill gets it open.
func (s *staging) add(to string, mode fs.FileMode, fill func(*os.File) error) error {
	file, err := os.CreateTemp(filepath.Dir(to), ".safe-stage.*")
	if err != nil {
		return fail("cannot stage a write next to %s: %v", to, err)
	}
	s.files = append(s.files, stagedFile{file.Name(), to})
	err = fill(file)
	// The rename must not reach the disk before the bytes do.
	if err := errors.Join(err, file.Chmod(mode), file.Sync(), file.Close()); err != nil {
		return fail("cannot stage %s: %v", to, err)
	}
	return nil
}

func (s *staging) text(to string, mode fs.FileMode, text string) error {
	return s.add(to, mode, func(file *os.File) error {
		_, err := io.WriteString(file, text)
		return err
	})
}

func (s *staging) copy(to string, mode fs.FileMode, from string) error {
	source, err := os.Open(from)
	if err != nil {
		return fail("cannot read %s: %v", from, err)
	}
	defer source.Close()
	return s.add(to, mode, func(file *os.File) error {
		_, err := io.Copy(file, source)
		return err
	})
}

func (s *staging) link(to, target string) error {
	for i := range 100 {
		name := fmt.Sprintf("%s/.safe-stage.%d.%d", filepath.Dir(to), os.Getpid(), i)
		err := os.Symlink(target, name)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return fail("cannot stage the link %s: %v", to, err)
		}
		s.files = append(s.files, stagedFile{name, to})
		return nil
	}
	return fail("cannot stage the link %s", to)
}

// commit renames the files in the order they were staged, with nothing that
// can take time between two of them.
func (s *staging) commit() error {
	for len(s.files) > 0 {
		if err := os.Rename(s.files[0].from, s.files[0].to); err != nil {
			return fail("cannot install %s: %v", s.files[0].to, err)
		}
		s.files = s.files[1:]
	}
	return nil
}

func (s *staging) discard() {
	for _, file := range s.files {
		os.Remove(file.from)
	}
}

// replaceFile replaces one file, or creates it.
func replaceFile(path string, mode fs.FileMode, text string) error {
	var stage staging
	defer stage.discard()
	if err := stage.text(path, mode, text); err != nil {
		return err
	}
	return stage.commit()
}

// replaceLink replaces path by a link, or creates it.
func replaceLink(path, target string) error {
	var stage staging
	defer stage.discard()
	if err := stage.link(path, target); err != nil {
		return err
	}
	return stage.commit()
}

// setAside gives a program that sits where safe needs a wrapper a second name,
// <name>.original. The first name stays until the wrapper takes it, so that the
// tool is never missing. It refuses when there is such a file already.
func setAside(path string) error { return os.Link(path, path+".original") }

// remove deletes files of safe's and remembers the ones it could not.
func (s *session) remove(paths ...string) {
	for _, path := range paths {
		info, err := os.Lstat(path)
		if err != nil {
			continue
		}
		if info.IsDir() {
			s.left = append(s.left, path+" (a directory, which safe did not write)")
		} else if err := os.Remove(path); err != nil {
			s.left = append(s.left, fmt.Sprintf("%s (%v)", path, errors.Unwrap(err)))
		}
	}
}

// removeTree deletes directories of safe's with everything in them. One that is
// a link loses the link only. The clones of "safe ref" let nobody write.
func (s *session) removeTree(dirs ...string) {
	for _, dir := range dirs {
		err := os.RemoveAll(dir)
		if errors.Is(err, fs.ErrPermission) {
			filepath.WalkDir(filepath.Clean(dir), func(path string, entry fs.DirEntry, err error) error {
				if entry != nil && entry.IsDir() {
					os.Chmod(path, 0o700)
				}
				return nil
			})
			err = os.RemoveAll(dir)
		}
		if err != nil {
			s.left = append(s.left, err.Error())
		}
	}
}

// The comments safe wrote above its lines in a .zshrc.
var rcComments = []string{"# safe persistent install wrappers", "# safe zsh completions"}

// withoutLines takes safe's lines out of the text of a .zshrc, with the comment
// and the blank line written above them.
func withoutLines(text string, lines []string) string {
	unwanted := map[string]bool{}
	for _, list := range [][]string{lines, rcComments} {
		for _, line := range list {
			unwanted[line] = true
		}
	}
	var kept []string
	for line := range strings.Lines(text) {
		bare := strings.TrimSuffix(line, "\n")
		if !unwanted[bare] {
			kept = append(kept, line)
		} else if strings.HasPrefix(bare, "#") && len(kept) > 0 && kept[len(kept)-1] == "\n" {
			kept = kept[:len(kept)-1]
		}
	}
	return strings.Join(kept, "")
}
