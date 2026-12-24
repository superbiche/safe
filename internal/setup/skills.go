package setup

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/superbiche/safe/share"
)

// installSkills replaces each skill directory as a whole: a file this release
// dropped must not stay in it.
func (s *session) installSkills() error {
	target := s.roots.Data + "/skills"
	if err := ensureDirs(target); err != nil {
		return err
	}
	files := share.Skills()
	skills, err := fs.ReadDir(files, ".")
	if err != nil {
		return err
	}
	for _, skill := range skills {
		path := target + "/" + skill.Name()
		content, err := fs.Sub(files, skill.Name())
		if err == nil {
			err = replaceTree(path, content)
		}
		if err != nil {
			return fail("cannot install the agent skill %s: %v", path, err)
		}
		if s.opt.skills {
			for _, dir := range s.skillDirs() {
				s.linkSkill(dir, path)
			}
		}
	}
	return nil
}

// replaceTree puts a directory with this content at path.
func replaceTree(path string, content fs.FS) error {
	stage, err := os.MkdirTemp(filepath.Dir(path), ".safe-stage.*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if err := os.CopyFS(stage+"/new", content); err != nil {
		return err
	}
	before := stage + "/before"
	had := exists(path)
	if had {
		if err := os.Rename(path, before); err != nil {
			return err
		}
	}
	err = os.Rename(stage+"/new", path)
	if err != nil && had {
		os.Rename(before, path)
	}
	return err
}

// linkSkill offers an installed skill to an agent harness that is there. An
// entry safe did not make is named and left.
func (s *session) linkSkill(dir, skill string) {
	if !isDir(filepath.Dir(dir)) {
		s.info("agent skills: %s absent, not linking into %s", filepath.Dir(dir), dir)
		return
	}
	link := dir + "/" + filepath.Base(skill)
	leads, err := os.Readlink(link)
	switch {
	case err == nil && leads == skill:
	case err == nil:
		s.warn("agent skills: %s already links to %s; left as is", link, leads)
	case exists(link):
		s.warn("agent skills: %s already exists; left as is (remove it to let safe link its skill)", link)
	default:
		err := os.MkdirAll(dir, 0o755)
		if err == nil {
			err = os.Symlink(skill, link)
		}
		if err != nil {
			s.warn("agent skills: cannot link %s: %v", link, err)
			return
		}
		s.info("agent skills: linked %s", link)
	}
}

// removeSkills removes the installed skills and the links that lead to them.
func (s *session) removeSkills() {
	target := s.roots.Data + "/skills"
	for _, dir := range s.skillDirs() {
		entries, _ := os.ReadDir(dir) // a harness that is not there has no link
		for _, entry := range entries {
			link := dir + "/" + entry.Name()
			if leads, err := os.Readlink(link); err == nil && strings.HasPrefix(leads, target+"/") {
				s.remove(link)
			}
		}
	}
	s.removeTree(target)
}
