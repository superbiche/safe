package discovery

import (
	"io"
	"os"
	"path/filepath"
	"strings"
)

// submodule reports whether the .git file of dir makes it a submodule of the
// repository checked out at super. Git keeps a submodule's gitdir in modules/
// of the superproject's own gitdir. That one is .git in a main checkout,
// <common>/worktrees/<name> in a linked worktree, and is itself below modules/
// for a nested submodule. The gitdir must also name dir as its checkout, so a
// repository cannot pass for a submodule by what its own .git file says.
//
// bin/safe-audit carries the same rule for the SSH helpers.
func submodule(dir, super string) bool {
	own := gitfile(dir)
	if own == "" {
		return false
	}
	repo := realDir(super + "/.git")
	if repo == "" {
		// A copy of a linked worktree, or a mount without its repository, has
		// a .git file that leads nowhere, or to the gitdir of another checkout.
		pointer := gitfile(super)
		if pointer == "" {
			return false
		}
		repo = realDir(from(super, pointer))
		if repo == "" || checkout(repo) != "" && !same(checkout(repo), super) {
			return relocated(own, pointer)
		}
	}
	git := realDir(from(dir, own))
	if !strings.HasPrefix(git, strings.TrimSuffix(repo, "/")+"/modules/") {
		return false
	}
	// A linked worktree of a submodule lives below modules/ too.
	if _, err := os.Lstat(git + "/commondir"); err == nil {
		return false
	}
	return same(checkout(git), dir)
}

func same(a, b string) bool {
	real := realDir(a)
	return real != "" && real == realDir(b)
}

// relocated compares the two .git files alone, for a superproject whose gitdir
// is out of reach. Git writes the pointer of a linked worktree absolute and
// those of its submodules relative, so they agree on the end of the path.
func relocated(own, super string) bool {
	own, super = strings.TrimRight(own, "/"), strings.TrimRight(super, "/")
	if !filepath.IsAbs(own) || !filepath.IsAbs(super) {
		own, super = trimUp(own), trimUp(super)
	}
	for super != "" {
		if name, ok := strings.CutPrefix(own, super+"/modules/"); ok {
			// modules/<name>/worktrees/<id> is a worktree of a submodule.
			parts := strings.Split(name, "/")
			return len(parts) < 3 || parts[len(parts)-2] != "worktrees"
		}
		_, super, _ = strings.Cut(super, "/")
	}
	return false
}

func trimUp(path string) string {
	path = strings.TrimLeft(path, "/")
	for strings.HasPrefix(path, "../") {
		path = path[3:]
	}
	return path
}

// from resolves a path written in dir. Its .. components follow the links
// before them, as in the kernel, so the path must not be cleaned here.
func from(dir, path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	return dir + "/" + path
}

func realDir(path string) string {
	if path == "" {
		return ""
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return ""
	}
	if info, err := os.Stat(real); err != nil || !info.IsDir() {
		return ""
	}
	return real
}

func small(path string) string {
	f, err := regular(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, 1<<20))
	return string(b)
}

func gitfile(dir string) string {
	path, ok := strings.CutPrefix(strings.TrimRight(small(dir+"/.git"), "\r\n"), "gitdir: ")
	if !ok {
		return ""
	}
	return path
}

// checkout is the directory a gitdir says it belongs to: a linked worktree
// records its .git file, a submodule sets core.worktree. It is empty for a
// gitdir that names none.
func checkout(git string) string {
	if _, err := os.Lstat(git + "/commondir"); err == nil {
		marker := strings.TrimRight(small(git+"/gitdir"), "\r\n")
		if marker == "" {
			return ""
		}
		return from(git, strings.TrimSuffix(marker, "/.git"))
	}
	// extensions.worktreeConfig moves the setting to config.worktree.
	for _, name := range []string{"/config.worktree", "/config"} {
		if tree := coreWorktree(small(git + name)); tree != "" {
			return from(git, tree)
		}
	}
	return ""
}

func coreWorktree(config string) string {
	core, found := false, ""
	for line := range strings.Lines(config) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			core = strings.EqualFold(line, "[core]")
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if core && ok && strings.EqualFold(strings.TrimSpace(key), "worktree") {
			found = unquote(strings.TrimSpace(value))
		}
	}
	return found
}

// unquote reads a value as Git writes it: quoted when it has a comment sign or
// an outer space, with a backslash before a quote, a backslash or a control.
func unquote(value string) string {
	var out []byte
	quoted, end := false, 0
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c == '"' {
			quoted = !quoted
			continue
		}
		if !quoted && (c == '#' || c == ';') {
			break
		}
		space := !quoted && (c == ' ' || c == '\t')
		if c == '\\' && i+1 < len(value) {
			i++
			c = value[i]
			switch c {
			case 'n':
				c = '\n'
			case 't':
				c = '\t'
			case 'b':
				c = '\b'
			}
		}
		out = append(out, c)
		if !space {
			end = len(out)
		}
	}
	return string(out[:end])
}
