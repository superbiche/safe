package discovery

import (
	"bufio"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Input preserves the path as supplied, including whitespace and non-UTF-8
// bytes. Consumers use Kind to distinguish file roles without parsing paths.
type Input struct{ Kind, Path string }

func regularFile(name string) bool {
	info, err := os.Stat(name)
	return err == nil && info.Mode().IsRegular()
}

// PrivateInputs runs only when a private npm namespace is registered.
// Discovery supplies absolute, physical directories. Keep the final name
// intact even for a symlink because npm opens that name at the project root.
// Include both discovered locks outside a root and root locks omitted by
// discovery (a symlink or an ignore rule).
func PrivateInputs(files, roots []string) []Input {
	var out []Input
	seen := make(map[string]bool)
	add := func(kind, path string) {
		if !seen[path] {
			out = append(out, Input{kind, path})
			seen[path] = true
		}
	}
	for _, file := range files {
		switch filepath.Base(file) {
		case "package-lock.json", "npm-shrinkwrap.json":
			add("filter", file)
		case "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb":
			add("omit", file)
		}
	}
	for _, root := range roots {
		for _, name := range []string{"package-lock.json", "npm-shrinkwrap.json"} {
			if path := filepath.Join(root, name); regularFile(path) {
				add("filter", path)
			}
		}
	}
	return out
}

// LockInputs projects the original inventory without mutating it (the cache
// still needs the originals). A private mapping with an empty value omits the
// input. Apply it before sibling substitution, especially for binary Bun locks.
// Emit one decision per file, preserving the first occurrence of each path.
func LockInputs(files []string, private map[string]string) []Input {
	out := make([]Input, 0, len(files))
	seen := make(map[string]bool)
	for _, file := range files {
		path := file
		if len(private) > 0 {
			replacement, ok := private[file]
			if !ok {
				if resolved, err := filepath.EvalSymlinks(file); err == nil {
					replacement, ok = private[resolved]
				}
			}
			if ok {
				if replacement == "" {
					out = append(out, Input{"omit", file})
					continue
				}
				path = replacement
			}
		}
		var sibling string
		switch filepath.Base(path) {
		case "go.sum":
			sibling = "go.mod"
		case "bun.lockb":
			sibling = "bun.lock"
		}
		if sibling != "" {
			other := filepath.Join(filepath.Dir(path), sibling)
			if !regularFile(other) {
				out = append(out, Input{"drop", path})
				continue
			}
			path = other
		}
		if seen[path] {
			out = append(out, Input{"duplicate", path})
			continue
		}
		seen[path] = true
		out = append(out, Input{"lock", path})
	}
	return out
}

// PipInputs preserves the two conventional names in declaration order.
// Additional explicit files are deduplicated by their resolved path against
// those names and each other. A pyproject is submitted as a directory.
func PipInputs(dir string, extra []string) []Input {
	var out []Input
	seen := make(map[string]bool)
	for _, name := range []string{"requirements.txt", "requirements-dev.txt"} {
		path := filepath.Join(dir, name)
		if regularFile(path) {
			out = append(out, Input{"requirement", path})
			if resolved, err := filepath.EvalSymlinks(path); err == nil {
				seen[resolved] = true
			}
		}
	}
	for _, file := range extra {
		path, err := filepath.EvalSymlinks(file)
		if err != nil || seen[path] {
			continue
		}
		out = append(out, Input{"requirement", path})
		seen[path] = true
	}
	if regularFile(filepath.Join(dir, "pyproject.toml")) {
		out = append(out, Input{"project", dir})
	}
	return out
}

// WriteStageList translates discovery's absolute names into literal ./ paths
// for tar --null. Recheck file type at staging time. Discovery and staging
// are separate operations and a file may have vanished or become a link.
func WriteStageList(out io.Writer, root string, files []string) error {
	if !filepath.IsAbs(root) {
		return fs.ErrInvalid
	}
	prefix := strings.TrimSuffix(filepath.Clean(root), "/") + "/"
	b := bufio.NewWriter(out)
	for _, path := range files {
		rel, ok := strings.CutPrefix(path, prefix)
		if !ok || !filepath.IsLocal(rel) || rel == "." || filepath.Clean(rel) != rel {
			return fs.ErrInvalid
		}
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if _, err := b.WriteString("./" + rel + "\x00"); err != nil {
			return err
		}
	}
	return b.Flush()
}
