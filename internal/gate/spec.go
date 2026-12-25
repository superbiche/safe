package gate

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// A spec is "name@version", or the name alone when the command does not pin:
// the auditor resolves what would install. "latest" is no version, since no
// grant can hold it.

// SplitSpec splits a spec. version is empty when the spec is not pinned.
func SplitSpec(spec string) (name, version string) {
	if at := strings.LastIndexByte(spec, '@'); at > 0 {
		name, version = spec[:at], spec[at+1:]
	} else {
		name = spec
	}
	if version == "latest" {
		version = ""
	}
	return name, version
}

func joinSpec(name, version string) string {
	if version == "" || version == "latest" {
		return name
	}
	return name + "@" + version
}

// NpmSpec reads a package as npm and its relatives write it: name@version,
// name:version, or alias@npm:name@version.
func NpmSpec(word string) string {
	if at := strings.LastIndex(word, "@npm:"); at >= 0 {
		word = word[at+len("@npm:"):]
	}
	colon := strings.LastIndexByte(word, ':')
	if colon >= 0 && (word[0] != '@' || strings.IndexByte(word[:colon], '/') >= 0) {
		return joinSpec(word[:colon], word[colon+1:])
	}
	return joinSpec(SplitSpec(word))
}

// Initializer is the package that "create <word>" runs: create-<name>, or
// <scope>/create for a scope alone. A word that names no registry package is
// returned as it is.
func Initializer(word string) string {
	scoped := strings.HasPrefix(word, "@")
	if scoped && !strings.Contains(word, "/") {
		scope, version, pinned := strings.Cut(word[1:], "@")
		if pinned && version != "" {
			return "@" + scope + "/create@" + version
		}
		return "@" + scope + "/create"
	}
	name, spec := word, ""
	if at := strings.IndexByte(word[min(1, len(word)):], '@'); at >= 0 {
		name, spec = word[:at+1], word[at+1:]
	}
	scope := ""
	if slash := strings.IndexByte(name, '/'); scoped {
		scope, name = name[:slash+1], name[slash+1:]
	}
	if name == "" || strings.ContainsAny(name, "/:") || name[0] == '.' || name[0] == '~' {
		return word
	}
	return scope + "create-" + name + spec
}

var pythonExtras = regexp.MustCompile(`^(\s*[A-Za-z0-9][A-Za-z0-9._-]*)\s*\[[^\]]*\]\s*`)

// PythonSpec reads name==version, or uv's name@version. The extras are no part
// of the name: an audit, a grant and a receipt are about the package.
func PythonSpec(word string) string {
	word = pythonExtras.ReplaceAllString(word, "$1")
	if name, version, pinned := strings.Cut(word, "=="); pinned {
		return joinSpec(name, version)
	}
	return joinSpec(SplitSpec(word))
}

// GoSpec reads module@version.
func GoSpec(word string) string { return joinSpec(SplitSpec(word)) }

// BareName reports whether a word names a command and nothing else. With a
// version, a tag or an alias, the tool can fetch a package even when a program
// of that name is installed in the project.
func BareName(word string) bool { return !strings.ContainsAny(word, "@:") }

// LocalBin reports whether the project already holds a program: in the
// node_modules/.bin of the physical directory of the command or of one above.
func (g *Gate) LocalBin(name string) bool {
	dir, err := physical(g.Path("."))
	if err != nil {
		return false
	}
	for {
		file := strings.TrimSuffix(dir, "/") + "/node_modules/.bin/" + name
		if g.executable(file) {
			return true
		}
		if dir == "/" {
			return false
		}
		dir = or(dir[:strings.LastIndexByte(dir, '/')], "/")
	}
}

// physical is a directory without a link in its path.
func physical(dir string) (string, error) {
	if !filepath.IsAbs(dir) {
		here, err := os.Getwd()
		if err != nil {
			return "", err
		}
		dir = here + "/" + dir
	}
	return filepath.EvalSymlinks(dir)
}

// Exists reports whether one of the files is in the project of the command.
func (g *Gate) Exists(names ...string) bool {
	for _, name := range names {
		if _, err := os.Stat(g.ProjectDir() + "/" + name); err == nil {
			return true
		}
	}
	return false
}
