package treescan

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/superbiche/safe/internal/discovery"
	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/tomlread"
)

// pipTarget is one question to pip-audit.
type pipTarget struct {
	name string   // the project's own file or directory, for messages
	args []string // the arguments that name what to audit
}

// pipTargets lists what pip-audit is asked about a Python project.
//
// A uv or Poetry lockfile is the answer to "which versions are installed", so
// the audit takes them from it. Resolving the pyproject again could choose
// other versions, needs a Python that suits the project, and can build it.
//
// unread names what could not be asked about without telling a private name.
func (p *private) pipTargets(dir string, extra []string) (targets []pipTarget, unread []string, err error) {
	locked := false
	for _, name := range []string{"uv.lock", "poetry.lock"} {
		path := filepath.Join(dir, name)
		if !regular(path) {
			continue
		}
		locked = true
		file, ok := p.lockfile(path)
		if !ok {
			unread = append(unread, name)
			continue
		}
		raw, err := os.ReadFile(file.path)
		if err != nil {
			return nil, nil, err
		}
		sets, err := pinSets(raw)
		if err != nil {
			return nil, nil, err
		}
		for _, pins := range sets {
			list, err := p.write("pins.", "requirements.txt", strings.Join(pins, "\n")+"\n")
			if err != nil {
				return nil, nil, err
			}
			targets = append(targets, pipTarget{path, []string{"--no-deps", "--disable-pip", "-r", list}})
		}
	}
	for _, in := range discovery.PipInputs(dir, extra) {
		switch {
		case in.Kind == "requirement":
			file, err := p.requirements(in.Path)
			if err != nil {
				return nil, nil, err
			}
			targets = append(targets, pipTarget{in.Path, []string{"-r", file}})
		case locked:
		case p.declaresPrivate(dir):
			unread = append(unread, "pyproject.toml")
		default:
			targets = append(targets, pipTarget{in.Path, []string{in.Path}})
		}
	}
	return targets, unread, nil
}

// pinSets reads the packages a uv or Poetry lockfile installs, as exact
// requirements. The packages of the project itself are not among them. A
// lockfile can hold two versions of one package, for two platforms, and
// pip-audit takes one version of each per file: the second goes to a second
// set. Malformed, empty or unextractable lockfiles return an error rather than
// an empty list.
func pinSets(raw []byte) ([][]string, error) {
	doc, err := tomlread.Parse(raw)
	if err != nil {
		return nil, err
	}
	if len(doc) == 0 {
		return nil, errors.New("empty Python lockfile")
	}
	// uv and Poetry write that list for every project that has something to
	// install: without it, the rest of the file is missing.
	if doc["package"] == nil {
		return nil, errors.New("the Python lockfile has no list of packages")
	}
	entries, whole := doc.Tables("package")
	if !whole {
		return nil, errors.New("package is not a list of tables")
	}
	var sets [][]string
	versions := map[string][]string{}
	for _, entry := range entries {
		source := entry.Table("source")
		if source != nil && (source["editable"] != nil || source["virtual"] != nil || source["directory"] != nil || source.Text("type") == "directory") {
			continue
		}
		name, version := entry.Text("name"), entry.Text("version")
		if name == "" || version == "" || strings.HasPrefix(name, "-") || strings.ContainsAny(name+version, " \t\r\n;,#\\") {
			return nil, errors.New("unreadable package entry in Python lockfile")
		}
		// A build tag (+cu118) names a build of the version advisories speak of.
		version, _, _ = strings.Cut(version, "+")
		name = privtrust.NormalizeName("python", name)
		if slices.Contains(versions[name], version) {
			continue
		}
		at := len(versions[name])
		versions[name] = append(versions[name], version)
		if at == len(sets) {
			sets = append(sets, nil)
		}
		sets[at] = append(sets[at], name+"=="+version)
	}
	return sets, nil
}

// requirements returns the requirements file itself when neither it nor a
// file it includes names a private package, else one file with all their
// lines but those.
func (p *private) requirements(path string) (string, error) {
	if p.names["python"] == nil {
		return path, nil
	}
	var kept []string
	removed := 0
	seen := map[string]bool{}
	var read func(string) error
	read = func(file string) error {
		if seen[file] {
			return nil
		}
		seen[file] = true
		raw, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		// pip joins a line that ends with a backslash with the next one.
		for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\\\n", " "), "\n") {
			line = strings.TrimSpace(line)
			if other, ok := included(line); ok && !strings.Contains(other, "://") {
				if !filepath.IsAbs(other) {
					other = filepath.Join(filepath.Dir(file), other)
				}
				if err := read(other); err != nil {
					return err
				}
				continue
			}
			if p.mentions("python", line) && !strings.HasPrefix(line, "#") {
				removed++
				continue
			}
			kept = append(kept, line)
		}
		return nil
	}
	if err := read(path); err != nil {
		return "", err
	}
	if removed == 0 {
		return path, nil
	}
	p.omitted["python"] += removed
	return p.write("requirements.", "requirements.txt", strings.Join(kept, "\n")+"\n")
}

// included reads the file name of a -r or -c line.
func included(line string) (string, bool) {
	for _, option := range []string{"--requirement", "--constraint", "-r", "-c"} {
		rest, ok := strings.CutPrefix(line, option)
		if !ok {
			continue
		}
		if len(option) > 2 {
			if rest != "" && rest[0] != '=' && rest[0] != ' ' && rest[0] != '\t' {
				continue
			}
		} else if rest != "" && rest[0] == '-' {
			continue
		}
		if at := strings.Index(rest, " #"); at >= 0 {
			rest = rest[:at]
		}
		if at := strings.Index(rest, "\t#"); at >= 0 {
			rest = rest[:at]
		}
		return strings.Trim(strings.TrimLeft(rest, "= \t"), " \t\"'"), true
	}
	return "", false
}

func isRequirementsName(path string) bool {
	name := filepath.Base(path)
	return strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt")
}

// readRegularFile reads a regular file without blocking on a FIFO.
func readRegularFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	return io.ReadAll(f)
}

// requirementLines splits a requirements file into logical lines, joining
// backslash continuations and normalizing CRLF.
func requirementLines(raw []byte) []string {
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	text = strings.ReplaceAll(text, "\\\n", " ")
	return strings.Split(text, "\n")
}

// requirementIncludes returns every local file transitively included by seeds
// via -r/--requirement/-c/--constraint. Remote URLs and unreadable or
// non-regular files return an error.
func requirementIncludes(seeds []string) ([]string, error) {
	seen := map[string]bool{}
	var found []string
	var walk func(string) error
	walk = func(file string) error {
		clean := filepath.Clean(file)
		if seen[clean] {
			return nil
		}
		seen[clean] = true
		raw, err := readRegularFile(clean)
		if err != nil {
			return err
		}
		for _, line := range requirementLines(raw) {
			other, ok := included(strings.TrimSpace(line))
			if !ok {
				continue
			}
			if other == "" || strings.Contains(other, "://") {
				return errors.New("uncacheable requirement include")
			}
			if !filepath.IsAbs(other) {
				other = filepath.Join(filepath.Dir(clean), other)
			}
			other = filepath.Clean(other)
			if !seen[other] {
				found = append(found, other)
			}
			if err := walk(other); err != nil {
				return err
			}
		}
		return nil
	}
	for _, seed := range seeds {
		if err := walk(seed); err != nil {
			return nil, err
		}
	}
	return found, nil
}

// declaresPrivate reports whether the metadata pip would resolve names a
// private package.
func (p *private) declaresPrivate(dir string) bool {
	if p.names["python"] == nil {
		return false
	}
	for _, name := range []string{"pyproject.toml", "setup.cfg", "setup.py"} {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil && !os.IsNotExist(err) {
			return true
		}
		for line := range strings.Lines(string(raw)) {
			// The project may be the private package itself. Its own name is not
			// a question.
			if !strings.HasPrefix(strings.TrimSpace(line), "name") && p.mentions("python", line) {
				return true
			}
		}
	}
	return false
}

func (p *private) write(pattern, name, text string) (string, error) {
	dir, err := os.MkdirTemp(p.dir, pattern)
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, name)
	return path, os.WriteFile(path, []byte(text), 0o600)
}
