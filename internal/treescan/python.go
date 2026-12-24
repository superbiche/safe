package treescan

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/discovery"
	"github.com/superbiche/safe/internal/privtrust"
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
		for _, pins := range pinSets(string(raw)) {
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
// set.
func pinSets(text string) [][]string {
	var sets [][]string
	versions := map[string][]string{}
	for _, table := range packageTables(text) {
		if !table.pkg {
			continue
		}
		name, version := strings.Trim(table.value("name"), `"`), strings.Trim(table.value("version"), `"`)
		source := table.value("source")
		if name == "" || version == "" || strings.ContainsAny(name+version, " ;,#\\") ||
			strings.HasPrefix(source, "{ editable") || strings.HasPrefix(source, "{ virtual") || strings.HasPrefix(source, "{ directory") {
			continue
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
	return sets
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
		if rest, ok := strings.CutPrefix(line, option); ok {
			rest, _, _ = strings.Cut(rest, " #")
			return strings.Trim(strings.TrimLeft(rest, "= \t"), " \t\"'"), true
		}
	}
	return "", false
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
