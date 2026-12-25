//go:build linux

package cargo

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/tomlread"
)

// project is what cargo reads to decide which crates a command needs: the
// manifests of the workspace and of each package a path leads to.
type project struct {
	// dir is where cargo runs, root the directory of the workspace and of
	// Cargo.lock, and at the manifest of the package the command is about.
	dir, root, at string
	// manifests are the content of each Cargo.toml by its directory. All paths
	// are physical.
	manifests map[string][]byte
	// workspace is that table of the root's manifest.
	workspace tomlread.Table
	// configs are the configuration files that cargo reads and that are not the
	// operator's own, the nearest first.
	configs []string
	// toolchain is the file that names rustup's toolchain, "" without one.
	toolchain string
}

const manifestName = "Cargo.toml"

// errNone says that cargo has no project here, and says so better itself.
var errNone = errors.New("no Cargo.toml")

// findProject finds the project of a command as cargo does. own is the
// directory of the operator's own configuration.
func findProject(dir, manifest, own string) (*project, error) {
	p := &project{manifests: map[string][]byte{}}
	var err error
	if p.dir, err = physical(dir); err != nil {
		return nil, errNone
	}
	if manifest != "" {
		if !filepath.IsAbs(manifest) {
			manifest = p.dir + "/" + manifest
		}
		if filepath.Base(manifest) != manifestName || !lane.Exists(manifest) {
			return nil, errNone
		}
		if p.at, err = physical(filepath.Dir(manifest)); err != nil {
			return nil, errNone
		}
	} else {
		for p.at = p.dir; !lane.Exists(p.at + "/" + manifestName); p.at = filepath.Dir(p.at) {
			if p.at == "/" {
				return nil, errNone
			}
		}
	}
	if p.root, err = rootOf(p.at); err != nil {
		return nil, err
	}
	if err := p.gather(p.root, p.at); err != nil {
		return nil, err
	}
	p.configs, p.toolchain = configsOf(p.dir, own), toolchainOf(p.dir)
	return p, nil
}

func physical(dir string) (string, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(dir)
}

func readManifest(dir string) ([]byte, tomlread.Table, error) {
	raw, err := lane.ReadFile(dir + "/" + manifestName)
	if err != nil {
		return nil, nil, err
	}
	doc, err := tomlread.Parse(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("%s/%s: %w", dir, manifestName, err)
	}
	return raw, doc, nil
}

// rootOf is the workspace a package belongs to.
func rootOf(dir string) (string, error) {
	_, doc, err := readManifest(dir)
	if err != nil {
		return "", err
	}
	if doc.Table("workspace") != nil {
		return dir, nil
	}
	if named := doc.Table("package").Text("workspace"); named != "" {
		return physical(join(dir, named))
	}
	for above := filepath.Dir(dir); ; above = filepath.Dir(above) {
		if lane.Exists(above + "/" + manifestName) {
			_, doc, err := readManifest(above)
			if err != nil {
				return "", err
			}
			if workspace := doc.Table("workspace"); workspace != nil {
				if excluded(above, workspace, dir) {
					return dir, nil
				}
				return above, nil
			}
		}
		if above == "/" {
			return dir, nil
		}
	}
}

// excluded reports whether a workspace leaves a package out: a member is in
// whatever exclude says.
func excluded(root string, workspace tomlread.Table, dir string) bool {
	out, _ := workspace.Strings("exclude")
	if !slices.ContainsFunc(out, func(path string) bool { return within(dir, join(root, path)) }) {
		return false
	}
	members, _ := workspace.Strings("members")
	return !slices.ContainsFunc(members, func(path string) bool { return within(dir, join(root, path)) })
}

func join(dir, path string) string {
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	return filepath.Join(dir, path)
}

func within(path, dir string) bool { return path == dir || strings.HasPrefix(path, dir+"/") }

// tooMany ends the search in a project that leads everywhere.
const tooMany = 5000

// gather reads the manifests of directories, of the workspace's members and of
// every package that a path of one of them leads to. One too many does no harm.
func (p *project) gather(next ...string) error {
	for len(next) > 0 {
		dir := next[0]
		next = next[1:]
		if _, known := p.manifests[dir]; known {
			continue
		}
		if len(p.manifests) == tooMany {
			return errors.New("the project has too many packages")
		}
		raw, doc, err := readManifest(dir)
		if err != nil {
			return err
		}
		p.manifests[dir] = raw
		var paths []string
		if dir == p.root {
			p.workspace = doc.Table("workspace")
			members, ok := doc.Table("workspace").Strings("members")
			if !ok {
				return errors.New("workspace.members is not a list of paths")
			}
			for _, member := range members {
				found, err := filepath.Glob(join(dir, member))
				if err != nil {
					return fmt.Errorf("the member %q", member)
				}
				paths = append(paths, found...)
			}
		}
		for _, path := range pathsOf(doc) {
			paths = append(paths, join(dir, path))
		}
		if !within(dir, p.root) || excluded(p.root, p.workspace, dir) {
			// A package of another workspace takes what it inherits from there.
			if root, err := rootOf(dir); err == nil {
				paths = append(paths, root)
			}
		}
		for _, path := range paths {
			real, err := physical(path)
			if err != nil || !lane.Exists(real+"/"+manifestName) {
				continue // cargo says what is wrong with it
			}
			next = append(next, real)
		}
	}
	return nil
}

// pathsOf are the directories that the dependencies of a manifest name.
func pathsOf(doc tomlread.Table) (paths []string) {
	var walk func(value any, inside bool)
	walk = func(value any, inside bool) {
		table, ok := value.(tomlread.Table)
		if !ok {
			return
		}
		for key, value := range table {
			if text, ok := value.(string); ok && inside && key == "path" {
				paths = append(paths, text)
			}
			walk(value, inside || strings.HasSuffix(key, "dependencies") || key == "patch" || key == "replace")
		}
	}
	walk(doc, false)
	slices.Sort(paths)
	return slices.Compact(paths)
}

// state names every manifest and configuration file with its content, relative
// to the root, so that the state of two checkouts can be compared.
func (p *project) state() (lines []string) {
	add := func(kind, at string, raw []byte) {
		rel, err := filepath.Rel(p.root, at)
		if err != nil {
			rel = at
		}
		lines = append(lines, kind+" "+strconv.Quote(rel)+" "+lane.Digest(raw))
	}
	for dir, raw := range p.manifests {
		add("manifest", dir, raw)
	}
	for _, file := range append(slices.Clone(p.configs), p.toolchain) {
		if file == "" {
			continue
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			raw = []byte(err.Error())
		}
		add("configuration", file, raw)
	}
	slices.Sort(lines)
	return lines
}

// --- the copy ------------------------------------------------------------------

// copyTo lays the project out below base, each directory at its own path: the
// manifests are copies that cargo may write, and the rest are links, which
// cargo only looks at to find a package's targets.
func (p *project) copyTo(base string) error {
	real := map[string]bool{p.dir: true}
	for dir := range p.manifests {
		for at := dir; at != "/"; at = filepath.Dir(at) {
			real[at] = true
		}
	}
	for dir := range real {
		if err := os.MkdirAll(base+dir, 0o700); err != nil {
			return err
		}
	}
	var fill func(dir string) error
	fill = func(dir string) error {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			name := entry.Name()
			from, to := dir+"/"+name, base+dir+"/"+name
			switch {
			case slices.Contains([]string{manifestName, lockName, ".cargo", ".git", "target"}, name):
			case real[from]:
				if p.manifests[from] == nil {
					if err := fill(from); err != nil {
						return err
					}
				}
			case strings.HasPrefix(name, "rust-toolchain"):
				if raw, err := lane.ReadFile(from); err == nil {
					if err := lane.WriteFile(to, raw); err != nil {
						return err
					}
				}
			default:
				if err := os.Symlink(from, to); err != nil && !os.IsExist(err) {
					return err
				}
			}
		}
		return nil
	}
	for dir, raw := range p.manifests {
		if err := lane.WriteFile(base+dir+"/"+manifestName, raw); err != nil {
			return err
		}
		if err := fill(dir); err != nil {
			return err
		}
	}
	return nil
}

// quote writes a string of TOML.
func quote(text string) string {
	var out strings.Builder
	out.WriteByte('"')
	for _, r := range text {
		switch {
		case r == '"' || r == '\\':
			out.WriteString("\\" + string(r))
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&out, "\\u%04X", r)
		default:
			out.WriteRune(r)
		}
	}
	out.WriteByte('"')
	return out.String()
}
