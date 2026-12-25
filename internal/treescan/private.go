package treescan

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/tomlread"
)

// omittedName stands where a private name stood in a file handed to a scanner.
const omittedName = "safe-private-omitted"

// private keeps the registered private names away from every scanner that
// asks a public service about what it reads (osv-scanner, npm audit,
// pip-audit, the Go tools). The public record of such a name describes another
// package, and the question itself would tell the name.
//
// syft and grype read their own files on this machine and ask nobody: they
// get the project as it is, so that the inventory is complete.
type private struct {
	view    *privtrust.View
	dir     string // where the copies are written, a new private directory
	names   map[string]*regexp.Regexp
	hosts   []string
	files   map[string]publicFile
	omitted map[string]int
}

type publicFile struct {
	path string // what a scanner may read, empty when there is no such copy
	dir  string // the directory of a filtered npm lockfile and its manifest
}

func newPrivate(view *privtrust.View, dir string) *private {
	p := &private{view: view, dir: dir, names: map[string]*regexp.Regexp{}, files: map[string]publicFile{}, omitted: map[string]int{}}
	for _, eco := range []string{"npm", "python", "go", "composer"} {
		var names []string
		for _, registry := range view.Registries(eco) {
			for _, ns := range registry.Namespace {
				names = append(names, namePattern(eco, ns))
			}
		}
		if len(names) == 0 {
			continue
		}
		before := `[^a-z0-9._~-]`
		if eco == "go" {
			before = `[^a-z0-9._~/-]` // a module path is a whole path
		}
		p.names[eco] = regexp.MustCompile(`(?i)(^|` + before + `)(?:` + strings.Join(names, "|") + `)($|[^a-z0-9._~-])`)
	}
	p.hosts = view.NpmHosts()
	return p
}

func namePattern(eco, ns string) string {
	switch eco {
	case "npm":
		// A lockfile writes the slash of a scope as it is, or encoded in a URL.
		scope, name, _ := strings.Cut(ns, "/")
		if name == "*" {
			name = `[a-z0-9._~-]+`
		} else {
			name = regexp.QuoteMeta(name)
		}
		return regexp.QuoteMeta(scope) + `(?:/|%2f)` + name
	case "composer":
		vendor, name, _ := strings.Cut(ns, "/")
		if name == "*" {
			name = `[a-z0-9._-]+`
		} else {
			name = regexp.QuoteMeta(name)
		}
		return regexp.QuoteMeta(vendor) + `(?:/|%2f)` + name
	case "python":
		// PEP 503: a run of -, _ and . is one separator.
		words := strings.FieldsFunc(ns, func(r rune) bool { return r == '-' || r == '_' || r == '.' })
		for i := range words {
			words[i] = regexp.QuoteMeta(words[i])
		}
		return strings.Join(words, `[-_.]+`)
	}
	return regexp.QuoteMeta(ns) + `(?:/[a-z0-9._~+!-]+)*`
}

// registered names the origin and namespaces of every ecosystem, for the cache
// key: they decide what a scanner was shown.
func (p *private) registered() []string {
	var all []string
	for _, eco := range []string{"npm", "python", "go", "composer"} {
		for _, registry := range p.view.Registries(eco) {
			for _, ns := range registry.Namespace {
				all = append(all, eco+" "+registry.Origin+" "+ns)
			}
		}
	}
	return all
}

// inventory returns an SBOM without the private packages. One that is not
// readable is returned as it is: grype says so.
func (p *private) inventory(sbom []byte) []byte {
	kinds := map[string]string{"pkg:npm/": "npm", "pkg:pypi/": "python", "pkg:golang/": "go", "pkg:composer/": "composer"}
	var doc map[string]json.RawMessage
	var components []json.RawMessage
	if len(p.names) == 0 || json.Unmarshal(sbom, &doc) != nil || json.Unmarshal(doc["components"], &components) != nil {
		return sbom
	}
	kept := make([]json.RawMessage, 0, len(components))
	for _, component := range components {
		var c struct{ Purl string }
		_ = json.Unmarshal(component, &c)
		hidden := false
		for prefix, eco := range kinds {
			if name, ok := strings.CutPrefix(c.Purl, prefix); ok {
				name, _, _ = strings.Cut(name, "?")
				hidden = p.starts(eco, strings.ReplaceAll(name, "%40", "@"))
			}
		}
		if !hidden {
			kept = append(kept, component)
		}
	}
	if len(kept) == len(components) {
		return sbom
	}
	doc["components"], _ = json.Marshal(kept)
	out, err := json.Marshal(doc)
	if err != nil {
		return sbom
	}
	return out
}

func (p *private) mentions(eco, text string) bool {
	names := p.names[eco]
	return names != nil && names.MatchString(text)
}

// starts reports whether text begins with a private name, whatever quotes it.
func (p *private) starts(eco, text string) bool {
	names := p.names[eco]
	if names == nil {
		return false
	}
	at := names.FindStringIndex(strings.TrimLeft(text, " \t\"'/"))
	return at != nil && at[0] == 0
}

// scrub removes the names that are left: references to what was removed.
func (p *private) scrub(eco, text string) string {
	// Two names can share the character between them, so one pass is not enough.
	for p.mentions(eco, text) {
		text = p.names[eco].ReplaceAllString(text, "${1}"+omittedName+"${2}")
	}
	return text
}

// lockfileEcosystem names the ecosystem of a lockfile that can hold a private
// name. Nothing can be registered as private in the others.
func lockfileEcosystem(name string) string {
	switch name {
	case "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock":
		return "npm"
	case "uv.lock", "poetry.lock", "Pipfile.lock":
		return "python"
	case "go.mod":
		return "go"
	case "composer.lock":
		return "composer"
	}
	return ""
}

// lockfile returns the file to hand to a scanner that asks a public service:
// the lockfile itself when it names nothing private, else a copy without the
// private packages. ok is false when it names some and no copy could be made.
func (p *private) lockfile(path string) (file publicFile, ok bool) {
	file, seen := p.files[path]
	if !seen {
		file = p.filter(path)
		p.files[path] = file
	}
	return file, file.path != ""
}

func (p *private) filter(path string) publicFile {
	name := filepath.Base(path)
	eco := lockfileEcosystem(name)
	if p.names[eco] == nil {
		return publicFile{path: path}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return publicFile{}
	}
	text := string(raw)
	if name == "package-lock.json" || name == "npm-shrinkwrap.json" {
		return p.filterNpm(path, text)
	}
	if !p.mentions(eco, text) {
		return publicFile{path: path}
	}
	removed := 0
	switch name {
	case "pnpm-lock.yaml", "yarn.lock", "bun.lock":
		text, removed = p.dropEntries(text)
	case "uv.lock", "poetry.lock":
		if text, removed, err = p.dropTables(raw); err != nil {
			return publicFile{}
		}
	case "Pipfile.lock":
		if text, removed, err = p.dropMembers(raw); err != nil {
			return publicFile{}
		}
	case "go.mod":
		text, removed = p.dropModules(text)
	case "composer.lock":
		if text, removed, err = p.dropComposer(raw); err != nil {
			return publicFile{}
		}
	}
	dir, err := os.MkdirTemp(p.dir, "lock.")
	if err != nil {
		return publicFile{}
	}
	// The copy keeps the name: a scanner picks its reader by it.
	out := filepath.Join(dir, name)
	if os.WriteFile(out, []byte(p.scrub(eco, text)), 0o600) != nil {
		return publicFile{}
	}
	p.omitted[eco] += removed
	return publicFile{path: out}
}

// filterNpm leaves npm's own lockfile to the project lane's filter, which
// also removes what only a private package brings.
func (p *private) filterNpm(path, text string) publicFile {
	manifest := filepath.Join(filepath.Dir(path), "package.json")
	if info, err := os.Lstat(manifest); err != nil || !info.Mode().IsRegular() {
		manifest = ""
	} else if raw, err := os.ReadFile(manifest); err == nil {
		text += "\n" + string(raw)
	}
	found := p.mentions("npm", text)
	for _, host := range p.hosts {
		found = found || strings.Contains(strings.ToLower(text), host)
	}
	if !found {
		return publicFile{path: path}
	}
	dir, err := os.MkdirTemp(p.dir, "npm.")
	if err != nil {
		return publicFile{}
	}
	result, err := projectlane.FilterForScan(path, manifest, dir, p.view)
	if err != nil {
		return publicFile{}
	}
	if !result.Filtered {
		return publicFile{path: path}
	}
	out := filepath.Join(dir, filepath.Base(path))
	if out != filepath.Join(dir, "package-lock.json") {
		if os.Rename(filepath.Join(dir, "package-lock.json"), out) != nil {
			return publicFile{}
		}
	}
	p.omitted["npm"] += result.Omitted
	return publicFile{path: out, dir: dir}
}

// dropEntries removes the entries of private packages from a lockfile that is
// indented text, one entry per block: pnpm's, both of Yarn's and Bun's. An
// entry is the line that starts with the name, with the deeper lines under it.
func (p *private) dropEntries(text string) (string, int) {
	var out strings.Builder
	removed, skip, section := 0, -1, ""
	for line := range strings.Lines(text) {
		body := strings.TrimLeft(line, " ")
		indent := len(line) - len(body)
		if skip >= 0 {
			if indent > skip || indent == skip && strings.IndexAny(body, "}]") == 0 || strings.TrimSpace(body) == "" {
				continue
			}
			skip = -1
		}
		if p.starts("npm", body) {
			skip = indent
			// pnpm and Bun name a package again where it is used.
			if section == "packages" || indent == 0 {
				removed++
			}
			continue
		}
		if strings.TrimSpace(body) != "" && (indent == 0 || indent == 2 && strings.HasPrefix(body, `"`)) {
			section, _, _ = strings.Cut(strings.TrimLeft(body, `"`), ":")
			section = strings.TrimSuffix(section, `"`)
		}
		out.WriteString(line)
	}
	return out.String(), removed
}

// dropTables removes the [[package]] tables of private packages from a TOML
// lockfile (uv, Poetry), and the lines that only name one as a dependency.
func (p *private) dropTables(raw []byte) (string, int, error) {
	if _, err := tomlread.Parse(raw); err != nil {
		return "", 0, err
	}
	var out strings.Builder
	removed := 0
	for _, table := range packageTables(string(raw)) {
		if table.pkg {
			doc, err := tomlread.Parse([]byte(table.text))
			if err != nil {
				return "", 0, err
			}
			pkgs, whole := doc.Tables("package")
			if !whole || len(pkgs) != 1 {
				return "", 0, errors.New("lockfile package table could not be parsed")
			}
			if p.starts("python", pkgs[0].Text("name")) {
				removed++
				continue
			}
		}
		names := false // the lines of this table start with the name of a package
		for line := range strings.Lines(table.text) {
			body := strings.TrimSpace(line)
			if strings.HasPrefix(body, "[") {
				names = body == "[package.dependencies]"
			}
			if names && p.starts("python", body) || inlineDepMentions(body, p) {
				continue
			}
			out.WriteString(line)
		}
	}
	result := out.String()
	if removed > 0 && strings.TrimSpace(result) == "" {
		result = "package = []\n"
	}
	return result, removed, nil
}

func inlineDepMentions(body string, p *private) bool {
	if !strings.HasPrefix(body, "{") {
		return false
	}
	rest := strings.TrimSpace(body[1:])
	rest, ok := strings.CutPrefix(rest, "name")
	if !ok {
		return false
	}
	rest = strings.TrimSpace(rest)
	rest, ok = strings.CutPrefix(rest, "=")
	if !ok {
		return false
	}
	return p.starts("python", strings.TrimSpace(rest))
}

// dropMembers removes the private packages of a Pipfile.lock.
func (p *private) dropMembers(raw []byte) (string, int, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", 0, err
	}
	removed := 0
	for section, value := range doc {
		var packages map[string]json.RawMessage
		if section == "_meta" || json.Unmarshal(value, &packages) != nil {
			continue
		}
		for name := range packages {
			if p.starts("python", name) {
				delete(packages, name)
				removed++
			}
		}
		text, err := json.Marshal(packages)
		if err != nil {
			return "", 0, err
		}
		doc[section] = text
	}
	text, err := json.Marshal(doc)
	return string(text), removed, err
}

// dropComposer removes the private packages from a composer.lock and strips
// references to them from the dependency maps of the remaining packages.
func (p *private) dropComposer(raw []byte) (string, int, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
		return "", 0, errors.New("composer.lock is not a JSON object")
	}
	removed := 0
	for _, section := range []string{"packages", "packages-dev"} {
		rawList, ok := doc[section]
		if !ok || bytes.Equal(bytes.TrimSpace(rawList), []byte("null")) {
			continue
		}
		var entries []json.RawMessage
		if err := json.Unmarshal(rawList, &entries); err != nil {
			return "", 0, err
		}
		kept := make([]json.RawMessage, 0, len(entries))
		for _, entry := range entries {
			var pkg map[string]any
			if err := json.Unmarshal(entry, &pkg); err != nil || pkg == nil {
				return "", 0, errors.New("composer.lock package is not a JSON object")
			}
			name, _ := pkg["name"].(string)
			if p.starts("composer", name) {
				removed++
				continue
			}
			changed := false
			for _, depKey := range []string{"require", "require-dev", "replace", "provide", "conflict", "suggest"} {
				if deps, ok := pkg[depKey].(map[string]any); ok {
					for k := range deps {
						if p.starts("composer", k) {
							delete(deps, k)
							changed = true
						}
					}
				}
			}
			if changed {
				var err error
				if entry, err = json.Marshal(pkg); err != nil {
					return "", 0, err
				}
			}
			kept = append(kept, entry)
		}
		encoded, err := json.Marshal(kept)
		if err != nil {
			return "", 0, err
		}
		doc[section] = encoded
	}
	text, err := json.Marshal(doc)
	return string(text), removed, err
}

// dropModules removes the lines of a go.mod that name a private module. The
// module line stays, without its name.
func (p *private) dropModules(text string) (string, int) {
	var out strings.Builder
	removed := 0
	for line := range strings.Lines(text) {
		body := strings.TrimSpace(line)
		if strings.HasPrefix(body, "module") || !p.mentions("go", body) {
			out.WriteString(line)
			continue
		}
		if p.starts("go", strings.TrimPrefix(body, "require ")) && !strings.Contains(body, "=>") {
			removed++
		}
	}
	return out.String(), removed
}

// table is one top-level piece of a TOML lockfile.
type table struct {
	pkg  bool // [[package]], with the tables under it
	text string
}

func packageTables(text string) []table {
	tables := []table{{}}
	for line := range strings.Lines(text) {
		head := strings.TrimSpace(line)
		if head == "[[package]]" || strings.HasPrefix(head, "[[package]] ") || strings.HasPrefix(head, "[[package]]#") || strings.HasPrefix(head, "[[package]]\t") {
			tables = append(tables, table{pkg: true})
		} else if strings.HasPrefix(head, "[") && tables[len(tables)-1].pkg &&
			!strings.HasPrefix(head, "[package.") && !strings.HasPrefix(head, "[[package.") {
			tables = append(tables, table{})
		}
		tables[len(tables)-1].text += line
	}
	return tables
}
