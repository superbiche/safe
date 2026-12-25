package pkgaudit

import (
	"cmp"
	"net/url"
	"os"
	"slices"
	"strings"
	"unicode"
)

// A resolution is the versions the package manager would install. It is not
// known (ok is false) when safe cannot say so exactly: the audit is then of
// the package, and never clean.
type resolution struct {
	ok       bool
	versions []string
	method   string
	source   string
	asked    string // the range or the tag that was read
	// scripts says whether the first version declares install scripts, nil
	// when no document of the registry said so.
	scripts *bool
}

func (r resolution) primary() string {
	if len(r.versions) == 0 {
		return ""
	}
	return r.versions[0]
}

// single is the one version an approval or a grant can name, empty when the
// command can install several.
func (r resolution) single() string {
	if !r.ok || len(r.versions) != 1 {
		return ""
	}
	return r.versions[0]
}

// maxVersions is how many versions one command can bring in before safe says
// that it no longer understands what the package manager will do.
const maxVersions = 4

func (a *Auditor) resolve(q *question) resolution {
	if q.addressed {
		return resolution{}
	}
	if q.version != "" && q.version != "latest" && exactVersion(q.ecosystem, q.version) {
		version := q.version
		if q.ecosystem == "npm" {
			// npm accepts a "v" there, and its registry has none.
			version = strings.TrimPrefix(version, "v")
		}
		return resolution{ok: true, versions: []string{version}, method: "exact"}
	}
	var r resolution
	name := url.PathEscape(q.name)
	switch q.ecosystem {
	case "npm":
		r = a.resolveNpm(q)
	case "python":
		r = a.resolveLatest(q, len(q.sources) > 0, "pypi.org", "https://pypi.org/pypi/"+name+"/json", func(d any) string {
			return text(member(d, "info", "version"))
		})
	case "rust":
		r = a.resolveLatest(q, len(q.sources) > 0, "crates.io", "https://crates.io/api/v1/crates/"+name, func(d any) string {
			return cmp.Or(text(member(d, "crate", "max_stable_version")), text(member(d, "crate", "newest_version")))
		})
	case "php":
		r = a.resolveLatest(q, len(q.sources) > 0, "packagist.org", "https://repo.packagist.org/p2/"+q.name+".json", func(d any) string {
			releases := list(member(d, "packages", q.name))
			if len(releases) == 0 {
				return ""
			}
			return strings.TrimPrefix(text(member(releases[0], "version")), "v")
		})
	case "go":
		r = a.resolveLatest(q, len(q.sources) > 0 || !q.selection.publicGoProxy(), "proxy.golang.org", "https://proxy.golang.org/"+proxyPath(q.name)+"/@latest", func(d any) string {
			return text(member(d, "Version"))
		})
	}
	// A registry can write anything as a version.
	r.ok = r.ok && len(r.versions) <= maxVersions &&
		!slices.ContainsFunc(r.versions, func(v string) bool { return !exactVersion(q.ecosystem, v) })
	if !r.ok {
		return resolution{method: r.method, source: r.source, asked: r.asked}
	}
	return r
}

// proxyPath writes a module path as a module proxy wants it: a capital letter
// is "!" and the small one.
func proxyPath(module string) string {
	var b strings.Builder
	for _, r := range module {
		if unicode.IsUpper(r) {
			b.WriteByte('!')
			r = unicode.ToLower(r)
		}
		b.WriteRune(r)
	}
	return b.String()
}

// resolveLatest asks the ecosystem's public registry for the latest version.
// It cannot answer for another source, nor for a range.
func (a *Auditor) resolveLatest(q *question, elsewhere bool, source, address string, version func(any) string) resolution {
	if elsewhere || len(q.selection.registry) > 0 || q.version != "" && q.version != "latest" {
		return resolution{}
	}
	raw, err := a.download("-fsS", "--max-time", "5", address)
	if err != nil {
		return resolution{}
	}
	document, _ := decode(raw)
	latest := version(document)
	return resolution{ok: latest != "", versions: []string{latest}, method: "registry-latest", source: source}
}

func (a *Auditor) resolveNpm(q *question) resolution {
	unversioned := q.version == "" || q.version == "latest"
	manifest := readJSON(q.selection.project("package.json"))
	if mentions := overrideMentions(member(manifest, "overrides"), q.name); mentions > 0 {
		// An override can bring in any version, or another package. Only a
		// single exact one says what npm will do.
		if pin := overridePin(manifest, q.name); unversioned && mentions == 1 && exactVersion("npm", pin) {
			return resolution{ok: true, versions: []string{pin}, method: "override-pin", source: "package.json overrides", asked: pin}
		}
		return resolution{}
	}
	registry := q.selection.npmRegistry(q.name)
	if !strings.HasPrefix(registry, "http://") && !strings.HasPrefix(registry, "https://") {
		return resolution{}
	}
	raw, err := a.downloadURL(registry+"/"+strings.ReplaceAll(q.name, "/", "%2F"),
		"-fsS", "--max-time", "5", "-H", "Accept: application/vnd.npm.install-v1+json")
	if err != nil {
		return resolution{}
	}
	document, _ := decode(raw)
	tags, _ := member(document, "dist-tags").(map[string]any)
	versions, _ := member(document, "versions").(map[string]any)
	p := packument{Tags: tags, Versions: versions}
	r := resolution{source: canonicalSource(registry), method: "dist-tag"}
	var ranges []string
	tag := cmp.Or(q.distTag, "latest")
	switch {
	case !unversioned && p.tag(q.version) != "":
		tag = q.version
	case !unversioned:
		r.method, ranges = "range", []string{q.version}
	case q.op == "update":
		// Without a range the update acts as an install.
		if ranges = projectRanges(manifest, q.selection, q.name); len(ranges) > 0 {
			r.method = "project-range"
		}
	}
	if len(ranges) == 0 {
		r.asked = tag
		if version := p.tag(tag); version != "" {
			r.versions = []string{version}
		}
	} else {
		r.asked = strings.Join(ranges, ", ")
		for _, text := range ranges {
			bounds, ok := npmRange(text)
			version := ""
			if ok {
				version = p.pick(bounds)
			}
			if version == "" {
				return r
			}
			if !slices.Contains(r.versions, version) {
				r.versions = append(r.versions, version)
			}
		}
	}
	r.ok = len(r.versions) > 0
	if release, isObject := versions[r.primary()].(map[string]any); isObject {
		scripts := release["hasInstallScript"] == true
		r.scripts = &scripts
	}
	return r
}

// readJSON reads a file of a project, nil when it is not one document.
func readJSON(path string) any {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	document, err := decode(raw)
	if err != nil {
		return nil
	}
	return document
}

// overrideMentions counts the keys of the overrides, at any depth, that are
// about a package: its name, or its name and a version.
func overrideMentions(value any, name string) int {
	n := 0
	switch value := value.(type) {
	case map[string]any:
		for key, inner := range value {
			if key == name || strings.HasPrefix(key, name+"@") {
				n++
			}
			n += overrideMentions(inner, name)
		}
	case []any:
		for _, inner := range value {
			n += overrideMentions(inner, name)
		}
	}
	return n
}

var manifestDependencies = []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"}

// overridePin is the version a top-level override gives. A dependency of the
// project that asks for another one makes npm refuse the install.
func overridePin(manifest any, name string) string {
	pin := text(member(manifest, "overrides", name))
	for _, group := range manifestDependencies {
		if declared := member(manifest, group, name); declared != nil && declared != any(pin) {
			return ""
		}
	}
	return pin
}

// projectRanges are the ranges a project has for a package: its own, and those
// of the packages its lockfile holds.
func projectRanges(manifest any, s selection, name string) []string {
	var ranges []string
	add := func(value any) {
		if text, ok := value.(string); ok && text != "" {
			ranges = append(ranges, text)
		}
	}
	for _, group := range manifestDependencies {
		add(member(manifest, group, name))
	}
	for _, file := range []string{"npm-shrinkwrap.json", "package-lock.json"} {
		if !isFile(s.project(file)) {
			continue
		}
		entries, _ := member(readJSON(s.project(file)), "packages").(map[string]any)
		for _, entry := range entries {
			for _, group := range manifestDependencies[:3] {
				add(member(entry, group, name))
			}
		}
		break
	}
	slices.Sort(ranges)
	return slices.Compact(ranges)
}
