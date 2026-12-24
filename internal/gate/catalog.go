package gate

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"

	"github.com/superbiche/safe/internal/yamlsubset"
)

// A catalog is the list of versions that the root of a workspace declares.
// "pkg@catalog:" or "pkg@catalog:<name>" takes the version from there, and the
// auditor cannot read that. So the word is replaced by the version or range
// the entry names. Whatever cannot be read for certain stays as it is, and the
// audit refuses it.

// The range of a registry, or an alias of a package of one.
var catalogVersion = regexp.MustCompile(`^([0-9A-Za-z.*+^~<>=| -]+|npm:.*)$`)

func (g *Gate) catalogSpec(tool, word string) string {
	at := strings.LastIndex(word, "@catalog:")
	if at <= 0 || word[:at] == "@" || strings.Contains(word[:at], " ") {
		return word
	}
	name, catalog := word[:at], word[at+len("@catalog:"):]
	dir, err := physical(g.ProjectDir())
	if err != nil {
		return word
	}
	version := ""
	switch tool {
	case "pnpm":
		version = pnpmCatalogEntry(dir, catalog, name)
	case "bun":
		version = bunCatalogEntry(dir, catalog, name)
	}
	if !catalogVersion.MatchString(version) {
		return word
	}
	return name + "@" + version
}

// upward are a directory and those above it, the nearest first.
func upward(dir string) []string {
	dirs := []string{dir}
	for dir != "/" {
		dir = or(dir[:strings.LastIndexByte(dir, '/')], "/")
		dirs = append(dirs, dir)
	}
	return dirs
}

func pnpmCatalogEntry(dir, catalog, name string) string {
	for _, dir := range upward(dir) {
		// The nearest one is the root of the workspace.
		if raw, err := os.ReadFile(dir + "/pnpm-workspace.yaml"); err == nil {
			return workspaceCatalog(raw, catalog, name)
		}
	}
	return ""
}

// workspaceCatalog is an entry of a pnpm-workspace.yaml. "catalog" is another
// spelling of the catalog "default". A file that YAML readers could read in
// different ways has none.
func workspaceCatalog(raw []byte, catalog, name string) string {
	documents, err := yamlsubset.Parse(raw)
	if err != nil || len(documents) != 1 {
		return ""
	}
	file := documents[0]
	if catalog == "" || catalog == "default" {
		if version := file.Get("catalog", name).String(); version != "" {
			return version
		}
		catalog = "default"
	}
	return file.Get("catalogs", catalog, name).String()
}

// bunCatalogEntry reads the manifest of the workspace's root. bun ignores the
// catalog of a member, and which manifest above is the root depends on globs
// the gate does not read. So every manifest that could be it must name the
// same version.
func bunCatalogEntry(dir, catalog, name string) string {
	var roots []map[string]any
	var nearest map[string]any
	for _, dir := range upward(dir) {
		raw, err := os.ReadFile(dir + "/package.json")
		if err != nil {
			continue
		}
		var manifest map[string]any
		if json.Unmarshal(raw, &manifest) != nil || manifest == nil {
			// bun reads comments and trailing commas. This could be the root.
			return ""
		}
		root := manifest["workspaces"] != nil
		if nearest == nil {
			nearest = manifest
			if !root && (manifest["catalog"] != nil || manifest["catalogs"] != nil) {
				roots = append(roots, manifest)
			}
		}
		if root {
			roots = append(roots, manifest)
		}
	}
	declared := false
	version := ""
	for i, manifest := range roots {
		declared = declared || manifest["workspaces"] != nil
		entry := manifestCatalog(manifest, catalog, name)
		if i > 0 && entry != version {
			return ""
		}
		version = entry
	}
	if !declared {
		// bun takes no catalog without a workspace.
		return ""
	}
	return version
}

// manifestCatalog is the entry of one package.json, at its top level or under
// "workspaces". Nothing, when the two differ.
func manifestCatalog(manifest map[string]any, catalog, name string) string {
	version := ""
	for _, holder := range []any{manifest, manifest["workspaces"]} {
		list := Member(holder, "catalog")
		if catalog != "" {
			list = Member(holder, "catalogs", catalog)
		}
		entry, _ := Member(list, name).(string)
		if entry == "" {
			continue
		}
		if version != "" && entry != version {
			return ""
		}
		version = entry
	}
	return version
}
