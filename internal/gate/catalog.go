package gate

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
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
			return workspaceCatalog(string(raw), catalog, name)
		}
	}
	return ""
}

// workspaceCatalog reads an entry of a pnpm-workspace.yaml laid out as pnpm
// writes it: nested keys, one per line. In any other layout (flow maps,
// anchors) it finds nothing.
func workspaceCatalog(text, catalog, name string) string {
	if catalog == "" {
		catalog = "default"
	}
	section, current := "", ""
	outer, inner := -1, -1
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimRight(line, " \t\r")
		body := strings.TrimLeft(line, " ")
		if body == "" || body[0] == '#' || body[0] == '\t' {
			continue
		}
		indent := len(line) - len(body)
		key, value, ok := yamlPair(body)
		if indent == 0 {
			section, current, outer, inner = "", "", -1, -1
			if ok && value == "" {
				section = key
			}
			continue
		}
		if outer < 0 {
			outer = indent
		}
		switch {
		case section == "catalog" && indent == outer:
			if ok && catalog == "default" && key == name {
				return value
			}
		case section == "catalogs" && indent == outer:
			current, inner = "", -1
			if ok && value == "" {
				current = key
			}
		case section == "catalogs" && current == catalog:
			if inner < 0 {
				inner = indent
			}
			if ok && indent == inner && key == name {
				return value
			}
		}
	}
	return ""
}

// yamlPair splits "key: value", either of them quoted or not.
func yamlPair(text string) (key, value string, ok bool) {
	rest := ""
	if quote := text[0]; quote == '"' || quote == '\'' {
		end := strings.IndexByte(text[1:], quote)
		if end < 0 {
			return "", "", false
		}
		key, rest = text[1:end+1], strings.TrimLeft(text[end+2:], " \t")
		if !strings.HasPrefix(rest, ":") {
			return "", "", false
		}
		rest = rest[1:]
	} else {
		at := strings.Index(text+" ", ": ")
		if at < 0 {
			return "", "", false
		}
		key, rest = strings.TrimRight(text[:at], " \t"), text[at+1:]
	}
	if rest != "" && rest[0] != ' ' && rest[0] != '\t' {
		return "", "", false
	}
	value = strings.TrimSpace(rest)
	if value != "" && (value[0] == '"' || value[0] == '\'') {
		value, _, _ = strings.Cut(value[1:], value[:1])
		return key, value, true
	}
	if strings.HasPrefix(value, "#") {
		value = ""
	}
	value, _, _ = strings.Cut(value, " #")
	return key, strings.TrimSpace(value), true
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
