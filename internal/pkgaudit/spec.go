package pkgaudit

import (
	"cmp"
	"regexp"
	"strings"
)

// guessEcosystem reads the ecosystem from the form of a package's name.
func guessEcosystem(spec string) string {
	switch {
	case strings.HasPrefix(spec, "@") && strings.Contains(spec, "/"):
		return "npm"
	case strings.Contains(spec, "::"), strings.Contains(spec, "-") && !strings.Contains(spec, "@"):
		return "python"
	case strings.Contains(spec, "/"):
		return "go"
	}
	return "npm"
}

// splitSpec separates name@version. The @ that starts a scope or sits inside
// a URL separates nothing. A name alone asks for the latest version.
func splitSpec(spec string) (name, version string) {
	at := strings.LastIndexByte(spec, '@')
	if at <= 0 {
		return spec, "latest"
	}
	if scheme := strings.Index(spec, "://"); scheme >= 0 && at > scheme {
		return spec, "latest"
	}
	return strings.TrimSpace(spec[:at]), strings.TrimSpace(spec[at+1:])
}

var pythonExtras = regexp.MustCompile(`^\s*\[[^\]]*\]`)

// splitRequirement reads a requirement of pip or uv: a name, its extras, then
// name@version, ==version, a range or nothing, then a marker. A name read with
// any of the rest in it would be no package that anyone knows: no advisory
// would name it, and no list would block it.
func splitRequirement(spec string) (name, version string) {
	whole, _, _ := strings.Cut(spec, ";")
	whole = strings.TrimSpace(whole)
	name = requirementName.FindString(whole)
	if name == "" {
		return splitSpec(spec)
	}
	version = strings.TrimSpace(pythonExtras.ReplaceAllString(whole[len(name):], ""))
	for _, exact := range []string{"@", "===", "=="} {
		if pinned, ok := strings.CutPrefix(version, exact); ok {
			return name, strings.TrimSpace(pinned)
		}
	}
	return name, cmp.Or(version, "latest")
}

// addressed separates what a spec with an address calls the package ("left @
// https://...") from the address, which can hold a credential. It reads the
// whole spec: the address can stand where a version does. The name is empty
// when the address stands alone.
func addressed(ecosystem, spec string) (name string, ok bool) {
	if scpAddress.MatchString(spec) {
		return "", true
	}
	name, beside := strings.TrimSpace(spec), ""
	if name == "" {
		return "", false
	}
	if at := strings.IndexByte(name[1:], '@') + 1; at > 0 {
		name, beside = strings.TrimSpace(name[:at]), strings.TrimSpace(name[at+1:])
	}
	switch {
	case isAddress(ecosystem, name), !strings.HasPrefix(name, "@") && ecosystem == "npm" && strings.Contains(name, "/"):
		return "", true
	case isAddress(ecosystem, beside), ecosystem == "npm" && strings.Contains(beside, "/") && !strings.HasPrefix(beside, "npm:"):
		return name, true
	}
	return "", false
}

var (
	// git@host.example:owner/repository
	scpAddress = regexp.MustCompile(`^[^@/:\s]+@[^@/:\s]+\.[^@/:\s]+:`)
	scheme     = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*):`)
	archive    = regexp.MustCompile(`(?i)\.(tgz|tar|tar\.(gz|bz2|xz)|whl|zip)$`)
)

// isAddress reports whether a word of a spec is a place, not a name or a
// version: a URL, a path, an archive, a protocol of the package manager. npm:
// and catalog: name what the registry has.
func isAddress(ecosystem, word string) bool {
	if strings.Contains(word, "://") || scpAddress.MatchString(word) || word == "." || word == ".." || strings.HasPrefix(word, "file:") {
		return true
	}
	for _, lead := range []string{"/", "./", "../", "~/"} {
		if strings.HasPrefix(word, lead) {
			return true
		}
	}
	if ecosystem != "npm" && ecosystem != "python" {
		return false // a ":" is a part of the name or of the version
	}
	found := scheme.FindStringSubmatch(word)
	return archive.MatchString(word) || found != nil && found[1] != "npm" && found[1] != "catalog" && !strings.HasPrefix(word, found[1]+"::")
}

// ecosystemName is the one name of an ecosystem, whatever tool the caller
// named it after.
func ecosystemName(name string) string {
	switch name {
	case "cargo":
		return "rust"
	case "composer":
		return "php"
	case "pip", "pypi", "uv":
		return "python"
	case "maven", "Maven", "gradle", "java":
		return "java"
	}
	return name
}

// advisoryEcosystem is the name OSV gives an ecosystem.
func advisoryEcosystem(ecosystem string) string {
	switch ecosystem {
	case "python":
		return "PyPI"
	case "php":
		return "Packagist"
	case "rust":
		return "crates.io"
	case "go":
		return "Go"
	case "java":
		return "Maven"
	}
	return ecosystem
}

// purlType is the name a package URL, and so Socket, gives an ecosystem.
func purlType(ecosystem string) string {
	switch ecosystem {
	case "python":
		return "pypi"
	case "rust":
		return "cargo"
	case "go":
		return "golang"
	case "php":
		return "composer"
	}
	return ecosystem
}

// installers are the tools a gate can name as the one that installs. It
// decides which settings select the source: bun installs npm packages and
// reads other files than npm.
var installers = map[string]bool{
	"npm": true, "pnpm": true, "yarn": true, "bun": true, "pip": true, "pip3": true,
	"uv": true, "pipx": true, "cargo": true, "go": true, "composer": true,
}

func defaultInstaller(ecosystem string) string {
	switch ecosystem {
	case "python":
		return "pip"
	case "rust":
		return "cargo"
	case "php":
		return "composer"
	}
	return ecosystem
}
