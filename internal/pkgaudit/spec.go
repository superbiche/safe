package pkgaudit

import "strings"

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

// addressed separates what a spec with an address calls the package ("left @
// https://...") from the address, which can hold a credential. The name is
// empty when the address stands alone.
func addressed(spec string) (name string, ok bool) {
	scheme := strings.Index(spec, "://")
	if scheme < 0 {
		return "", false
	}
	if at := strings.IndexByte(spec[1:scheme], '@') + 1; at > 0 {
		name = strings.TrimSpace(spec[:at])
	}
	return name, true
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
