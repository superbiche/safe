package misegate

import (
	"regexp"
	"strings"
)

// ecosystem is the advisory ecosystem of a registry backend.
func ecosystem(backend string) (string, bool) {
	switch backend {
	case "npm":
		return "npm", true
	case "pipx", "pip":
		return "python", true
	case "cargo":
		return "rust", true
	case "go":
		return "go", true
	}
	return "", false
}

// releaseBackend is true for backends that fetch a release binary. They have
// no advisory source, but mise verifies the asset itself (checksums, and
// signatures or attestations where the publisher provides them), so they
// share one notice per command. Plugin backends (asdf, vfox) run arbitrary
// code and keep a notice each.
func releaseBackend(backend string) bool {
	switch backend {
	case "aqua", "github", "gitlab", "forgejo", "http", "s3", "packslip":
		return true
	}
	return false
}

// neutral are the tool options that change neither the source nor the
// content of what is installed. Every other option can: mise passes some of
// them straight to the installer (npm_args, install_env...), and
// package_manager selects npm, pnpm or bun, which read different sources.
// allow_low_downloads only lifts the installer's own download-count check;
// safe's audit still judges the package. Its siblings are not neutral:
// allow_builds runs dependency build scripts, allow_exotic_deps admits
// sources outside the registry, trust_policy_excludes weakens the
// installer's trust policy.
var neutral = words("bin_path exe strip_components platform version_prefix os arch depends allow_low_downloads")

// offender is the first option key in a comma-separated list that is not
// neutral, "" when all are. One space on each side of a key is mise's
// bracket syntax. The bracket, configured and command-line options all go
// through here, so their classifications cannot drift.
func offender(opts string) string {
	for _, entry := range strings.Split(opts, ",") {
		if entry == "" {
			continue
		}
		key, _, _ := strings.Cut(entry, "=")
		key = strings.TrimPrefix(key, " ")
		key = strings.TrimSuffix(key, " ")
		if !neutral[key] {
			return key
		}
	}
	return ""
}

// stripOptions takes the bracket options out of a spec
// (npm:prettier[platform=linux]@3 is npm:prettier@3) and returns the first
// option that is not neutral. Only a version may follow the brackets.
func stripOptions(spec string) (stripped, offending string, ok bool) {
	head, tail, found := strings.Cut(spec, "[")
	if !found {
		return spec, "", true
	}
	opts, tail, found := strings.Cut(tail, "]")
	if !found || (tail != "" && !strings.HasPrefix(tail, "@")) {
		return "", "", false
	}
	return head + tail, offender(opts), true
}

// scopedVersion is true for @scope/name@version: an npm scope starts with
// @, so the version separator is the last @ after the scope.
func scopedVersion(s string) bool {
	if !strings.HasPrefix(s, "@") {
		return false
	}
	slash := strings.Index(s, "/")
	return slash > 0 && strings.Contains(s[slash+1:], "@")
}

// splitLast splits name@version on the last @, keeping a leading scope.
func splitLast(s string) (name, version string, versioned bool) {
	if scopedVersion(s) || (strings.Contains(s, "@") && !strings.HasPrefix(s, "@")) {
		at := strings.LastIndex(s, "@")
		return s[:at], s[at+1:], true
	}
	return s, "", false
}

// specName drops the version of a spec and keeps its backend.
func specName(spec string) string {
	backend, rest := "", spec
	if b, r, ok := strings.Cut(spec, ":"); ok {
		backend, rest = b+":", r
	}
	name, _, _ := splitLast(rest)
	return backend + name
}

// exactPin is a version mise cannot move: 3 or 3.1 float, 3.1.4 does not.
var exactPin = regexp.MustCompile(`\Av?[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?\z`)

// sourceBearing is true when a registry backend spec fetches from somewhere
// else: git+ and URL forms, the pipx owner/repo GitHub shorthand, a slashed
// cargo name, an unscoped slashed npm name. A Go module path is the registry
// identity and keeps its slashes.
func sourceBearing(backend, rest string) bool {
	if strings.HasPrefix(rest, "git+") || strings.Contains(rest, "://") {
		return true
	}
	switch backend {
	case "pipx", "pip", "cargo":
		return strings.Contains(rest, "/")
	case "npm":
		return strings.Contains(rest, "/") && !strings.HasPrefix(rest, "@")
	}
	return false
}

// pipxIndexURL is the index mise gives pipx or uv for its pipx.registry_url
// setting (get_index_url in mise's src/backend/pipx.rs). The setting is a
// {}-templated listing URL; the installer receives the PEP 503 /simple
// endpoint, which is the source the audit judges.
func pipxIndexURL(setting string) string {
	url := strings.ReplaceAll(setting, "{}", "")
	url = strings.TrimRight(url, "/")
	if strings.Contains(url, "pypi.org") {
		if strings.Contains(url, "/pypi/") {
			if m := pypiTail.FindStringSubmatch(url); m != nil {
				url = m[1] + "/simple"
			}
		} else if !strings.HasSuffix(url, "/simple") {
			if at := strings.Index(url, "/simple"); at >= 0 {
				url = url[:at]
			}
			url = strings.TrimRight(url, "/") + "/simple"
		}
		return url
	}
	if strings.HasSuffix(url, "/json") {
		return strings.ReplaceAll(url, "/json", "/simple")
	}
	if !strings.HasSuffix(url, "/simple") {
		url += "/simple"
	}
	return url
}

var pypiTail = regexp.MustCompile(`\A(.*)/pypi/[^/]*/(json|simple)\z`)
