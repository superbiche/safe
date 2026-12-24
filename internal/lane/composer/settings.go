//go:build linux

package composer

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// settings is what the project and the operator told Composer, as far as it
// changes what is installed.
type settings struct {
	allow               []allowance
	optimize, noPlugins bool
	// plugins are the ones that would run, and that the lane's list has.
	plugins []string
}

// free are the settings under "config" that cannot change which bytes are
// installed, or that the lane's own environment and options decide. Of any
// other one the lane knows no effect, so the project keeps today's gate.
var free = map[string]bool{}

func init() {
	for _, name := range strings.Fields(`process-timeout use-include-path allow-plugins use-parent-dir audit policy notify-on-install
		github-protocols gitlab-protocol cache-dir data-dir cache-files-dir cache-repo-dir cache-vcs-dir cache-read-only bin-compat discard-changes
		autoloader-suffix sort-packages optimize-autoloader strict-psr-autoloader classmap-authoritative apcu-autoloader prepend-autoloader
		update-with-minimal-changes bitbucket-expose-hostname github-expose-hostname store-auths platform archive-format archive-dir
		htaccess-protect use-github-api platform-check bump-after-update allow-missing-requirements home
		bitbucket-oauth github-oauth gitlab-oauth gitlab-token http-basic bearer forgejo-token custom-headers`) {
		free[name] = true
	}
}

// usual are the settings that are harmless with these values only.
var usual = map[string]func(any) bool{
	"vendor-dir":          func(v any) bool { return v == "vendor" || v == "./vendor" || v == "vendor/" },
	"bin-dir":             func(v any) bool { return v == "vendor/bin" || v == "./vendor/bin" || v == "vendor/bin/" },
	"preferred-install":   func(v any) bool { return v == "dist" || v == "auto" },
	"lock":                isTrue,
	"secure-http":         isTrue,
	"disable-tls":         func(v any) bool { return v == false || v == "false" },
	"source-fallback":     func(v any) bool { return v == false || v == "false" },
	"cache-ttl":           positive,
	"cache-files-ttl":     positive,
	"cache-files-maxsize": func(v any) bool { return largeSize.MatchString(fmt.Sprint(v)) },
}

func isTrue(v any) bool { return v == true || v == "true" }

func positive(v any) bool {
	text := fmt.Sprint(v)
	return strings.Trim(text, "0123456789") == "" && strings.TrimLeft(text, "0") != ""
}

// Composer empties its cache down to that size at a start. The lane compares
// the tree with the archives in there right after they were fetched.
var largeSize = regexp.MustCompile(`(?i)\A\s*[1-9][0-9.]*\s*[mg](?:i?b)?\s*\z`)

// unknownSettings are the settings of a "config" object that the lane has no
// reading for, in order.
func unknownSettings(config object) (names []string) {
	for name, value := range config {
		if check, ok := usual[name]; ok && !check(value) || !ok && !free[name] {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// foreignRepositories says which repositories besides Packagist a document
// names.
func foreignRepositories(doc object) (kinds []string) {
	add := func(kind string) {
		if !slices.Contains(kinds, kind) {
			kinds = append(kinds, kind)
		}
	}
	one := func(key string, value any) {
		switch entry := value.(type) {
		case bool:
			if !entry && (key == "packagist" || key == "packagist.org") {
				add("none but its own (Packagist is off)")
			}
		case map[string]any:
			kind, address := object(entry).text("type"), object(entry).text("url")
			switch {
			case kind == "" && len(entry) == 1 && (entry["packagist.org"] == false || entry["packagist"] == false):
				add("none but its own (Packagist is off)")
			case kind == "composer" && packagistHome.MatchString(address) && len(entry) == 2:
			case kind == "":
				add("one without a type")
			default:
				add(kind)
			}
		}
	}
	switch list := doc["repositories"].(type) {
	case []any:
		for _, value := range list {
			one("", value)
		}
	case map[string]any:
		for key, value := range list {
			one(key, value)
		}
	}
	sort.Strings(kinds)
	return kinds
}

var packagistHome = regexp.MustCompile(`\Ahttps://(?:repo\.)?packagist\.org/?\z`)

// --- plugins ------------------------------------------------------------------

// quiet is the closed list of plugins whose source was read: none of them
// changes which packages are resolved, where they are installed or what is in
// them before the scripts run. Each has the events it works at, which the
// report names afterwards.
var quiet = map[string][]string{
	// Writes vendor/pest-plugins.json.
	"pestphp/pest-plugin": {"post-autoload-dump"},
	// Writes its own GeneratedConfig.php.
	"phpstan/extension-installer": {"post-install-cmd", "post-update-cmd"},
	// Writes the paths of the coding standards in PHP_CodeSniffer's settings.
	"dealerdirect/phpcodesniffer-composer-installer": {"post-install-cmd", "post-update-cmd"},
	// Writes the versions of composer.lock in a class of its own.
	"composer/package-versions-deprecated": {"post-autoload-dump"},
	// Writes the services that packages declare, for the autoloader.
	"tbachert/spi": {"pre-autoload-dump"},
	// Writes vendor/autoload_runtime.php.
	"symfony/runtime": {"post-autoload-dump"},
	// Has a command and no event.
	"ergebnis/composer-normalize": {},
	// Adds a missing HTTP client to the requirements after an update: it is
	// quiet only where discoveryAdds says that nothing is missing.
	discovery: {"pre-autoload-dump", "post-update-cmd"},
}

const discovery = "php-http/discovery"

// allowance is one rule of allow-plugins.
type allowance struct {
	pattern *regexp.Regexp
	allowed bool
}

func readAllowances(value any) (rules []allowance) {
	switch value := value.(type) {
	case bool:
		rules = append(rules, allowance{regexp.MustCompile(``), value})
	case map[string]any:
		for name, allowed := range value {
			words := strings.Split(name, "*")
			for i := range words {
				words[i] = regexp.QuoteMeta(words[i])
			}
			rules = append(rules, allowance{regexp.MustCompile(`(?i)\A` + strings.Join(words, ".*") + `\z`), allowed == true})
		}
	}
	return rules
}

// active are the plugins of a lockfile that Composer would run. A rule that
// forbids one does not outweigh another that allows it: Composer takes the
// first that fits, in an order the lane does not keep.
func (s settings) active(lock *lockfile) (names []string) {
	legacy := len(s.allow) == 0 && olderAPI(lock.pluginAPI)
	for _, p := range lock.packages {
		if p.kind != "composer-plugin" && p.kind != "composer-installer" {
			continue
		}
		if legacy || slices.ContainsFunc(s.allow, func(rule allowance) bool { return rule.allowed && rule.pattern.MatchString(p.name) }) {
			names = append(names, p.name)
		}
	}
	return names
}

func (p pkg) atLeast(major, minor int) bool {
	a, b, ok := release(strings.TrimPrefix(p.version, "v"))
	return ok && (a > major || a == major && b >= minor)
}

func release(version string) (major, minor int, ok bool) {
	n, _ := fmt.Sscanf(version, "%d.%d", &major, &minor)
	return major, minor, n == 2
}

// olderAPI: before 2.2 every plugin ran, and Composer keeps that for a
// lockfile of that time without a rule.
func olderAPI(version string) bool {
	major, minor, ok := release(version)
	return !ok || major < 2 || major == 2 && minor < 2
}

// sortPlugins separates the active plugins into the ones of the list and the
// others.
func (s settings) sortPlugins(lock *lockfile) (listed, others []string) {
	if s.noPlugins {
		return nil, nil
	}
	for _, name := range s.active(lock) {
		if _, ok := quiet[name]; ok {
			listed = append(listed, name)
		} else {
			others = append(others, name)
		}
	}
	return listed, others
}

// --- php-http/discovery -------------------------------------------------------

// abstractions are the virtual packages the discovery plugin finds an
// implementation for, with the packages it accepts, in its order. needs is
// what it wants beside symfony/http-client, which comes first in its lists.
var abstractions = map[string]struct{ needs, accepts []string }{
	"php-http/async-client-implementation": {
		words("guzzlehttp/promises php-http/message-factory psr/http-factory-implementation php-http/httplug"),
		words("php-http/guzzle8-adapter php-http/guzzle7-adapter php-http/guzzle6-adapter php-http/curl-client php-http/react-adapter")},
	"php-http/client-implementation": {
		words("php-http/message-factory psr/http-factory-implementation php-http/httplug"),
		words("php-http/guzzle8-adapter php-http/guzzle7-adapter php-http/guzzle6-adapter php-http/cakephp-adapter php-http/curl-client php-http/react-adapter php-http/buzz-adapter php-http/artax-adapter")},
	"psr/http-client-implementation": {
		words("psr/http-factory-implementation psr/http-client"), words("guzzlehttp/guzzle")},
	"psr/http-factory-implementation": {nil,
		words("nyholm/psr7 guzzlehttp/psr7 slim/psr7 laminas/laminas-diactoros http-interop/http-factory-guzzle http-interop/http-factory-diactoros http-interop/http-factory-slim httpsoft/http-message")},
}

func words(text string) []string { return strings.Fields(text) }

// discoveryAdds reports whether the discovery plugin could add a requirement
// to this plan, read from its source (1.19 to 1.21). It errs on the side of
// yes: a package for development never counts as an implementation.
func discoveryAdds(lock *lockfile, m manifest) bool {
	has := func(name string) bool {
		p, ok := lock.find(name)
		return ok && !p.dev
	}
	provided := func(name string) bool {
		return has(name) || slices.ContainsFunc(lock.packages, func(p pkg) bool { return !p.dev && slices.Contains(p.provides, name) })
	}
	var satisfied func(name string) bool
	satisfied = func(name string) bool {
		if name == "psr/http-message-implementation" {
			return satisfied("psr/http-factory-implementation")
		}
		rule, ok := abstractions[name]
		if !ok {
			return provided(name)
		}
		if client, ok := lock.find("symfony/http-client"); ok && !client.dev && len(rule.needs) > 0 {
			return !slices.ContainsFunc(rule.needs, func(need string) bool {
				return !satisfied(need) && (need != "php-http/message-factory" || !client.atLeast(6, 3))
			})
		}
		return slices.ContainsFunc(rule.accepts, func(name string) bool {
			p, ok := lock.find(name)
			return ok && !p.dev && (name != "guzzlehttp/psr7" || p.atLeast(2, 0))
		})
	}
	var asked []string
	if own := m.requires(); slices.Contains(own, discovery) {
		asked = append(asked, own...)
	}
	for _, p := range lock.packages {
		if slices.Contains(p.requires, discovery) {
			asked = append(asked, p.requires...)
		}
	}
	return slices.ContainsFunc(asked, func(name string) bool {
		_, known := abstractions[name]
		return (known || name == "psr/http-message-implementation") && !satisfied(name)
	})
}

// --- the project's own code ----------------------------------------------------

// scanned are the paths of the project that Composer reads to write the
// autoloader: the class maps, and every rule when the autoloader is optimized.
func (m manifest) scanned(optimized bool) (paths []string) {
	var add func(any)
	add = func(value any) {
		switch value := value.(type) {
		case string:
			paths = append(paths, value)
		case []any:
			for _, item := range value {
				add(item)
			}
		}
	}
	for _, section := range []string{"autoload", "autoload-dev"} {
		rules := m.object.object(section)
		add(rules["classmap"])
		if optimized {
			for _, kind := range []string{"psr-4", "psr-0"} {
				for _, value := range rules.object(kind) {
					add(value)
				}
			}
		}
	}
	return paths
}

// scripts are the events the project has scripts for.
func (m manifest) scripts() (events []string) {
	for name, value := range m.object.object("scripts") {
		if list, ok := value.([]any); !ok || len(list) > 0 {
			events = append(events, name)
		}
	}
	sort.Strings(events)
	return events
}
