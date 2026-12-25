//go:build linux

package composer

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/superbiche/safe/internal/lane"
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

// authKeys are the settings that an auth.json or COMPOSER_AUTH may carry.
var authKeys = map[string]bool{}

func init() {
	for _, name := range strings.Fields(`process-timeout use-include-path allow-plugins use-parent-dir audit policy notify-on-install
		github-protocols gitlab-protocol cache-dir data-dir cache-files-dir cache-repo-dir cache-vcs-dir cache-read-only bin-compat discard-changes
		autoloader-suffix sort-packages optimize-autoloader strict-psr-autoloader classmap-authoritative apcu-autoloader prepend-autoloader
		update-with-minimal-changes bitbucket-expose-hostname github-expose-hostname store-auths platform archive-format archive-dir
		htaccess-protect use-github-api platform-check bump-after-update allow-missing-requirements home
		gitlab-domains github-domains forgejo-domains preferred-install bitbucket-oauth github-oauth gitlab-oauth gitlab-token http-basic bearer forgejo-token custom-headers`) {
		free[name] = true
	}
	for _, name := range strings.Fields(`bitbucket-oauth github-oauth gitlab-oauth gitlab-token http-basic bearer forgejo-token custom-headers
		github-domains gitlab-domains forgejo-domains`) {
		authKeys[name] = true
	}
}

// usual are the settings that are harmless with these values only.
var usual = map[string]func(any) bool{
	"vendor-dir":          func(v any) bool { return v == "vendor" || v == "./vendor" || v == "vendor/" },
	"bin-dir":             func(v any) bool { return v == "vendor/bin" || v == "./vendor/bin" || v == "vendor/bin/" },
	"lock":                isTrue,
	"secure-http":         isTrue,
	"disable-tls":         isFalse,
	"source-fallback":     isFalse,
	"cache-ttl":           positive,
	"cache-files-ttl":     positive,
	"cache-files-maxsize": func(v any) bool { return largeSize.MatchString(fmt.Sprint(v)) },
}

func isTrue(v any) bool  { return v == true || v == "true" }
func isFalse(v any) bool { return v == false || v == "false" }

func positive(v any) bool {
	text := fmt.Sprint(v)
	return strings.Trim(text, "0123456789") == "" && strings.TrimLeft(text, "0") != ""
}

// Composer empties its cache down to that size at a start. The lane compares
// the tree with the archives in there right after they were fetched.
var largeSize = regexp.MustCompile(`(?i)\A\s*[1-9][0-9.]*\s*[mg](?:i?b)?\s*\z`)

// nonAuthKeys are the keys of an auth object that are not credentials, in order.
func nonAuthKeys(doc object) (names []string) {
	for name := range doc {
		if !authKeys[name] {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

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

// --- plugins ------------------------------------------------------------------

// quiet is the closed list of plugins whose source was read: none of them
// changes which packages are resolved, where they are installed or what is in
// them before the scripts run, unless its condition says so. Each has the
// events it works at, which the report names afterwards.
var quiet map[string]plugin

type plugin struct {
	events []string
	// unless says what the plugin does to this plan that the lane does not
	// follow, in words that follow its name, and the files that has it from.
	unless func(c *command, r *lane.Run, own manifest, lock *lockfile, p pkg) (why string, files []string)
}

func init() {
	quiet = map[string]plugin{
		// Writes vendor/pest-plugins.json.
		"pestphp/pest-plugin": {events: words(`post-autoload-dump`)},
		// Writes its own GeneratedConfig.php.
		"phpstan/extension-installer": {events: words(`post-install-cmd post-update-cmd`)},
		// Writes the paths of the coding standards in PHP_CodeSniffer's settings.
		"dealerdirect/phpcodesniffer-composer-installer": {events: words(`post-install-cmd post-update-cmd`)},
		// Writes the versions of composer.lock in a class of its own.
		"composer/package-versions-deprecated": {events: words(`post-autoload-dump`)},
		// Writes the services that packages declare, for the autoloader.
		"tbachert/spi": {events: words(`pre-autoload-dump`)},
		// Writes vendor/autoload_runtime.php.
		"symfony/runtime": {events: words(`post-autoload-dump`)},
		// Has a command and no event.
		"ergebnis/composer-normalize": {},
		// Adds a missing HTTP client to the requirements after an update: it is
		// quiet only where discoveryAdds says that nothing is missing.
		discovery: {events: words(`pre-autoload-dump post-update-cmd`)},
		// Knows other directories for the packages of some frameworks.
		"composer/installers": {unless: movesPackages},
		// Changes packages after they were unpacked (patches.go).
		patchesPlugin: {unless: patches},
		// Has scripts of its own section run with the others: see scripts.
		scriptsdev: {},
		// Reads other files as parts of composer.json, for the autoloader too.
		"wikimedia/composer-merge-plugin": {events: words(`pre-autoload-dump`), unless: mergesFiles},
		"bamarni/composer-bin-plugin":     {unless: forwards},
	}
}

const scriptsdev = "neronmoon/scriptsdev"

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

// sortPlugins separates the active plugins of a lockfile into the ones that
// change nothing here and the others, each with what it does.
func (c *command) sortPlugins(r *lane.Run, own manifest, lock *lockfile) (listed []string, others []oddPlugin) {
	c.patches = nil
	if c.settings.noPlugins {
		return nil, nil
	}
	for _, name := range c.settings.active(lock) {
		p, _ := lock.find(name)
		if p.dev && c.line.noDev {
			continue // it is not installed, so it does not run
		}
		known, ok := quiet[name]
		if !ok {
			others = append(others, oddPlugin{name: name, why: "can change what is resolved or installed", files: []string{"composer.lock", "composer.json"}})
			continue
		}
		if known.unless != nil {
			if why, files := known.unless(c, r, own, lock, p); why != "" {
				others = append(others, oddPlugin{name, why, files})
				continue
			}
		}
		listed = append(listed, name)
	}
	return listed, others
}

type oddPlugin struct {
	name, why string
	files     []string // where what it does is written
}

func (o oddPlugin) String() string {
	return "the active Composer plugin " + o.name + ", which " + o.why
}

// --- plugins with a condition --------------------------------------------------

// frameworks are the prefixes of the package types that composer/installers
// has a directory for, in 1.x and 2.x.
var frameworks = strings.Fields(`agl aimeos akaunting annotatecms asgard attogram bitrix bonefish botble cakephp ccframework chef civicrm cockpit codeigniter
	concrete5 concretecms craft croogo decibel dframe dokuwiki dolibarr drupal ee2 ee3 elgg eliasis ezplatform fork fuel fuelphp grav hurad imagecms itop
	joomla kanboard kirby kodicms kohana laravel lavalite lithium lms magento majima mako mantisbt matomo mautic maya mediawiki miaoxing microweber
	modulework modx modxevo moodle october ontowiki osclass oxid phifty phpbb pimcore piwik porto ppi prestashop processwire puppet pxcms quicksilver
	radphp redaxo redaxo5 reindex roundcube shopware silverstripe sitedirect smf starbug sydes sylius symfony1 tao tastyigniter thelia tusk typo3-cms
	typo3-flow userfrosting vanilla whmcs winter wolfcms wordpress yawik zend zikula`)

// elsewhere are the prefixes of common types that are no framework's.
var elsewhere = strings.Fields(`composer- symfony- phpstan- phpcodesniffer- psalm- rector-`)

// movesPackages: the plugin gives the packages of some types, or those named
// by extra.installer-paths, a directory outside vendor. A version or branch
// the lane has not read can know more of them.
func movesPackages(_ *command, _ *lane.Run, own manifest, lock *lockfile, plugin pkg) (string, []string) {
	extra := own.object.object("extra")
	if paths, given := extra["installer-paths"]; given && paths != nil {
		custom, ok := paths.(map[string]any)
		if !ok {
			return "configures extra.installer-paths", []string{"composer.json"}
		}
		if len(custom) > 0 {
			if why := matchesInstallerPaths(custom, lock); why != "" {
				return why, []string{"composer.lock", "composer.json"}
			}
		}
	}
	for _, p := range lock.packages {
		if p.installerName != "" {
			return "installs " + p.name + " outside vendor (extra.installer-name)", []string{"composer.lock", "composer.json"}
		}
		framework := slices.ContainsFunc(frameworks, func(name string) bool { return strings.HasPrefix(p.kind, name+"-") })
		later := (plugin.atLeast(2, 4) || plugin.branch()) && strings.Contains(p.kind, "-") &&
			!slices.ContainsFunc(elsewhere, func(prefix string) bool { return strings.HasPrefix(p.kind, prefix) })
		if framework || later {
			return "installs " + p.name + " outside vendor (its type is " + p.kind + ")", []string{"composer.lock", "composer.json"}
		}
	}
	return "", nil
}

func matchesInstallerPaths(custom map[string]any, lock *lockfile) string {
	var matchers []string
	for _, value := range custom {
		switch v := value.(type) {
		case string:
			matchers = append(matchers, v)
		case []any:
			for _, item := range v {
				s, ok := item.(string)
				if !ok {
					return "configures extra.installer-paths"
				}
				matchers = append(matchers, s)
			}
		default:
			return "configures extra.installer-paths"
		}
	}
	for _, p := range lock.packages {
		vendor, _, _ := strings.Cut(p.name, "/")
		for _, m := range matchers {
			switch {
			case strings.HasPrefix(m, "type:") && strings.EqualFold(p.kind, strings.TrimPrefix(m, "type:")):
				return "installs " + p.name + " outside vendor (extra.installer-paths)"
			case strings.HasPrefix(m, "vendor:") && strings.EqualFold(vendor, strings.TrimPrefix(m, "vendor:")):
				return "installs " + p.name + " outside vendor (extra.installer-paths)"
			case strings.EqualFold(p.name, m):
				return "installs " + p.name + " outside vendor (extra.installer-paths)"
			}
		}
	}
	return ""
}

// mergesFiles: the plugin adds the requirements of other files to the ones of
// composer.json. A composer.lock already has what came of them.
func mergesFiles(c *command, _ *lane.Run, own manifest, _ *lockfile, _ pkg) (string, []string) {
	if len(own.object.object("extra").object("merge-plugin")) == 0 || c.line.frozen(c.hasLock) {
		return "", nil
	}
	return "adds the requirements of other files to composer.json", []string{"composer.json"}
}

// forwards: the plugin runs the command again for the projects below
// vendor-bin, always before 2.0 only when asked and from then on unless told
// not to.
func forwards(_ *command, _ *lane.Run, own manifest, _ *lockfile, plugin pkg) (string, []string) {
	value, given := own.object.object("extra").object("bamarni-bin")["forward-command"]
	if given && value != true || !given && !plugin.atLeast(2, 0) && !plugin.branch() {
		return "", nil
	}
	return "installs other projects with this one", []string{"composer.json"}
}

func patches(c *command, r *lane.Run, own manifest, lock *lockfile, plugin pkg) (why string, files []string) {
	c.patches, why, files = c.patchesOf(r, own, lock, plugin)
	return why, files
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

// scripts are the events the project has scripts for. dev: the ones for
// development count too, as neronmoon/scriptsdev has them.
func (m manifest) scripts(dev bool) (events []string) {
	sections := []object{m.object.object("scripts")}
	if dev {
		sections = append(sections, m.object.object("scripts-dev"), m.object.object("extra").object("scripts-dev"))
	}
	for _, section := range sections {
		for name, value := range section {
			if list, ok := value.([]any); !ok || len(list) > 0 {
				events = append(events, name)
			}
		}
	}
	sort.Strings(events)
	return events
}
