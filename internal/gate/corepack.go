package gate

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
)

// corepack downloads the release of a package manager that a project pins and
// starts it. It does so under its own name, and behind the names pnpm, yarn
// and npm where it stands for them. That release is a package of the npm
// registry, so the gate audits it like one, unless corepack already holds it.

// managerOf is the package manager behind each name corepack answers to.
var managerOf = map[string]string{"npm": "npm", "npx": "npm", "pnpm": "pnpm", "pnpx": "pnpm", "yarn": "yarn", "yarnpkg": "yarn"}

func corepack(g *Gate, args []string) int {
	code := g.corepackCheck(args)
	if code == 0 && (g.Subcommand == "enable" || g.Subcommand == "disable") {
		args, code = g.corepackLinks(args)
	}
	if code != 0 {
		return code
	}
	return g.Exec("corepack", args...)
}

// corepackLinks keeps "corepack enable" and "disable" away from safe's
// wrappers. They write and remove pnpm and yarn beside the first corepack on
// PATH, which is safe's own wrapper, and replace any file there. So corepack is
// told the directory it would have found without safe.
func (g *Gate) corepackLinks(args []string) ([]string, int) {
	const option = "--install-directory"
	dir, given := optionValue(args, option)
	if !given {
		d, refusal := g.FindDelegate("corepack")
		if refusal != nil || d.Argv0 != "" {
			// The version manager puts its own corepack first.
			return args, 0
		}
		dir = filepath.Dir(g.absolute(d.Path))
		at := slices.Index(args, g.Subcommand) + 1
		args = slices.Insert(slices.Clone(args), at, option+"="+dir)
	}
	real, err := physical(g.Path(dir))
	wrappers, _ := physical(g.Host.Roots.Bin)
	if err == nil && real == wrappers {
		return args, g.refuse(host.Policy, "safe: BLOCKED corepack %s — it would replace safe's own pnpm and yarn in %s, and what they install would no longer be audited; to allow: name another directory (%s=<directory>), then retry; details: safe explain", g.Subcommand, laneredact.Text(dir), option)
	}
	return args, 0
}

func (g *Gate) corepackCheck(args []string) int {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		// "corepack pnpm@9 add x" runs that pnpm.
		name, version, versioned := strings.Cut(args[0], "@")
		switch {
		case name == "npx":
			return g.refuse(host.Policy, "safe: BLOCKED corepack npx — it runs a package outside safe's sandbox; to allow: use npx itself; details: safe explain")
		case managerOf[name] != "":
			if code := g.pinnedManager(name, version, args[1:]); code != 0 {
				return code
			}
			return g.through("corepack", name, args[1:])
		case versioned:
			g.Subcommand = name
			return g.unnamedRelease("corepack " + name)
		}
	}
	_, after, code := g.Route("corepack", args)
	if code != 0 {
		return code
	}
	c := g.newCorepack()
	command, value := g.Subcommand, []string(nil)
	switch command {
	case "pack":
		value = words("-o --output")
	case "install", "prepare", "use", "up":
	default:
		return 0
	}
	manager := ""
	for _, word := range operands(after, value) {
		if command == "install" && strings.HasSuffix(word, ".tgz") && !strings.Contains(word, "://") {
			// What "corepack pack" wrote on some machine. Nothing is fetched.
			continue
		}
		var version string
		manager, version, _ = strings.Cut(word, "@")
		if code := c.audit(manager, or(version, "*")); code != 0 {
			return code
		}
	}
	if len(operands(after, value)) == 0 {
		var version string
		manager, version = c.pinned()
		if command == "up" {
			version = "^" + leading.FindString(version) + ".0.0"
		}
		if manager == "" || version == "^.0.0" {
			// corepack says that there is nothing to fetch.
			return 0
		}
		if code := c.audit(manager, version); code != 0 {
			return code
		}
	}
	if command == "use" || command == "up" {
		return g.through("corepack", manager, []string{"install"})
	}
	return 0
}

// through gates a command that the program via starts itself.
func (g *Gate) through(via, name string, args []string) int {
	inner := *g
	inner.AuditOnly, inner.Via, inner.Selectors = true, via, Selectors{}
	return inner.Dispatch(name, args)
}

// unnamedRelease refuses a manager that is named by an address: there is no
// package to audit.
func (g *Gate) unnamedRelease(label string) int {
	return g.refuse(host.Policy, "safe: BLOCKED %s — the release of the package manager is named by an address, which cannot be audited; to allow: name an exact version, then retry; details: safe explain", label)
}

// behindCorepack audits the release that corepack would fetch when it is the
// program behind a manager's name.
func (g *Gate) behindCorepack(name string, args []string) int {
	if managerOf[name] == "" || g.Via == "corepack" || !g.isCorepack(name) {
		return 0
	}
	return g.pinnedManager(name, "", args)
}

const corepackPrograms = "/corepack/dist"

func (g *Gate) isCorepack(name string) bool {
	d, refusal := g.FindDelegate(name)
	if refusal != nil {
		return false
	}
	path := d.Path
	if d.Argv0 != "" {
		// The version manager knows which one runs, and takes long to say it.
		// It is asked only when some Node of this machine has corepack there.
		env := g.Host.Caller
		data := or(env.Get("MISE_DATA_DIR"), or(env.Get("XDG_DATA_HOME"), env.Get("HOME")+"/.local/share")+"/mise")
		some := false
		shims, _ := filepath.Glob(or(env.Get("MISE_INSTALLS_DIR"), data+"/installs") + "/node/*/bin/" + name)
		for _, shim := range shims {
			target, _ := os.Readlink(shim)
			some = some || strings.HasSuffix(filepath.Dir(target), corepackPrograms)
		}
		if !some {
			return false
		}
		asked, err := g.managed(d, name)
		if err != nil {
			return true
		}
		path = asked
	}
	real, err := filepath.EvalSymlinks(g.absolute(path))
	return err == nil && strings.HasSuffix(filepath.Dir(real), corepackPrograms)
}

// managed asks the version manager which program its shim starts.
// Its answer is kept for the command.
func (g *Gate) managed(d Delegate, name string) (string, error) {
	if path := g.Session.managed[g.Dir+"\x00"+name]; path != "" {
		return path, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := g.Host.AsCaller(ctx, d.Path, "which", name)
	cmd.Dir = g.Dir
	out, err := cmd.Output()
	path := strings.TrimSpace(string(out))
	if err == nil {
		if g.Session.managed == nil {
			g.Session.managed = map[string]string{}
		}
		g.Session.managed[g.Dir+"\x00"+name] = path
	}
	return path, err
}

// pinnedManager audits the release that corepack runs for a command of a
// manager. version is the one the command line names, if any.
func (g *Gate) pinnedManager(name, version string, args []string) int {
	c, manager := g.newCorepack(), managerOf[name]
	if version == "" {
		pinned, release := "", ""
		if c.get("COREPACK_ENABLE_PROJECT_SPEC") != "0" {
			pinned, release = c.pinned()
		}
		switch pinned {
		case manager:
			version = release
		case "":
		default:
			// The project is another manager's. corepack stops, except for the
			// commands that need no project.
			free := strings.HasSuffix(name, "x") || len(args) > 0 && (args[0] == "init" || args[0] == "dlx" && manager != "npm")
			if !free && c.get("COREPACK_ENABLE_STRICT") != "0" {
				return 0
			}
		}
	}
	if version == "" {
		version = c.lastUsed(manager)
	}
	return c.audit(manager, version)
}

// corepackState is what corepack reads before it chooses a release.
type corepackState struct {
	gate *Gate
	// dir is the directory of the command, without links.
	dir string
	// file are the settings of the .corepack.env above it.
	file map[string]string
}

func (g *Gate) newCorepack() *corepackState {
	c := &corepackState{gate: g}
	c.dir, _ = physical(g.Path("."))
	name, set := g.Host.Caller.Lookup("COREPACK_ENV_FILE")
	if !set {
		name = ".corepack.env"
	}
	if name == "0" {
		return c
	}
	c.above(func(dir string) bool {
		path := name
		if !filepath.IsAbs(name) {
			path = dir + "/" + name
		}
		raw, err := os.ReadFile(path)
		if err == nil {
			c.file = environmentFile(string(raw))
		}
		return err == nil
	})
	return c
}

// above calls visit with the directory of the command and those above it, up
// to the first that ends the search.
func (c *corepackState) above(visit func(dir string) (done bool)) {
	for dir := c.dir; dir != ""; dir = filepath.Dir(dir) {
		if filepath.Base(dir) != "node_modules" && visit(strings.TrimSuffix(dir, "/")) || dir == "/" {
			return
		}
	}
}

// environmentFile reads lines of NAME=value.
func environmentFile(text string) map[string]string {
	out := map[string]string{}
	for line := range strings.Lines(text) {
		name, value, ok := strings.Cut(strings.TrimPrefix(strings.TrimSpace(line), "export "), "=")
		if !ok || strings.HasPrefix(name, "#") {
			continue
		}
		value = strings.TrimSpace(value)
		if quote := strings.IndexAny(value, "'\"`"); quote == 0 && strings.IndexByte(value[1:], value[0]) >= 0 {
			value, _, _ = strings.Cut(value[1:], value[:1])
		} else {
			value, _, _ = strings.Cut(value, "#")
		}
		out[strings.TrimSpace(name)] = strings.TrimSpace(value)
	}
	return out
}

// get is a setting of corepack. The environment outranks the file.
func (c *corepackState) get(name string) string {
	if value, set := c.gate.Host.Caller.Lookup(name); set {
		return value
	}
	return c.file[name]
}

// pinned is the manager the project names, and its release. The nearest
// package.json with a packageManager decides, or else the highest one.
func (c *corepackState) pinned() (manager, version string) {
	c.above(func(dir string) bool {
		raw, err := os.ReadFile(dir + "/package.json")
		if err != nil {
			return false
		}
		var doc struct {
			PackageManager any `json:"packageManager"`
			DevEngines     struct {
				PackageManager any `json:"packageManager"`
			} `json:"devEngines"`
		}
		json.Unmarshal(raw, &doc)
		if named := Text(doc.PackageManager); named != "" {
			manager, version, _ = strings.Cut(named, "@")
			return true
		}
		manager, version = Text(Member(doc.DevEngines.PackageManager, "name")), Text(Member(doc.DevEngines.PackageManager, "version"))
		return false
	})
	return manager, version
}

func (c *corepackState) home() string {
	if home := c.get("COREPACK_HOME"); home != "" {
		return c.gate.absolute(home)
	}
	env := c.gate.Host.Caller
	return or(env.Get("XDG_CACHE_HOME"), env.Get("HOME")+"/.cache") + "/node/corepack"
}

// lastUsed is the release corepack uses outside a project that pins one. Empty
// when it asks the registry for the newest.
func (c *corepackState) lastUsed(manager string) string {
	raw, err := os.ReadFile(c.home() + "/lastKnownGood.json")
	if err != nil {
		return ""
	}
	var releases map[string]any
	json.Unmarshal(raw, &releases)
	return Text(releases[manager])
}

// audit checks the release that corepack would fetch.
func (c *corepackState) audit(manager, version string) int {
	version, _, _ = strings.Cut(version, "+")
	if strings.ContainsAny(version, ":/") || strings.ContainsAny(manager, ":/") {
		return c.gate.unnamedRelease("corepack")
	}
	if projectlane.StrictVersion(version) {
		if _, err := os.Stat(c.home() + "/v1/" + manager + "/" + version + "/.corepack"); err == nil {
			return 0
		}
	}
	g := *c.gate
	g.Selectors = Selectors{}
	if registry := c.get("COREPACK_NPM_REGISTRY"); registry != "" {
		g.Selectors.AddRegistry(registry)
	}
	return g.CheckMany("npm", managerRelease(manager, version))
}

var leading = regexp.MustCompile(`\d+`)

// managerRelease is the package that holds a release of a manager. Yarn 2 and
// later have a package of their own. version is empty for the release corepack
// takes on its own, "*" for the newest.
func managerRelease(manager, version string) string {
	if manager != "yarn" {
		return joinSpec(manager, strings.TrimPrefix(version, "*"))
	}
	const modern = "@yarnpkg/cli-dist"
	switch version {
	case "", "classic":
		return "yarn"
	case "*", "latest", "stable", "berry":
		return modern
	case "canary":
		return modern + "@canary"
	}
	if major := leading.FindString(version); major == "0" || major == "1" {
		return "yarn@" + version
	}
	return modern + "@" + version
}
