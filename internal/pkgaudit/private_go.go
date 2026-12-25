package pkgaudit

import (
	"cmp"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/audittool"
	"github.com/superbiche/safe/internal/privtrust"
)

// goRouting is what "go env" says of where modules come from.
func (a *Auditor) goRouting(dir string) (tool string, env any, err error) {
	if tool, err = a.tools.Manager(a.ctx, "go", dir); err != nil {
		return "", nil, err
	}
	out, err := a.askManager(tool, dir, "env", "-json", "GOPROXY", "GONOPROXY", "GOPRIVATE", "GOFLAGS", "GOWORK")
	if err == nil {
		env, err = decode(out)
	}
	return tool, env, err
}

const goUnread = "go could not report its module routing"

// goRoute is the way to a namespace, or why go would take it elsewhere.
func goRoute(env any, namespace, origin string) (string, *privateAnswer) {
	r := privtrust.GoRoute(namespace, origin, text(member(env, "GOPROXY")), text(member(env, "GONOPROXY")), text(member(env, "GOPRIVATE")))
	if r.OK {
		return r.Route, nil
	}
	return "", crossRegistry(cmp.Or(r.Reason, "go would not fetch this module from its private registry")+" ("+origin+")",
		"set GOPROXY="+origin+",https://proxy.golang.org,direct (local file:// sources may come first) and GONOSUMDB to the module prefix, not GOPRIVATE")
}

func (a *Auditor) privateModule(q *question, m privtrust.Match) (route string, refused *privateAnswer) {
	_, env, err := a.goRouting(cmp.Or(q.selection.projectDir, "."))
	if err != nil {
		return "", unasked(err, goUnread)
	}
	return goRoute(env, m.Namespace[0], m.Origin)
}

// A goCommand is what safe reads of the words of a go command.
type goCommand struct {
	dir, modfile, verb string
	downloads          []string // module@version of "go mod download"
}

func readGoCommand(dir string, argv []string) goCommand {
	c := goCommand{dir: dir}
	var words []string
	for i := 0; i < len(argv); i++ {
		name, value, assigned := strings.Cut(argv[i], "=")
		name = "-" + strings.TrimLeft(name, "-")
		if !strings.HasPrefix(argv[i], "-") {
			words = append(words, argv[i])
			continue
		}
		if name != "-C" && name != "-modfile" {
			continue
		}
		if !assigned {
			if i++; i == len(argv) {
				break
			}
			value = argv[i]
		}
		if name == "-C" {
			c.dir = value
		} else {
			c.modfile = value
		}
	}
	if len(words) > 0 {
		c.verb = words[0]
	}
	if at := slices.Index(words, "download"); c.verb == "mod" && at > 0 {
		for _, word := range words[at+1:] {
			if strings.Contains(word, "@") {
				c.downloads = append(c.downloads, word)
			}
		}
	}
	return c
}

// A module is one version of a module.
type module struct{ path, version string }

// GoProject is the "private-go" command: go must route every registered
// namespace to its origin before a command that downloads modules runs. The
// modules of the project are read for the records and the blocklist only: they
// never change that decision.
func (a *Auditor) GoProject(options map[string]string, argv []string) int {
	view, err := a.privateView()
	if err != nil {
		return a.host.Refuse(exitInfrastructure, "safe audit: %v", err)
	}
	if view == nil || len(view.Registries("go")) == 0 {
		return exitGO
	}
	finish := func(p *privateAnswer) int { return a.finish("go", options["--gate"] == "install", false, *p) }
	command := readGoCommand(cmp.Or(options["--project-dir"], "."), argv)
	tool, env, err := a.goRouting(command.dir)
	if err != nil {
		return finish(unasked(err, goUnread).about("go", "project"))
	}
	type routed struct {
		namespace, route string
		match            privtrust.Match
		named            bool
	}
	var routes []*routed
	for _, registry := range view.Registries("go") {
		for _, namespace := range registry.Namespace {
			route, p := goRoute(env, namespace, registry.Origin)
			if p != nil {
				return finish(p.about(namespace, "project"))
			}
			routes = append(routes, &routed{namespace: namespace, route: route,
				match: privtrust.Match{Origin: registry.Origin, RegistryIDs: []string{registry.ID}}})
		}
	}
	var lines []privateLine
	for _, m := range a.projectModules(tool, command, env) {
		at := slices.IndexFunc(routes, func(r *routed) bool { return privtrust.NamespaceMatches("go", r.namespace, m.path) })
		if at < 0 {
			continue
		}
		version := cmp.Or(m.version, "unknown")
		if p := a.blocked("go", m.path, version); p != nil {
			return finish(p)
		}
		routes[at].named = true
		lines = append(lines, privateLine{m.path + "@" + version, auditLine(routes[at].match, m.path, version, routes[at].route, "")})
	}
	// A first "go mod tidy", or a new import: the project does not name the
	// module yet. The record then names the namespace and the command.
	verb := "go-" + cmp.Or(command.verb, "command")
	for _, r := range routes {
		if !r.named {
			lines = append(lines, privateLine{r.namespace + "@" + verb, auditLine(r.match, r.namespace, "unknown", r.route, verb)})
		}
	}
	return a.allowed(lines)
}

// projectModules are the modules of the workspace or of the module go works
// in, as far as go can read them, and those the command itself names.
func (a *Auditor) projectModules(tool string, command goCommand, env any) []module {
	var found []module
	add := func(entry any) {
		if path, version := text(member(entry, "Path")), text(member(entry, "Version")); path != "" {
			found = append(found, module{path, version})
		}
	}
	// A replacement without a version is a directory: a local artifact.
	replaced := func(document any) {
		for _, entry := range list(member(document, "Replace")) {
			if target := member(entry, "New"); text(member(target, "Version")) != "" {
				add(target)
			}
		}
	}
	edit := func(kind, file string) any {
		out, err := a.askGo(tool, command.dir, kind, "edit", "-json", file)
		if err != nil {
			return nil
		}
		document, _ := decode(out)
		return document
	}
	for _, file := range a.moduleFiles(command, env, func(file string) any {
		document := edit("work", file)
		replaced(document)
		return document
	}) {
		document := edit("mod", file)
		for _, entry := range list(member(document, "Require")) {
			add(entry)
		}
		replaced(document)
	}
	for _, word := range command.downloads {
		name, version := splitSpec(word)
		found = append(found, module{name, version})
	}
	slices.SortFunc(found, func(a, b module) int { return strings.Compare(a.path+"\t"+a.version, b.path+"\t"+b.version) })
	return slices.Compact(found)
}

// askGo runs go without the caller's GOFLAGS, which can name another file.
func (a *Auditor) askGo(tool, dir string, args ...string) ([]byte, error) {
	cmd := a.host.AsCaller(a.ctx, tool, args...)
	cmd.Env, cmd.Dir = append(audittool.StepEnv(a.host), "GOFLAGS="), dir
	return cmd.Output()
}

// moduleFiles are the go.mod files go would work with: those of an active
// workspace, else the one the command names, else the first above dir.
func (a *Auditor) moduleFiles(command goCommand, env any, workspace func(string) any) []string {
	dir, err := filepath.Abs(command.dir)
	if err != nil {
		return nil
	}
	if work := text(member(env, "GOWORK")); work != "" && work != "off" {
		var files []string
		for _, use := range list(member(workspace(work), "Use")) {
			path := text(member(use, "DiskPath"))
			if path == "" {
				continue
			}
			if !filepath.IsAbs(path) {
				path = filepath.Dir(work) + "/" + path
			}
			files = append(files, path+"/go.mod")
		}
		return files
	}
	modfile := command.modfile
	if modfile == "" {
		for _, flag := range strings.Fields(text(member(env, "GOFLAGS"))) {
			if name, value, ok := strings.Cut(flag, "="); ok && (name == "-modfile" || name == "--modfile") {
				modfile = value
			}
		}
	}
	if modfile != "" {
		if !filepath.IsAbs(modfile) {
			modfile = dir + "/" + modfile
		}
		return []string{modfile}
	}
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	for ; ; dir = filepath.Dir(dir) {
		if _, err := os.Stat(dir + "/go.mod"); err == nil {
			return []string{dir + "/go.mod"}
		} else if dir == "/" || !errors.Is(err, os.ErrNotExist) {
			return nil
		}
	}
}
