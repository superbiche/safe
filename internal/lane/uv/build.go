//go:build linux

package uv

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	goruntime "runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/seam"
	"github.com/superbiche/safe/internal/tomlread"
)

// uv installs the project's own packages by building them, in an environment
// of its own with the packages that [build-system] asks for. uv.lock does not
// list those. The lane resolves them here, has them judged with the plan, and
// gives uv nothing else to build with.

// build is one set of build requirements and what uv resolves it to.
type build struct {
	requires []string
	packages []pkg
	// committed: a package that builds with it did so in the committed files, and
	// what it resolves to is older than the cooldown.
	// Then nothing of it is new with this command.
	committed bool
	// asked: the committed manifests ask for them, for the same packages and with
	// the same settings of uv.
	asked bool
}

// backends are the build backends whose own demands, beyond requires, are
// known from their source. Each gives what it asks for when it makes an
// editable wheel. Of another backend only a run says what it needs, and nothing
// runs before the plan is judged.
var backends = map[string]func(m manifest) []string{
	"hatchling.build": func(m manifest) []string {
		more := []string{"editables~=0.3"}
		hatch := m.Table.Table("tool", "hatch", "build")
		for _, hooks := range []tomlread.Table{hatch.Table("hooks"), hatch.Table("targets", "wheel", "hooks")} {
			for _, name := range sortedKeys(hooks) {
				asked, _ := hooks.Table(name).Strings("dependencies")
				more = append(more, asked...)
			}
		}
		asked, _ := hatch.Strings("dependencies")
		wheel, _ := hatch.Table("targets", "wheel").Strings("dependencies")
		return slices.Concat(more, asked, wheel)
	},
	"setuptools.build_meta":            func(manifest) []string { return []string{"wheel"} },
	"setuptools.build_meta:__legacy__": func(manifest) []string { return []string{"wheel"} },
	"flit_core.buildapi":               func(manifest) []string { return nil },
	"poetry.core.masonry.api":          func(manifest) []string { return nil },
	"uv_build":                         func(manifest) []string { return nil },
	"pdm.backend":                      func(manifest) []string { return []string{"editables"} },
}

// requirements are what a manifest builds with, and why not when the lane
// cannot tell.
func (m manifest) buildRequirements() (requires []string, why string) {
	system := m.Table.Table("build-system")
	if system == nil {
		// What uv takes for a package without that table.
		return []string{"setuptools >= 40.8.0", "wheel"}, ""
	}
	requires, whole := system.Strings("requires")
	backend := system.Text("build-backend")
	if backend == "" {
		backend = "setuptools.build_meta:__legacy__"
	}
	more, known := backends[backend]
	switch {
	case !whole:
		return nil, "a build-system.requires that is not a list"
	case system["backend-path"] != nil || !known:
		return nil, "the build backend " + backend + ", whose own demands only a run can tell"
	}
	names, _ := m.sources()
	for _, text := range requires {
		if !plainRequirement(text) || slices.ContainsFunc(names, func(name string) bool { return normal(name) == requirementName(text) }) {
			return nil, "a build requirement with a source of its own (" + text + ")"
		}
	}
	for _, text := range more(m) {
		if !slices.ContainsFunc(requires, func(have string) bool { return requirementName(have) == requirementName(text) }) {
			requires = append(requires, text)
		}
	}
	slices.Sort(requires)
	return slices.Compact(requires), ""
}

// readBuilds resolves the build requirements of the packages of the project
// that uv installs here.
func (c *command) readBuilds(r *lane.Run) *lane.Stop {
	for _, own := range c.own {
		name := own.from + "/pyproject.toml"
		m, err := readManifest(c.at(name))
		if err != nil {
			return lane.Refuse(host.Policy, "the manifest of "+own.name+" cannot be read ("+err.Error()+")", "repair "+name+" and retry")
		}
		requires, why := m.buildRequirements()
		if why != "" {
			c.collect(own.name+" with "+why, c.ownBefore(r, own.name, own.from))
			continue
		}
		if setupRequires(own.from) != "" {
			c.collect(own.name+" with a setup_requires, which only a run can tell", c.ownBefore(r, own.name, own.from))
			continue
		}
		committed := c.ownBefore(r, own.name, own.from) && c.asksTheSame(r, own.from, requires)
		asked := committed && c.sameSettings(r)
		at := slices.IndexFunc(c.builds, func(b build) bool { return slices.Equal(b.requires, requires) })
		if at >= 0 {
			c.builds[at].asked = c.builds[at].asked && asked
			c.builds[at].committed = c.builds[at].committed || committed
			continue
		}
		c.builds = append(c.builds, build{requires: requires, committed: committed, asked: asked})
	}
	if stop := c.decide(r, c.snapshot); stop != nil {
		return stop
	}
	for i := range c.builds {
		if stop := c.resolveBuild(r, i); stop != nil {
			return stop
		}
	}
	return nil
}

const setupWord = "setup_requires"

// setupRequires is the file with which setuptools also fetches what is asked
// for that way.
func setupRequires(dir string) string {
	for _, name := range []string{"setup.py", "setup.cfg"} {
		if raw, err := os.ReadFile(dir + "/" + name); err == nil && strings.Contains(string(raw), setupWord) {
			return name
		}
	}
	return ""
}

func (c *command) asksTheSame(r *lane.Run, dir string, requires []string) bool {
	head := c.headManifest(r, dir)
	before, why := head.buildRequirements()
	limits := func(m manifest) []string { list, _ := m.uv().Strings("build-constraint-dependencies"); return list }
	return len(head.Table) > 0 && why == "" && slices.Equal(before, requires) && slices.Equal(limits(c.root), limits(c.headManifest(r, r.Project)))
}

// ownDirectory is where a package of the project's own lies: a member of the
// workspace, or one that a manifest names by a path. "" for any other package.
func (c *command) ownDirectory(r *lane.Run, name string) string {
	if name == "" {
		return ""
	}
	for _, file := range sortedKeys(c.taken) {
		if path.Base(file) != "pyproject.toml" || c.taken[file] == "absent" {
			continue
		}
		if m, err := readManifest(c.at(file)); err == nil && normal(m.Table.Table("project").Text("name")) == name {
			return path.Dir(file)
		}
	}
	for _, lock := range []*lockfile{c.before, c.committedLock(r)} { // one whose manifest has no name
		if lock == nil {
			continue
		}
		for _, p := range lock.find(name) {
			if p.local() {
				return path.Clean(join(r.Project, p.from))
			}
		}
	}
	return ""
}

// builtBefore reports whether the committed files of the project had a package
// that needs a build.
func (c *command) builtBefore(r *lane.Run, name string) bool {
	if dir := c.ownDirectory(r, name); dir != "" {
		return c.ownBefore(r, name, dir)
	}
	return slices.ContainsFunc(c.committedLock(r).find(name), func(p pkg) bool { return !p.local() && len(c.usable(p)) == 0 })
}

// ownBefore reports whether a package of the project's own was one in the
// committed files, built with the same.
func (c *command) ownBefore(r *lane.Run, name, dir string) bool {
	had := dir == r.Project || c.hadLockedAt(r, name, dir) || !c.commit(r, r.Project, "uv.lock").Found && c.sameReferences(r) && c.askedBefore(r, name, dir)
	return had && c.builtAsBefore(r, dir)
}

// read is the manifest of a directory as this command found it.
func (c *command) read(r *lane.Run, dir string) (manifest, error) {
	if inside, own := rel(r.Project, dir+"/pyproject.toml"); own {
		return readManifest(c.snapshot + "/" + inside)
	}
	return readManifest(c.at(dir + "/pyproject.toml"))
}

// sameReferences reports whether the committed manifests name the same
// directories: that tells for a project whose uv.lock is not committed.
func (c *command) sameReferences(r *lane.Run) bool {
	for _, name := range sortedKeys(c.taken) {
		dir := path.Dir(name)
		if path.Base(name) != "pyproject.toml" || name == c.higher || c.loose(r, dir) {
			continue
		}
		m, err := c.read(r, dir)
		if head := c.headManifest(r, dir); err != nil || !reflect.DeepEqual(m.uv()["sources"], head.uv()["sources"]) || !reflect.DeepEqual(m.uv()["workspace"], head.uv()["workspace"]) {
			return false
		}
	}
	return true
}

// askedBefore reports whether the committed manifests ask for a package of the
// project's own: a source alone brings nothing in.
func (c *command) askedBefore(r *lane.Run, name, dir string) bool {
	if inside, own := rel(r.Project, dir); own && slices.Contains(c.members, inside) {
		return true
	}
	for _, file := range sortedKeys(c.taken) {
		if path.Base(file) != "pyproject.toml" || file == c.higher {
			continue
		}
		at := path.Dir(file)
		m := c.headManifest(r, at)
		if c.loose(r, at) {
			m, _ = c.read(r, at)
		}
		if slices.ContainsFunc(m.asked(), func(text string) bool { return requirementName(text) == name }) {
			return true
		}
	}
	return false
}

// asked are the requirements of a manifest, those of its extras and groups
// included.
func (m manifest) asked() (all []string) {
	project := m.Table.Table("project")
	lists := []any{project["dependencies"], m.uv()["dev-dependencies"]}
	for _, table := range []tomlread.Table{project.Table("optional-dependencies"), m.Table.Table("dependency-groups")} {
		for _, name := range sortedKeys(table) {
			lists = append(lists, table[name])
		}
	}
	for _, list := range lists {
		items, _ := list.([]any)
		for _, item := range items {
			if text, ok := item.(string); ok { // a group can include another one
				all = append(all, text)
			}
		}
	}
	return all
}

// builtAsBefore reports whether the committed manifest of a directory leaves
// the same to a build, and has it built with the same.
func (c *command) builtAsBefore(r *lane.Run, dir string) bool {
	if c.loose(r, dir) {
		return true
	}
	m, err := c.read(r, dir)
	if err != nil {
		return false
	}
	head := c.headManifest(r, dir)
	root, _ := c.read(r, r.Project)
	left := func(m manifest) []string {
		words, _ := m.Table.Table("project").Strings("dynamic")
		return slices.Sorted(slices.Values(words))
	}
	requires, why := m.buildRequirements()
	had, whyThen := head.buildRequirements()
	listed, _ := m.Table.Table("build-system").Strings("requires")
	// from are the sources that a manifest gives those requirements.
	from := func(m manifest) (found []any) {
		table := m.uv().Table("sources")
		for _, name := range sortedKeys(table) {
			if slices.ContainsFunc(slices.Concat(listed, requires), func(text string) bool { return requirementName(text) == normal(name) }) {
				found = append(found, name, table[name])
			}
		}
		return found
	}
	setup := setupRequires(dir)
	return (m.Table["project"] == nil) == (head.Table["project"] == nil) && len(head.Table) > 0 &&
		reflect.DeepEqual(m.uv()["package"], head.uv()["package"]) && slices.Equal(left(m), left(head)) && slices.Equal(requires, had) && why == whyThen &&
		reflect.DeepEqual(m.Table.Table("build-system"), head.Table.Table("build-system")) &&
		reflect.DeepEqual(from(m), from(head)) && reflect.DeepEqual(from(root), from(c.headManifest(r, r.Project))) &&
		(setup == "" || strings.Contains(string(c.head(r, dir, setup)), setupWord))
}

// resolveBuild has uv lock one set of build requirements, as the only
// dependencies of a project that exists for that.
func (c *command) resolveBuild(r *lane.Run, i int) *lane.Stop {
	b := &c.builds[i]
	dir := r.Scratch + "/build-" + strconv.Itoa(i)
	var text strings.Builder
	fmt.Fprintf(&text, "[project]\nname = \"safe-build-requirements\"\nversion = \"0\"\nrequires-python = \"==%s.*\"\ndependencies = [%s]\n", c.rt.version, quoted(b.requires))
	fmt.Fprintf(&text, "[tool.uv]\npackage = false\nenvironments = [\"sys_platform == 'linux'\"]\n")
	if limits, _ := c.root.uv().Strings("build-constraint-dependencies"); len(limits) > 0 {
		fmt.Fprintf(&text, "constraint-dependencies = [%s]\n", quoted(limits))
	}
	if lane.WriteFile(dir+"/pyproject.toml", []byte(text.String())) != nil {
		return lane.Broken("cannot prepare lane storage", "fix temporary storage and retry")
	}
	words := []string{"lock", "--no-build", "--no-config", "--default-index", publicIndex}
	cooldown := time.Duration(r.Policy.CooldownDays) * 24 * time.Hour
	cutoff := time.Now().Add(-cooldown).UTC()
	said, _, code := c.rt.plan(dir, append(slices.Clone(words), "--exclude-newer", cutoff.Format(time.RFC3339))...)
	if code != 0 {
		b.committed = false
		said, _, code = c.rt.plan(dir, words...)
	}
	if code != 0 {
		say(r, said)
		return c.beyond(r, "a build of the project's own packages whose requirements ("+some(b.requires)+") cannot be resolved from PyPI's wheels")
	}
	raw, err := lane.ReadFile(dir + "/uv.lock")
	if err != nil {
		return lane.Broken("the resolved build requirements cannot be read back", "fix temporary storage and retry")
	}
	lock, err := readLock(raw)
	if err != nil {
		return lane.Broken("the resolved build requirements cannot be read back ("+err.Error()+")", "retry")
	}
	for _, p := range lock.packages {
		if p.local() {
			continue
		}
		if len(c.usable(p)) == 0 {
			return c.beyond(r, "the build requirement "+p.spec()+" without a wheel for this machine")
		}
		b.packages = append(b.packages, p)
	}
	return nil
}

func quoted(list []string) string {
	words := make([]string, len(list))
	for i, item := range list {
		words[i] = strconv.Quote(item)
	}
	return strings.Join(words, ", ")
}

var machines = map[string]string{"amd64": "x86_64", "arm64": "aarch64"}

// usable are the wheels that can fit this interpreter and this machine. The
// one of them to install is uv's choice.
func (c *command) usable(p pkg) (found []file) {
	digits := strings.ReplaceAll(c.rt.version, ".", "")
	for _, f := range p.wheels() {
		parts := strings.Split(strings.TrimSuffix(path.Base(f.url), ".whl"), "-")
		if len(parts) < 5 {
			continue
		}
		parts = parts[len(parts)-3:]
		pythons, abis, platforms := strings.Split(parts[0], "."), strings.Split(parts[1], "."), strings.Split(parts[2], ".")
		python := slices.Contains(pythons, "py3") || slices.Contains(pythons, "cp"+digits) || slices.Contains(pythons, "py"+digits) || slices.Contains(abis, "abi3")
		platform := slices.ContainsFunc(platforms, func(name string) bool {
			return name == "any" || strings.Contains(name, "linux") && strings.HasSuffix(name, "_"+machines[goruntime.GOARCH])
		})
		if python && platform {
			found = append(found, f)
		}
	}
	return found
}

// --- after the judgement ------------------------------------------------------

func (c *command) wheelhouse(r *lane.Run) string { return r.Scratch + "/wheels" }

// fetchLimit bounds the download of all the build requirements.
const fetchLimit = 10 * time.Minute

// fetchBuilds downloads the judged wheels of the build requirements, each held
// to its digest. It runs before anything is published: a project without its
// own package would be a broken one.
func (c *command) fetchBuilds(r *lane.Run) *lane.Stop {
	if len(c.builds) == 0 {
		return nil
	}
	if os.MkdirAll(c.wheelhouse(r), 0o700) != nil {
		return lane.Broken("cannot prepare lane storage", "fix temporary storage and retry")
	}
	ctx, cancel := context.WithTimeout(context.Background(), fetchLimit)
	defer cancel()
	proxies := func(request *http.Request) (*url.URL, error) { return proxyFor(r, request.URL) }
	client := &http.Client{Transport: &http.Transport{Proxy: proxies, TLSHandshakeTimeout: 20 * time.Second}}
	for _, b := range c.builds {
		for _, p := range b.packages {
			for _, f := range c.usable(p) {
				to := c.wheelhouse(r) + "/" + path.Base(f.url)
				if lane.Exists(to) {
					continue
				}
				if err := fetchWheel(ctx, client, f, to); err != nil {
					return lane.Missing("the build requirement "+p.spec()+" could not be fetched: "+laneredact.Text(err.Error()), "check connectivity and retry")
				}
			}
		}
	}
	return nil
}

// proxyFor is the caller's own proxy. What comes through it is held to a
// digest.
func proxyFor(r *lane.Run, to *url.URL) (*url.URL, error) {
	if _, testing := seam.Value("releases_base"); testing || to.Scheme != "https" {
		return nil, nil
	}
	for _, name := range []string{"https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"} {
		if value := r.Gate.Host.Caller.Get(name); value != "" {
			if !strings.Contains(value, "://") {
				value = "http://" + value
			}
			return url.Parse(value)
		}
	}
	return nil, nil
}

func fetchWheel(ctx context.Context, client *http.Client, f file, to string) error {
	address := f.url
	if base, ok := seam.Value("releases_base"); ok {
		where, err := url.Parse(address)
		if err != nil {
			return err
		}
		address = base + where.EscapedPath()
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	answer, err := client.Do(request)
	if err != nil {
		return err
	}
	defer answer.Body.Close()
	if answer.StatusCode != http.StatusOK {
		return fmt.Errorf("the index answered HTTP %d", answer.StatusCode)
	}
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	sum := sha256.New()
	if _, err := io.Copy(io.MultiWriter(out, sum), answer.Body); err != nil {
		os.Remove(to)
		return err
	}
	if "sha256:"+hex.EncodeToString(sum.Sum(nil)) != f.hash {
		os.Remove(to)
		return fmt.Errorf("%s is not the file its digest names", path.Base(to))
	}
	return nil
}

// Finish builds and installs the project's own packages, as uv does it: their
// code and their judged build requirements run now, with the caller's
// environment. uv gets no index, so a demand nobody judged cannot be met.
func (c *command) Finish(r *lane.Run) *lane.Stop {
	if len(c.own) == 0 {
		c.keepJudged(r)
		return nil
	}
	words := slices.Concat(c.sync("--inexact", "--offline", "--no-index", "--find-links", c.wheelhouse(r)), c.line.build)
	cmd := &exec.Cmd{Path: c.rt.uv, Args: append([]string{c.rt.uv}, words...), Dir: r.Project, Env: c.buildEnvironment(r)}
	var said sharedBuffer
	cmd.Stdout, cmd.Stderr = &said, &said
	code := r.Child(cmd, uvLimit)
	var names []string
	for _, own := range c.own {
		names = append(names, own.name)
	}
	if code == 0 {
		r.Say("built and installed the project's own %s", some(names))
		c.keepJudged(r)
		return nil
	}
	if !slices.ContainsFunc(c.builds, func(b build) bool { return !b.asked }) {
		// The backend may ask for more than its source says, or for the network.
		say(r, said.Bytes())
		return r.OneShot("the judged packages are installed, and the project's own " + some(names) + " cannot be built with the judged build requirements alone")
	}
	stop := failed(r, "the judged packages are installed, and the build of the project's own "+some(names)+" failed", said.Bytes(), code, "")
	stop.Line = fmt.Sprintf("safe: uv %s [lane: project] — %s; fix the cause and retry, or leave the project itself out with uv sync --no-install-local; no package was blocked", r.Verb, stop.Stake)
	return stop
}

// buildEnvironment is the caller's own, since the project's build is its own
// code, with what the lane decides for uv in place of the caller's.
func (c *command) buildEnvironment(r *lane.Run) (env []string) {
	caller := r.Gate.Host.Caller
	for _, name := range caller.Names() {
		if !strings.HasPrefix(name, "UV_") && name != "VIRTUAL_ENV" && name != "PATH" {
			env = append(env, name+"="+caller.Get(name))
		}
	}
	for _, item := range c.rt.env {
		name, _, _ := strings.Cut(item, "=")
		if name == "PATH" || strings.HasPrefix(name, "UV_") && !strings.HasPrefix(name, "UV_INDEX") && !strings.Contains(name, "INDEX_URL") && name != "UV_DEFAULT_INDEX" && name != "UV_PYTHON" {
			env = append(env, item)
		}
	}
	return append(env, "UV_PYTHON="+r.Project+"/"+treeName+"/bin/python")
}

// directoryOf is the directory a file address names.
func directoryOf(address string) (string, bool) {
	u, err := url.Parse(strings.TrimSuffix(address, ")"))
	if err != nil || u.Scheme != "file" || u.Path == "" {
		return "", false
	}
	return filepath.Clean(u.Path), true
}
