//go:build linux

package npm

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
)

// Read establishes everything the plan rests on. The order matters:
//
//   - a file is known to be a regular one before it is read, and is read once;
//   - every lockfile npm may read is admitted before npm runs on it, since a
//     fetch cannot be undone by a refusal;
//   - what is unsafe on every project refuses at once; what only the project's
//     shape keeps the lane from judging is collected, and decides the route
//     after all the checks.
func (c *command) Read(r *lane.Run) *lane.Stop {
	if named := r.Gate.Selectors.ProjectDir; named != "" && !c.prefixed {
		return r.Unsupported("a --prefix/--cwd project selector naming the directory " + laneredact.Text(named)).As(lane.CommandForm)
	}
	for _, step := range []func(*lane.Run) *lane.Stop{c.parse, c.copyProject, c.workspaces, c.window, c.baseline} {
		if stop := step(r); stop != nil {
			return stop
		}
	}
	list, members := c.held(r), append(c.paths(), c.dropped(r)...)
	for _, h := range list {
		if stop := h.decode(r); stop != nil {
			return stop
		}
		if stop := h.paths(r, members); stop != nil {
			return stop
		}
	}
	if stop := c.checkLatestPrivate(r); stop != nil {
		return stop
	}
	admission, stop := c.admit(r, c.sourcesForPreConfig(r), true)
	if stop != nil {
		return stop
	}
	// A private registry can serve no publish time, and its packages are not
	// under the public cooldown.
	c.exclude(admission.PrivateNamespaces...)
	for _, h := range list {
		if stop := h.entries(r, members); stop != nil {
			return stop
		}
	}
	for _, h := range list {
		if h.unknown != "" {
			return r.Standing(r.Unsupported(h.unknown).As(lane.ProjectShape), nil)
		}
	}
	if c.unadmitted {
		// No npm of the lane may read that file: the route is decided now.
		return r.Decide(c.snapshot, ".npmrc")
	}
	switch err := c.rt.capability(); {
	case errors.As(err, new(unfit)):
		return r.Standing(r.Unsupported(err.Error()).As(lane.ManagerCapability), nil)
	case err != nil:
		return lane.Broken("the selected npm's definitions cannot be read", breakageAbove)
	}
	if stop := c.agree(r, admission); stop != nil {
		return stop
	}
	for _, to := range []string{c.projection, c.frozen} {
		if c.copyTo(to) != nil {
			return lane.Broken("cannot prepare the projection", "fix temporary storage and retry")
		}
	}
	if stop := c.configure(r); stop != nil {
		return stop
	}
	if c.hasLatest() {
		// Check effective registry mappings (including ruling a43 private scopes)
		// before contacting any public registry to translate @latest.
		pre := c.sourcesForPreConfig(r)
		pre.RegistriesFile = c.registries(r)
		if _, stop := c.admit(r, pre, true); stop != nil {
			return stop
		}
		if stop := c.translateLatest(r); stop != nil {
			return stop
		}
	}
	sources := c.sources(r)
	sources.RegistriesFile = c.registries(r)
	finalAdmission, stop := c.admit(r, sources, true)
	if stop != nil {
		return stop
	}
	if len(c.origSpecs) > 0 {
		if stop := c.agree(r, finalAdmission); stop != nil {
			return stop
		}
	}
	return r.Decide(c.snapshot, ".npmrc")
}

// projectFiles are the files of the project npm reads, besides the manifests
// of its workspaces.
var projectFiles = []string{"package.json", "package-lock.json", ".npmrc"}

// copyProject takes the one copy every later step reads.
func (c *command) copyProject(r *lane.Run) *lane.Stop {
	at := func(name string) string { return r.Project + "/" + name }
	link := func(name string) bool { return lane.Exists(at(name)) && !lane.Regular(at(name)) }
	switch {
	case !lane.Regular(at("package.json")):
		return r.Unsupported("a project without a regular package.json (missing, a link or a special file)")
	case link("package-lock.json"):
		return r.Unsupported("a package-lock.json that is a link or a special file")
	case link("npm-shrinkwrap.json"):
		return r.Unsupported("an npm-shrinkwrap.json that is a link or a special file")
	case lane.Exists(at("npm-shrinkwrap.json")):
		return r.Standing(r.Unsupported("a project with an npm-shrinkwrap.json (npm would use it instead of package-lock.json)").As(lane.ProjectShape), []string{"npm-shrinkwrap.json"})
	case link(".npmrc"):
		return r.Unsupported("a project .npmrc that is not a regular file")
	}
	c.live = map[string]string{"npm-shrinkwrap.json": "absent"}
	for _, name := range projectFiles {
		c.live[name] = "absent"
		if !lane.Exists(at(name)) {
			continue
		}
		raw, err := lane.ReadFile(at(name))
		if err == nil {
			err = lane.WriteFile(c.snapshot+"/"+name, raw)
		}
		if err != nil {
			return lane.Broken("cannot snapshot "+name, "verify the project files and retry")
		}
		c.live[name] = lane.Digest(raw)
	}
	c.hasLock, c.hasConfig = c.live["package-lock.json"] != "absent", c.live[".npmrc"] != "absent"
	if c.hasLock {
		r.Plan.Before = c.snapshot + "/package-lock.json"
	}
	if !r.Plan.LockOnly && !realDirectory(at("node_modules")) {
		return r.Unsupported("a node_modules that is a symbolic link or not a directory")
	}
	return nil
}

// copyTo gives a directory the project's files as they were read.
func (c *command) copyTo(dir string) error {
	names := []string{"package.json"}
	if c.hasLock {
		names = append(names, "package-lock.json")
	}
	if c.hasConfig {
		names = append(names, ".npmrc")
	}
	for _, path := range c.paths() {
		names = append(names, path+"/package.json")
	}
	for _, name := range names {
		if err := lane.Copy(c.snapshot+"/"+name, dir+"/"+name); err != nil {
			return err
		}
	}
	return nil
}

// window reads the cooldown, and the packages the command names exactly. npm
// would refuse such a version inside the window with an error that says
// nothing of the wait, so its filter lets the name through: safe's own reading
// judges the version, and has its date.
func (c *command) window(r *lane.Run) *lane.Stop {
	policy, err := lane.Cooldown(r.Config)
	if err != nil {
		return lane.Refuse(host.Policy, "the configuration key install.cooldown_days is "+laneredact.Text(err.Error())+", which the lane cannot honour (a whole number of days from 0 to 36500)",
			"set install.cooldown_days in the operator's run configuration to a whole number of days from 0 to 36500 (0 disables the cooldown), then retry")
	}
	r.Policy = policy
	for _, spec := range c.specs {
		if name, ok := projectlane.LatestArg(spec); ok {
			if strings.ContainsAny(name, "*?[]{}()!,") {
				return r.Unsupported("a named package whose name carries a glob character, which cannot be excluded from the release-age filter by name").As(lane.CommandForm)
			}
			c.exclude(name)
			continue
		}
		if !projectlane.ExactArg(spec) {
			continue
		}
		_, name, version := projectlane.ClassifyArg(spec)
		// npm reads an excluded name as a pattern.
		if strings.ContainsAny(name, "*?[]{}()!,") {
			return r.Unsupported("a named package whose name carries a glob character, which cannot be excluded from the release-age filter by name").As(lane.CommandForm)
		}
		r.Plan.Roots = append(r.Plan.Roots, projectlane.NamedRoot{Name: name, Version: version})
		c.exclude(name)
	}
	if !host.Executable(r.Gate.Host.Dir + "/safe-audit") {
		return lane.Missing("the advisory reader is unavailable", "rerun install.sh")
	}
	return nil
}

func (c *command) exclude(names ...string) {
	c.excludes = append(c.excludes, names...)
	slices.Sort(c.excludes)
	c.excludes = slices.Compact(c.excludes)
}

// --- the lockfiles there are ------------------------------------------------------

// held is a lockfile the command starts from: the baseline, or the one on disk
// when it is another.
type held struct {
	path string
	// text and one name it in a message: "the committed lockfile", "a
	// committed lockfile".
	text, one string
	base      lane.Baseline
	// packages: it has a package map. unknown says why its version is none the
	// lane recognises.
	packages bool
	unknown  string
}

const cannotTell = ", so what the command introduces cannot be told"

func isDocument(raw []byte) bool {
	var doc any
	return json.Unmarshal(raw, &doc) == nil && doc != nil && doc != false
}

// baseline chooses what the command is compared with, and names the
// directories that were workspaces and are none now.
func (c *command) baseline(r *lane.Run) *lane.Stop {
	if _, stop := r.ChooseBaseline(r.Plan.Before, isDocument); stop != nil {
		return stop
	}
	for _, dir := range c.dropped(r) {
		if lane.Exists(r.Project + "/" + dir + "/node_modules") {
			name := laneredact.Text(dir)
			r.Say("%s is no longer a workspace member; its %s/node_modules is left as it is and is not verified", name, name)
		}
	}
	return nil
}

func (c *command) held(r *lane.Run) (list []*held) {
	base := r.Baseline()
	if base.File != "" {
		list = append(list, &held{path: base.File, text: "the " + base.Kind + " lockfile", one: "a " + base.Kind + " lockfile", base: base})
	}
	if c.hasLock && !base.IsDisk {
		const onDisk = "the lockfile on disk"
		list = append(list, &held{path: r.Plan.Before, text: onDisk, one: onDisk, base: lane.Baseline{Kind: "disk"}})
	}
	return list
}

// dropped are the former workspaces the lockfiles still link. They are
// admitted there, so that the command can leave them behind.
func (c *command) dropped(r *lane.Run) (dirs []string) {
	for _, h := range c.held(r) {
		dirs = append(dirs, droppedMembers(h.path, c.paths())...)
	}
	slices.Sort(dirs)
	return slices.Compact(dirs)
}

// decode reads the lockfile's own version. The checks of paths, identities and
// links after it never depend on the version it declares.
func (h *held) decode(r *lane.Run) *lane.Stop {
	raw, err := os.ReadFile(h.path)
	if err != nil || !isDocument(raw) {
		return h.base.Refuse(h.text+" cannot be parsed"+cannotTell, "repair the lockfile and retry")
	}
	v := versionOf(raw)
	h.packages = v.packages
	switch {
	case v.version == 2.0 || v.version == 3.0:
		if !v.packages {
			// Malformed, not older: nothing in it can be read.
			return h.base.Refuse(h.text+" declares version 2 or 3 and has no package map, so it cannot be decoded and what the command introduces cannot be told", "repair the lockfile and retry")
		}
	case v.version == 1.0, !v.declared && v.dependencies && !v.packages:
		r.Collect(h.text+" is not a version 2 or 3 lockfile", "package-lock.json")
	default:
		text := "none declared"
		if v.version != nil && v.version != false {
			text = fmt.Sprint(v.version)
		}
		h.unknown = h.text + " is of a version the lane does not recognise (" + laneredact.Text(text[:min(len(text), 40)]) + ")"
	}
	return nil
}

// lockVersion is what the top of a lockfile says of its format.
type lockVersion struct {
	version                          any
	declared, packages, dependencies bool
}

func versionOf(raw []byte) (v lockVersion) {
	var doc map[string]json.RawMessage
	json.Unmarshal(raw, &doc)
	object := func(key string) bool { return strings.HasPrefix(strings.TrimSpace(string(doc[key])), "{") }
	v.packages, v.dependencies = object("packages"), object("dependencies")
	if text, ok := doc["lockfileVersion"]; ok {
		v.declared = true
		json.Unmarshal(text, &v.version)
	}
	return v
}

// paths holds every key of the package map to the tree. npm loads all of them,
// referenced or not.
func (h *held) paths(r *lane.Run, members []string) *lane.Stop {
	if !h.packages {
		return nil
	}
	raw, err := os.ReadFile(h.path)
	if err != nil {
		return h.base.Refuse(h.text+" could not be checked", "rerun install.sh and retry")
	}
	findings := projectlane.AdmitLockfileFindingsWithMembers(raw, members)
	first := func(reason string) (string, bool) {
		at := slices.IndexFunc(findings, func(f projectlane.AdmitFinding) bool { return f.Reason == reason })
		if at < 0 {
			return "", false
		}
		return findings[at].Detail, true
	}
	if detail, found := first(projectlane.ReasonLockfilePathsOutside); found {
		return lane.Refuse(host.Policy, h.text+" names a path outside the tree ("+detail+"), which is not covered by the project lane", "repair the lockfile and retry")
	}
	if detail, found := first(projectlane.ReasonLockfileUnreadable); found {
		return h.base.Refuse(h.text+" cannot be decoded ("+laneredact.Text(detail)+")"+cannotTell, "repair the lockfile and retry")
	}
	if len(findings) > 0 {
		r.Collect(h.text+" that the lane cannot admit ("+shown(findings)+")", "package-lock.json")
	}
	return nil
}

// entries reads the graph. A link out of the project, an identity that cannot
// stand in a URL and a private name in the wrong case are unsafe wherever they
// are.
func (h *held) entries(r *lane.Run, members []string) *lane.Stop {
	if !h.packages {
		return nil
	}
	hosts, stop := r.Hosts()
	if stop != nil {
		return stop
	}
	graph, err := projectlane.LoadGraphAnyVersion(h.path, hosts)
	verdict := projectlane.Bindability{}
	if err == nil {
		verdict, err = projectlane.CheckLinksInRoot(graph, projectlane.CheckBindable(graph, nil), r.Project)
	}
	if err != nil {
		return h.base.Refuse(h.text+" cannot be read"+cannotTell, "repair the lockfile and retry")
	}
	var unbound *projectlane.Unbound
	for i, entry := range verdict.Unbound {
		switch entry.Reason {
		case projectlane.ReasonLinkOutsideProject, projectlane.ReasonIdentityInvalid, projectlane.ReasonPrivateCaseMismatch:
			return lane.Refuse(host.Policy, h.one+" with an entry that is not safe to read ("+entryText(entry)+"), which is not covered by the project lane", "repair the lockfile and retry")
		case projectlane.ReasonPrivateOriginMismatch, projectlane.ReasonPrivateOriginConflict:
			// The decision rules on these.
		default:
			if unbound == nil {
				unbound = &verdict.Unbound[i]
			}
		}
	}
	foreign := func(o projectlane.Occurrence) bool {
		return (o.Kind == projectlane.KindLink || o.Kind == projectlane.KindLocal) && !slices.Contains(members, o.Origin)
	}
	switch {
	case unbound != nil:
		r.Collect(h.one+" with an entry safe cannot bind ("+entryText(*unbound)+")", "package-lock.json")
	case slices.ContainsFunc(graph.Occurrences, foreign):
		r.Collect(h.one+" with in-project links", "package-lock.json")
	}
	return nil
}

func entryText(entry projectlane.Unbound) string {
	text := entry.Name + "@" + entry.Version
	if entry.Alias != "" {
		text += " installed as " + entry.Alias
	}
	return laneredact.Text(text + ": " + entry.Reason)
}

// --- the sources ------------------------------------------------------------------

// sources is everything the command starts from that names a package.
func (c *command) sources(r *lane.Run) projectlane.AdmitInput {
	in := projectlane.AdmitInput{Args: c.specs, ManifestFile: c.snapshot + "/package.json", LockfileFile: r.Plan.Before, AllowWorkspaces: c.rooted}
	for _, path := range c.paths() {
		in.MemberManifests = append(in.MemberManifests, projectlane.MemberManifest{Rel: path, File: c.snapshot + "/" + path + "/package.json"})
	}
	if c.hasConfig {
		in.NpmrcFile = c.snapshot + "/.npmrc"
	}
	return in
}

// admit holds every source to the registry rules. snapshot: the sources are
// the project's own files, which can be an established shape. An argument, or
// what npm resolved, never is one.
func (c *command) admit(r *lane.Run, in projectlane.AdmitInput, snapshot bool) (projectlane.Admission, *lane.Stop) {
	view, stop := r.Private()
	if stop != nil {
		return projectlane.Admission{}, stop
	}
	in.Private = view
	admission, err := projectlane.Admit(in)
	switch {
	case snapshot && errors.As(err, new(*projectlane.LockfileError)):
		return admission, lane.Missing("the committed lockfile cannot be decoded"+cannotTell, "repair the lockfile and retry")
	case err != nil:
		return admission, lane.Broken("admission cannot read its inputs ("+err.Error()+")", "repair the manifest or lockfile and retry")
	case admission.Ok:
		return admission, nil
	}
	if stop := privateRefusal(admission.Refusals); stop != nil {
		return admission, stop
	}
	if !snapshot {
		return admission, r.Unsupported(refusalText(admission.Refusals[0]))
	}
	for _, route := range []string{projectlane.RouteRefuse, projectlane.RouteFixMember} {
		at := slices.IndexFunc(admission.Refusals, func(f projectlane.Refusal) bool { return f.Route == route })
		switch {
		case at < 0:
		case route == projectlane.RouteRefuse:
			return admission, r.Unsupported(refusalText(admission.Refusals[at]))
		default:
			return admission, lane.Refuse(host.Policy, refusalText(admission.Refusals[at]), "correct the workspace member manifest and retry")
		}
	}
	for _, refusal := range admission.Refusals {
		r.Collect(refusalText(refusal), refusal.File)
		c.unadmitted = c.unadmitted || refusal.File == ".npmrc"
	}
	return admission, nil
}

// privateRefusal is the worst thing found about a private registry. It carries
// its own exit status and is never a question of route.
func privateRefusal(refusals []projectlane.Refusal) *lane.Stop {
	for _, code := range []int{host.Blocked, host.Operator, host.Policy} {
		for _, refusal := range refusals {
			if refusal.Exit != code {
				continue
			}
			todo := "fix the private-registry configuration and retry"
			switch refusal.Where {
			case "configuration.private_scope":
				todo = "map the scope to its registered private origin in ~/.npmrc or project .npmrc (or remove the stale registry via safe run private-registry remove), then retry"
			case "configuration.private_name_case":
				todo = "use the exact lowercase package name matching the registered private namespace, then retry"
			}
			return lane.Refuse(code, refusalText(refusal), todo)
		}
	}
	return nil
}

func refusalText(refusal projectlane.Refusal) string {
	text := refusal.Where + ": " + refusal.Reason
	if refusal.Text != "" {
		text += fmt.Sprintf(" (%s)", refusal.Text)
	}
	return laneredact.Text(text)
}

// agree has npm read what admission took for registry requests.
func (c *command) agree(r *lane.Run, admission projectlane.Admission) *lane.Stop {
	switch err := c.rt.agreement(admission.Checked); {
	case errors.As(err, new(unfit)):
		return r.Unsupported(err.Error())
	case err != nil:
		return lane.Broken("the selected npm's parser cannot be asked", breakageAbove)
	}
	return nil
}
