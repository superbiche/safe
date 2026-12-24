//go:build linux

package npm

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
)

// npmLimit ends an npm that will not end: a large project on a slow registry
// takes minutes.
const npmLimit = time.Hour

// Resolve makes the plan, a lockfile npm wrote or the one on disk.
func (c *command) Resolve(r *lane.Run) *lane.Stop {
	r.Plan.Frozen, r.Plan.AgeFilter = r.Verb == "ci", true
	r.Plan.OwnScripts = r.Verb == "ci" || r.Verb == "install" && len(c.specs) == 0
	r.Plan.Lockfile, r.Plan.Manifest = c.projection+"/package-lock.json", c.projection+"/package.json"
	r.Plan.Members, r.Plan.Targets = c.paths(), c.targets
	for _, path := range c.paths() {
		r.Plan.MemberManifests = append(r.Plan.MemberManifests, projectlane.MemberScriptInput{Rel: path, ManifestFile: c.projection + "/" + path + "/package.json"})
	}
	if stop := c.plan(r); stop != nil {
		return stop
	}
	raw, err := lane.ReadFile(r.Plan.Lockfile)
	if err != nil || !current(raw) {
		return lane.Refuse(host.Policy, "the plan is a lockfile that is not version 2 or 3", "retry after repairing the project").As(lane.ProjectShape)
	}
	if stop := c.rewritten(r); stop != nil {
		return stop
	}
	// The scopes and registries npm found are decided before any public service
	// hears one of the names.
	_, stop := c.admit(r, projectlane.AdmitInput{LockfileFile: r.Plan.Lockfile, RegistriesFile: c.registries(r), RegistriesOnly: true}, false)
	return stop
}

func (c *command) plan(r *lane.Run) *lane.Stop {
	switch r.Verb {
	case "ci":
		return c.keepLockfile(r, "fix the cause npm printed and retry")
	case "dedupe", "prune":
		if !c.hasLock {
			return lane.Refuse(host.Policy, "npm "+r.Verb+" on a project with no lockfile is not covered by the project lane: without one npm works from the installed tree, which the lane does not read",
				"run npm install first, so that the project has a lockfile, then retry").As(lane.ProjectShape)
		}
	}
	if stop := c.project(r); stop != nil {
		return stop
	}
	// Without a duplicate, npm dedupe writes no lockfile, and nothing says that
	// the one on disk is in step with the manifest.
	if r.Verb == "dedupe" && (!lane.Exists(r.Plan.Lockfile) || sameContent(r.Plan.Before, r.Plan.Lockfile)) {
		return c.keepLockfile(r, "run npm install first, so that the lockfile is in step with the manifest, then retry")
	}
	return nil
}

// keepLockfile makes the lockfile on disk the plan, byte for byte, once npm's
// own frozen check accepts it.
func (c *command) keepLockfile(r *lane.Run, todo string) *lane.Stop {
	said, code := c.rt.run(c.frozen, npmLimit, c.lines(r).check()...)
	if code != 0 {
		return failed(r, "npm's own frozen check failed", said, code, todo)
	}
	if lane.Copy(r.Plan.Before, r.Plan.Lockfile) != nil {
		return lane.Broken("cannot prepare the judged plan", "fix temporary storage and retry")
	}
	return nil
}

// heldBackLimit is how many packages one command lets through npm's
// release-age filter because nothing older satisfies the project. A release
// train is some tens of packages.
const heldBackLimit = 40

// project has npm write the plan. When every version a dependency accepts is
// inside the cooldown, npm ends with an error that calls the version missing.
// Its filter then lets that one name through and npm resolves again: safe's own
// reading judges whatever it takes, says until when to wait, and puts the
// question to the operator as for any version inside the window.
func (c *command) project(r *lane.Run) *lane.Stop {
	for try := 1; ; try++ {
		said, code := c.rt.run(c.projection, npmLimit, c.lines(r).projection()...)
		if code == 0 {
			return nil
		}
		name, wanted := heldBack(said)
		if name == "" || r.Policy.CooldownDays == 0 {
			return failed(r, "the projection failed", said, code, "fix the cause npm printed and retry")
		}
		if try > heldBackLimit || slices.Contains(c.excludes, name) || !projectlane.ValidPackageName(name) || strings.ContainsAny(name, "*?[]{}()!,") {
			return tooYoung(r, wanted)
		}
		r.Say("every version of %s that this command can take is inside the cooldown; npm resolves it without its release-age filter, and its age is judged below", laneredact.Text(wanted))
		c.exclude(name)
		if os.RemoveAll(c.projection) != nil || c.copyTo(c.projection) != nil {
			return lane.Broken("cannot prepare the projection", "fix temporary storage and retry")
		}
		if stop := c.configure(r); stop != nil {
			return stop
		}
	}
}

func tooYoung(r *lane.Run, wanted string) *lane.Stop {
	days := r.Policy.CooldownDays
	return lane.Refuse(host.Operator, fmt.Sprintf("the cooldown holds back every version of %s that this command can take (install.cooldown_days is %d)", wanted, days),
		fmt.Sprintf("retry when a version of it is %d days old, or name an older version of the package that needs it", days))
}

var ageError = regexp.MustCompile(`(?m)^npm (?:error|ERR!) notarget No matching version found for (\S.*) with a date before `)

// heldBack reads which package npm found no version of outside the cooldown,
// from the one message npm has for it.
func heldBack(said []byte) (name, wanted string) {
	found := ageError.FindSubmatch(said)
	if found == nil {
		return "", ""
	}
	wanted = string(found[1])
	if at := strings.Index(wanted[1:], "@"); at >= 0 {
		return wanted[:at+1], wanted
	}
	return "", ""
}

// current reports whether bytes are a lockfile with a package map.
func current(raw []byte) bool {
	h := versionOf(raw)
	return h.packages && (h.version == 2.0 || h.version == 3.0)
}

// Fetch asks npm for the archive of one package of the plan. Its version is
// the lockfile's, whatever its age.
func (c *command) Fetch(r *lane.Run, name, version, dir string) {
	l := c.lines(r)
	args := slices.Concat([]string{"pack", name + "@" + version, "--ignore-scripts"}, l.places(),
		[]string{"--pack-destination=" + dir, "--dry-run=false", "--min-release-age=0"}, l.tarballs())
	c.rt.run(c.projection, npmLimit, args...)
}

// Admit holds the sources that npm resolved to the rules, by safe's reading
// and by npm's.
func (c *command) Admit(r *lane.Run) *lane.Stop {
	if c.rooted {
		raw, err := lane.ReadFile(r.Plan.Lockfile)
		if err != nil {
			return lane.Broken("the projected lockfile could not be checked", "rerun install.sh and retry")
		}
		if findings := projectlane.AdmitLockfileFindingsWithMembers(raw, c.paths()); len(findings) > 0 {
			return lane.Refuse(host.Policy, "the projected lockfile cannot be admitted ("+shown(findings)+")", "repair the workspace configuration and retry")
		}
	}
	admission, stop := c.admit(r, projectlane.AdmitInput{LockfileFile: r.Plan.Lockfile, RegistriesFile: c.registries(r)}, false)
	if stop != nil {
		return stop
	}
	return c.agree(r, admission)
}

// Publication is the judged lockfile with the manifests npm rewrote. Every
// file the command rests on must still be what was read.
func (c *command) Publication(r *lane.Run) (request projectlane.BindRequest, stop *lane.Stop) {
	unread := func(name string) *lane.Stop {
		return lane.Broken("the judged "+name+" cannot be read back", "fix temporary storage and retry")
	}
	add := func(to *[]projectlane.File, from, rel string) {
		raw, err := lane.ReadFile(from + "/" + rel)
		if err != nil {
			stop = unread(rel)
		}
		*to = append(*to, projectlane.File{Rel: rel, Content: raw})
	}
	request.Live = c.live
	add(&request.Publish, c.projection, "package-lock.json")
	if len(c.members) == 0 {
		add(&request.Publish, c.projection, "package.json")
	} else {
		for _, rel := range c.changed {
			add(&request.Publish, c.projection, rel)
		}
		for _, rel := range c.kept {
			add(&request.Copy, c.snapshot, rel)
		}
	}
	for _, m := range c.members {
		request.Live[m.path+"/package.json"] = m.digest
	}
	request.Selection.Members = c.paths()
	if r.Plan.LockOnly {
		return request, stop
	}
	if c.hasConfig {
		add(&request.Copy, c.snapshot, ".npmrc")
	}
	request.Selection = c.selection
	request.Selection.Members = c.paths()
	if r.Verb == "ci" {
		request.Selection.SelectedRoots = c.targets
	}
	for _, m := range c.members {
		for _, bin := range m.bins {
			request.MemberBins = append(request.MemberBins, projectlane.MemberBin{Member: m.path, Rel: bin})
		}
	}
	request.Env = c.rt.env
	request.Argv = slices.Concat([]string{c.rt.node, c.rt.scratch + "/" + probeName, c.rt.dir, "config-stage", c.rt.scratch + "/" + configIn}, c.rt.npm, c.lines(r).install())
	return request, stop
}

// --- npm's own words ----------------------------------------------------------------

var (
	errorLine = regexp.MustCompile(`(?m)^npm (?:error|ERR!)(?: (.*))?$`)
	errorCode = regexp.MustCompile(`(?m)^npm (?:error|ERR!) code ([A-Za-z0-9_-]+)`)
)

const maxDiagnostic = 14

// failed shows what npm said of a failure and stops with npm's own status.
func failed(r *lane.Run, what string, said []byte, code int, todo string) *lane.Stop {
	shown := sayNpm(r, said)
	text := fmt.Sprintf("%s with npm exit %d", what, code)
	if found := errorCode.FindSubmatch(said); found != nil {
		text += " (code " + string(found[1]) + ")"
	}
	return lane.Refuse(code, text+"; "+shown, todo)
}

// sayNpm prints npm's error lines, or the end of its output when it has none,
// and says which.
func sayNpm(r *lane.Run, said []byte) string {
	var errs []string
	for _, line := range errorLine.FindAllSubmatch(said, -1) {
		errs = append(errs, string(line[1]))
	}
	if n := sayLines(r, "npm: ", beforeUsage(errs), false, maxDiagnostic); n > 0 {
		return "npm's diagnostic is above"
	}
	var lines []string
	for line := range bytes.Lines(said) {
		lines = append(lines, string(line))
	}
	if n := sayLines(r, "npm output: ", lines, true, 12); n > 0 {
		return "npm printed no error line that could be read, so the end of its output is above"
	}
	return "npm printed nothing"
}

// beforeUsage leaves out the text of `npm help` that follows a message about a
// wrong command: the description, an empty line, then Usage.
func beforeUsage(lines []string) []string {
	at := slices.Index(lines, "Usage:")
	if at < 0 {
		return lines
	}
	for at > 0 && strings.TrimSpace(lines[at-1]) == "" {
		at--
	}
	return lines[:max(at-1, 0)]
}

func sayLines(r *lane.Run, prefix string, lines []string, last bool, limit int) (n int) {
	var texts []string
	for _, line := range lines {
		if text := laneredact.Text(strings.TrimRight(line, "\r\n")); strings.TrimSpace(text) != "" {
			texts = append(texts, text)
		}
	}
	if len(texts) > limit && last {
		texts = texts[len(texts)-limit:]
	}
	for _, text := range texts[:min(len(texts), limit)] {
		r.Gate.Host.Errorf("%s%s", prefix, text)
	}
	return len(texts)
}
