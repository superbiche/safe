//go:build linux

package yarn

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
)

// Resolve makes the plan: the lockfile Yarn writes in the projection, which is
// the one on disk when that is in step with the manifests.
func (c *command) Resolve(r *lane.Run) *lane.Stop {
	_, filters := c.known["npmMinimalAgeGate"]
	r.Plan.Frozen, r.Plan.AgeFilter = c.immutable(r), filters
	r.Plan.OwnScripts = !c.line.lockOnly && !c.line.skipBuild
	r.Plan.Lockfile, r.Plan.Manifest = c.projection+"/yarn.lock", c.projection+"/package.json"
	r.Plan.Members = c.dirs()
	for _, dir := range r.Plan.Members {
		r.Plan.MemberManifests = append(r.Plan.MemberManifests, projectlane.MemberScriptInput{Rel: dir, ManifestFile: c.projection + "/" + dir + "/package.json"})
	}
	if stop := c.present(r); stop != nil {
		return stop
	}
	c.recall(r)
	var lock *lockfile
	var stop *lane.Stop
	if c.told != nil {
		lock, stop = c.written(r)
	} else if stop = c.resolution(r); stop == nil {
		lock, stop = c.move(r)
	}
	if stop != nil {
		return stop
	}
	if stop := c.migrated(r, lock); stop != nil {
		return stop
	}
	if stop := c.rewritten(r); stop != nil {
		return stop
	}
	names, doubt := lock.sources()
	if doubt != "" {
		return r.Unsupported("a plan with " + laneredact.Text(doubt)).As(lane.ProjectShape)
	}
	// The registries of every name found are decided before a public service
	// hears one of them.
	if stop := c.admit(r, names); stop != nil {
		return stop
	}
	if stop := c.decide(r); stop != nil {
		return stop
	}
	if stop := c.explain(r, lock); stop != nil {
		return stop
	}
	return c.roots(r)
}

// immutable reports whether the lockfile must stay as it is: the option, the
// setting, or Yarn's own default in CI.
func (c *command) immutable(r *lane.Run) bool {
	if c.line.verb != "install" || c.line.immutable || c.line.mutable {
		return c.line.immutable
	}
	if text := c.known["enableImmutableInstalls"].text(); text == "true" || c.immutableSet(r) {
		return text == "true"
	}
	env := r.Gate.Host.Caller
	if env.Get("CI") == "false" {
		return false
	}
	return slices.ContainsFunc(words("CI CONTINUOUS_INTEGRATION BUILD_NUMBER RUN_ID"), func(name string) bool { return env.Get(name) != "" })
}

func (c *command) immutableSet(r *lane.Run) bool {
	_, project := c.project.doc["enableImmutableInstalls"]
	_, home := c.home.doc["enableImmutableInstalls"]
	return project || home || r.Gate.Host.Caller.Get("YARN_ENABLE_IMMUTABLE_INSTALLS") != ""
}

func (c *command) resolution(r *lane.Run) *lane.Stop {
	switch {
	case r.Plan.Before == "" && r.Plan.Frozen:
		return lane.Refuse(1, "an immutable install needs a yarn.lock, and the project has none", "run yarn install --immutable=false first, then retry")
	case r.Plan.Before == "" && (c.line.verb == "focus" || c.line.verb == "dedupe"):
		return lane.Refuse(host.Policy, "yarn "+r.Verb+" needs a yarn.lock, and the project has none", "run yarn install first, then retry").As(lane.ProjectShape)
	}
	if stop := c.resolve(r); stop != nil {
		return stop
	}
	if (r.Plan.Frozen || c.line.verb == "focus") && !c.untouched(r) {
		if r.Plan.Frozen {
			return lane.Refuse(1, "the lockfile would have been modified by this install, which is explicitly forbidden (YN0028)", "run yarn install --immutable=false, commit the yarn.lock it writes, then retry")
		}
		return lane.Refuse(host.Policy, "the lockfile is not in step with the manifests, and yarn workspaces focus never updates it", "run yarn install first, then retry").As(lane.ProjectShape)
	}
	return nil
}

func withoutReturns(raw []byte) []byte { return bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n")) }

// untouched reports whether Yarn kept the lockfile on disk. That one is then
// the plan, byte for byte.
func (c *command) untouched(r *lane.Run) bool {
	before, err := lane.ReadFile(r.Plan.Before)
	after, err2 := lane.ReadFile(r.Plan.Lockfile)
	if err != nil || err2 != nil || !bytes.Equal(withoutReturns(before), withoutReturns(after)) {
		return false
	}
	return lane.WriteFile(r.Plan.Lockfile, before) == nil
}

// --- the release age ----------------------------------------------------------------

const minutesPerDay = 24 * 60

var duration = regexp.MustCompile(`\A([0-9]+)([mhdw]?)\z`)

// minutes reads the project's release-age window. Yarn 4 gives it in minutes,
// or as a text with a unit.
func minutes(text string) int {
	found := duration.FindStringSubmatch(text)
	if found == nil {
		return 0
	}
	count, _ := strconv.Atoi(found[1])
	return count * map[string]int{"": 1, "m": 1, "h": 60, "d": minutesPerDay, "w": 7 * minutesPerDay}[found[2]]
}

// window sets Yarn's own release-age filter (Yarn 4 has one) to the longer of
// two windows. The operator's lets through what safe's reading judges by
// itself: a version the command names, and packages of a private registry. The
// project's stands as the project wrote it.
func (c *command) window(r *lane.Run) *lane.Stop {
	view, stop := r.Private()
	if stop != nil {
		return stop
	}
	c.let(view.NpmNamespaces()...)
	days := r.Policy.CooldownDays * minutesPerDay
	if c.own = minutes(c.known["npmMinimalAgeGate"].text()) > days; c.own {
		return nil
	}
	values := map[string]string{"npmMinimalAgeGate": strconv.Itoa(days)}
	if len(c.exempt) > 0 {
		values["npmPreapprovedPackages"] = strings.Join(c.exempt, ",")
	}
	c.rt.impose(c.known, values)
	return nil
}

// heldBackLimit is how many packages one command lets through Yarn's filter
// because every version that fits is inside the operator's window.
const heldBackLimit = 40

// young is Yarn's one message for that.
var young = regexp.MustCompile(`YN0016[^\n]*?((?:@[a-z0-9~_-][a-z0-9._~-]*/)?[A-Za-z0-9~_-][A-Za-z0-9._~-]*)@npm:[^\n]*quarantined`)

// resolve has Yarn write the plan. When every version a dependency accepts is
// inside the operator's window Yarn ends with an error. Its filter then lets
// that one name through: safe's own reading judges the version, says until when
// to wait, and puts the question to the operator.
func (c *command) resolve(r *lane.Run) *lane.Stop {
	args := c.line.arguments()
	if c.line.member != "" {
		args = append([]string{"workspace", c.line.member}, args...)
	}
	for try := 1; ; try++ {
		said, code := c.rt.run(c.projection+"/"+c.within, yarnLimit, args...)
		if code == 0 {
			return nil
		}
		var held []string
		for _, found := range young.FindAllSubmatch(said, -1) {
			if name := string(found[1]); !slices.Contains(c.exempt, name) && !slices.Contains(held, name) {
				held = append(held, name)
			}
		}
		if len(held) == 0 || c.own || try > heldBackLimit {
			return failed(r, "the resolution failed", said, code, "fix the cause Yarn printed and retry")
		}
		r.Say("every version of %s that this command can take is inside the cooldown; Yarn resolves it without its release-age filter, and its age is judged below", laneredact.Text(strings.Join(held, ", ")))
		c.let(held...)
		if stop := c.window(r); stop != nil {
			return stop
		}
		if stop := c.copyTo(r, c.projection); stop != nil {
			return stop
		}
	}
}

// --- what Yarn wrote ------------------------------------------------------------------

// rewritten finds the manifests Yarn changed beside the lockfile.
func (c *command) rewritten(r *lane.Run) *lane.Stop {
	for _, dir := range append([]string{""}, c.dirs()...) {
		name := path.Join(dir, "package.json")
		after, err := lane.ReadFile(c.projection + "/" + name)
		if err != nil {
			return lane.Broken("the "+name+" Yarn wrote cannot be read", breakageAbove)
		}
		if bytes.Equal(after, c.read(name)) {
			continue
		}
		var m manifest
		if json.Unmarshal(after, &m) != nil {
			return lane.Broken("the "+name+" Yarn wrote cannot be read", breakageAbove)
		}
		c.changed = append(c.changed, name)
	}
	if after, err := lane.ReadFile(c.projection + "/" + c.rt.rc); err != nil || !bytes.Equal(after, c.projectConfig()) {
		return r.Unsupported("a command after which Yarn changes " + configFile).As(lane.ProjectShape)
	}
	return nil
}

func unreadable(err error) *lane.Stop {
	return lane.Refuse(host.Policy, "the lockfile Yarn wrote cannot be read ("+laneredact.Text(err.Error())+")", "report it with safe doctor if it repeats").As(lane.ProjectShape)
}

// present notes the format of the lockfile on disk.
func (c *command) present(r *lane.Run) *lane.Stop {
	if r.Plan.Before == "" {
		return nil
	}
	raw, err := lane.ReadFile(r.Plan.Before)
	if err != nil {
		return lane.Broken("cannot read back the snapshot of yarn.lock", "fix temporary storage and retry")
	}
	before, err := readLockfile(raw)
	if err != nil {
		return lane.Broken("cannot read back the snapshot of yarn.lock", "fix temporary storage and retry")
	}
	c.format, c.cacheKey, c.before = before.version, before.cacheKey, raw
	return nil
}

// migrated stops where the plan leaves something behind: a lockfile of a newer
// Yarn, whose format this one does not write, and a cache in the repository.
func (c *command) migrated(r *lane.Run, lock *lockfile) *lane.Stop {
	if c.before == nil {
		return nil
	}
	if c.format > lock.version {
		c.collect(r, fmt.Sprintf("a lockfile of format %d, which Yarn %s would take back to format %d (name the Yarn that wrote it in packageManager or in the version manager)", c.format, c.rt.version, lock.version), "yarn.lock")
	}
	if !bytes.Equal(withoutReturns(c.before), withoutReturns(c.projected(r))) && c.keptCache(r) {
		c.collect(r, "a package cache that is committed (.yarn/cache), which the lane does not update", "yarn.lock")
	}
	if stop := c.decide(r); stop != nil {
		return stop
	}
	c.moves(r, lock)
	return nil
}

func (c *command) projected(r *lane.Run) []byte {
	raw, _ := lane.ReadFile(r.Plan.Lockfile)
	return raw
}

// keptCache reports whether the repository holds Yarn's archives.
func (c *command) keptCache(r *lane.Run) bool {
	entries, _ := os.ReadDir(r.Project + "/.yarn/cache")
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".zip") && entry.Type().IsRegular() {
			head, err := lane.ReadCommitted(r.Gate.Host, r.Project, ".yarn/cache/"+entry.Name())
			return err != nil || head.Found
		}
	}
	return false
}

// failed shows what Yarn said of a failure and stops with its own status.
func failed(r *lane.Run, what string, said []byte, code int, todo string) *lane.Stop {
	var lines []string
	for line := range strings.Lines(string(said)) {
		text := laneredact.Text(strings.TrimRight(line, "\r\n"))
		if strings.TrimSpace(text) != "" && !quiet.MatchString(text) {
			lines = append(lines, text)
		}
	}
	for _, line := range lines[max(0, len(lines)-14):] {
		r.Gate.Host.Errorf("yarn: %s", line)
	}
	shown := "Yarn's diagnostic is above"
	if len(lines) == 0 {
		shown = "Yarn printed nothing"
	}
	return lane.Refuse(code, fmt.Sprintf("%s with yarn exit %d; %s", what, code, shown), todo)
}

// quiet are Yarn's lines about its steps, its cache and peer dependencies.
var quiet = regexp.MustCompile(`YN(?:0000: [┌└]|0002|0013|0060|0085|0086)`)

// Admit: the sources of the plan were held to the rules when it was read.
func (*command) Admit(*lane.Run) *lane.Stop { return nil }

// Fetch is never asked: Yarn installs nothing from inside the archive of
// another package, so its lockfile names no such entry.
func (*command) Fetch(*lane.Run, string, string, string) {}
