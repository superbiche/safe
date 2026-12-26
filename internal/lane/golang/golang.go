//go:build linux

// Package golang is Go's half of the project lane. Package lane decides what
// may be fetched and built; this one tells it what a go command means for the
// modules of a project.
//
// go build and go test fetch what is missing on their own, and run hundreds of
// times a day. So the lane asks one question first: were the files that name
// the modules judged as they are (ready.go)? If so go starts at once, with no
// scan, no question and no network. If not, the modules those files bring in
// that the baseline did not have are judged, and go starts then.
//
// A command that changes the modules (go get, go mod tidy) runs in full with
// other files in place of go.mod and go.sum and with a module cache of safe's
// own. The project gets the two files after the judgement, and the user's
// cache the modules they add (resolve.go, install.go).
//
// go.sum holds each module to its content, and go checks that itself each time
// it compiles one. What the lane adds is that the hash of a new module is the
// one of the public checksum database, whatever the project or the caller's
// environment say. What stays unproved is in install.go.
package golang

import (
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/releases"
)

const (
	ecosystem = "go"
	// registryHost serves the public modules. A mirror the operator uses in its
	// place gives the same bytes: the checksum database says so.
	registryHost = "proxy.golang.org"
	publicOrigin = "https://" + registryHost
)

// command is one go command in the lane.
type command struct {
	gate *gate.Gate
	args []string
	line line
	env  goEnv
	// dir is where go runs, and root the project: the directory of go.mod, or
	// of an active go.work. Both are physical.
	dir, root string
	// modules are the project's own, the main one first. sources of a workspace
	// are all of them.
	modules []source
	// workFile and vendor are files that go reads too, empty without them.
	workFile, vendor string
	whole            bool
	// odd is why the lane cannot read a file of the project.
	odd, oddFile string

	// ready: the files were judged as they are, and nothing has to be.
	ready bool
	// said is what go printed when it wrote the plan.
	said []byte
	// operator is the environment without what the caller put in it.
	operator goEnv
	// accepted are the module names of the baseline.
	accepted map[string]bool
	// led are the modules a workspace leads to that no go.sum of it names.
	led  []found
	view *privtrust.View
	// origNamed keeps caller args before @latest translation so Again rewrites
	// the original command line cleanly.
	origNamed []string
}

// Covers gives the full name of a command the lane judges.
func Covers(args []string) string { return readLine(args).verb }

// Run takes a go command through the lane.
func Run(g *gate.Gate, args []string) gate.LaneResult {
	c := &command{gate: g, args: args, line: readLine(args)}
	handOver := gate.LaneResult{HandOver: true}
	if !c.look() {
		return handOver
	}
	if c.fastPath() {
		return gate.LaneResult{Code: g.Exec("go", args...)}
	}
	result := lane.Do(g, c, c.line.verb)
	switch {
	case c.ready:
	case result.HandOver || result.Unresolved || result.Code != 0:
		return result
	}
	if c.line.verb == "get" || c.line.verb == "mod tidy" {
		return gate.LaneResult{}
	}
	return gate.LaneResult{Code: g.Exec("go", c.start()...)}
}

// start are the words of the user's own command after the judgement. With
// -mod=mod go could still change go.mod: it already holds what the command
// needs, so go may not.
func (c *command) start() []string {
	if !c.line.changes() {
		return c.args
	}
	var words []string
	if c.line.dir != "" {
		words = append(words, "-C", c.line.dir)
	}
	words = append(words, c.line.verb, "-mod=readonly")
	for i := 0; i < len(c.line.after); i++ {
		word := c.line.after[i]
		if word == "--" {
			return append(words, c.line.after[i:]...)
		}
		if len(word) < 2 || word[0] != '-' {
			if c.line.verb != "test" && c.line.verb != "vet" {
				return append(words, c.line.after[i:]...)
			}
			words = append(words, word)
			continue
		}
		name, _, attached, ok := flagParts(word)
		if !ok {
			words = append(words, word)
			continue
		}
		if name == "-args" {
			return append(words, c.line.after[i:]...)
		}
		if name == "-mod" {
			if !attached {
				i++
			}
			continue
		}
		words = append(words, word)
		if !attached && slices.Contains(valueFlags, name) && i+1 < len(c.line.after) {
			i++
			words = append(words, c.line.after[i])
		}
	}
	return words
}

func (*command) Tool() string      { return "go" }
func (*command) Ecosystem() string { return ecosystem }
func (*command) Manifest() string  { return "go.mod" }
func (*command) Lockfile() string  { return "go.sum" }

// TreeDir is empty: go installs in a cache that every project shares.
func (*command) TreeDir() string    { return "" }
func (*command) TreeRecord() string { return "" }

func (*command) Covered() string {
	return "change the command to a form the lane covers (go get, mod tidy, mod download, build, test, run or install in a module), then retry"
}

func (*command) CoveredProject() string {
	return "a go.mod and a go.sum that this Go reads"
}

func (*command) Exact(version string) bool {
	eco, _ := projectlane.EcosystemOf(ecosystem)
	return eco.ValidVersion(version)
}

func (*command) Releases() releases.Registry { return proxyRecords }

// Again is a go get, which sets the version of any module, whoever needs it.
func (c *command) Again(_ *lane.Run, picks []lane.Pick) []string {
	var named, now []string
	for _, pick := range picks {
		asked := pick.Name
		for _, word := range slices.Concat(c.line.named, c.origNamed) {
			path, _, _ := strings.Cut(word, "@")
			if c.line.verb == "get" && (path == pick.Name || strings.HasPrefix(path, pick.Name+"/")) {
				if !slices.Contains(named, word) {
					named = append(named, word)
				}
				asked = path
			}
		}
		now = append(now, asked+"@"+pick.Version)
	}
	if c.line.verb == "get" {
		return append([]string{"go"}, lane.Reworded(c.args, named, now)...)
	}
	words := []string{"go"}
	if c.line.dir != "" {
		words = append(words, "-C", c.line.dir)
	}
	return append(append(words, "get"), now...)
}

// Fetch is for the archives of packages that bundle others. Go has none.
func (*command) Fetch(*lane.Run, string, string, string) {}

func (*command) Admit(*lane.Run) *lane.Stop { return nil }

// StartupInput: go reads no code before it is asked to compile it.
func (*command) StartupInput(*lane.Run) bool { return false }

// Go runs no script of a module when it fetches or builds it.
func (*command) Scripts(*lane.Run, string, projectlane.ScriptsRequest) (projectlane.ScriptsReport, error) {
	return projectlane.ScriptsReport{SchemaVersion: 3, Source: projectlane.ScriptsLock, Previous: "none",
		Packages: []projectlane.ScriptPackage{}, Unread: []projectlane.ScriptPackage{}}, nil
}
func (*command) RunScripts([]string, bool) string      { return "" }
func (*command) RunOwnScripts(string, []string) string { return "" }

// patience is how long a build waits for another one that is judging the same
// project. The answer serves both.
const patience = 5 * time.Minute

func (c *command) Route(r *lane.Run) *lane.Stop {
	r.Project = c.root
	if strings.Contains(c.root, "\n") {
		return lane.Refuse(host.Policy, "the project's path contains a newline", "run the command from a directory whose path has no newline")
	}
	r.Plan.Unchanged = !c.line.changes()
	r.Plan.Frozen, r.Plan.Fallback = r.Plan.Unchanged, r.Plan.Unchanged
	if r.Plan.Unchanged {
		r.Plan.Patience = patience
	}
	roots := r.Gate.Host.Roots
	switch (projectlane.OneShotStore{Home: roots.Home, Config: roots.Config}).CheckDir(r.Project) {
	case projectlane.OneShotPinned:
		return r.OneShot("the operator put this project on the one-shot route (safe run one-shot-project list)")
	case projectlane.OneShotReplaced:
		r.Say("a one-shot decision names this path, but another directory stands on it now, so it is not honoured (safe run one-shot-project list)")
	}
	if stop := r.Prepare(); stop != nil {
		return stop
	}
	if c.line.overlay != "" {
		if stop := c.overlaid(r); stop != nil {
			return stop
		}
	}
	if stop := c.toolchainCheck(r); stop != nil {
		return stop
	}
	if c.line.changes() {
		for _, file := range []string{c.modules[0].mod, c.modules[0].sum} {
			if rel, err := filepath.Rel(c.root, file); err != nil || !filepath.IsLocal(rel) {
				return r.Unsupported("a -modfile outside the module, which the command would write,").As(lane.CommandForm)
			}
			if lane.Exists(file) && !lane.Regular(file) {
				return r.Unsupported("a " + filepath.Base(file) + " that is a link or a special file")
			}
		}
	}
	if r.Storage.Prepare("go-modules", "state") != nil {
		return lane.Broken("safe's lane storage cannot be established as private", "fix the safe data directory and retry — safe doctor")
	}
	return r.OpenScratch()
}

// Read copies the files the plan rests on, chooses the baseline and finds the
// modules that are out of the public record.
func (c *command) Read(r *lane.Run) *lane.Stop {
	if c.odd == "" && r.Plan.Unchanged && c.judged() {
		// Another command judged it while this one waited.
		c.ready = true
		return &lane.Stop{Route: lane.HandOver}
	}
	if !host.Executable(r.Gate.Host.Dir + "/safe-audit") {
		return lane.Missing("the advisory reader is unavailable", "rerun install.sh")
	}
	policy, err := lane.Cooldown(r.Config)
	if err != nil {
		return lane.Refuse(host.Policy, "the configuration key install.cooldown_days is "+laneredact.Text(err.Error())+", which the lane cannot honour (a whole number of days from 0 to 36500)",
			"set install.cooldown_days in the operator's run configuration to a whole number of days from 0 to 36500 (0 disables the cooldown), then retry")
	}
	r.Policy = policy
	if c.view == nil {
		view, stop := r.Private()
		if stop != nil {
			return stop
		}
		c.view = view
	}
	if c.odd != "" {
		return c.unread(r, c.odd, c.oddFile)
	}
	disk, err := c.Document(lane.FromDisk)
	if err != nil {
		return c.unread(r, err.Error(), c.modules[0].mod)
	}
	if !disk.Found {
		// go says that better.
		return &lane.Stop{Route: lane.HandOver}
	}
	r.Plan.Before = r.Scratch + "/before.json"
	if lane.WriteFile(r.Plan.Before, disk.Raw) != nil {
		return lane.Broken("cannot snapshot go.mod and go.sum", "fix temporary storage and retry")
	}
	d, err := readDocument(disk.Raw)
	if err == nil {
		_, err = d.read()
	}
	if err != nil {
		return c.unread(r, err.Error(), c.modules[0].mod, c.modules[0].sum)
	}
	baseline, stop := r.ChooseBaseline(r.Plan.Before, func(raw []byte) bool {
		d, err := readDocument(raw)
		if err == nil {
			_, err = d.read()
		}
		return err == nil
	})
	if stop != nil {
		return stop
	}
	c.accepted = map[string]bool{}
	if baseline.File != "" {
		if raw, err := lane.ReadFile(baseline.File); err == nil {
			if d, err := readDocument(raw); err == nil {
				was, _ := d.read()
				for _, f := range was.modules {
					c.accepted[f.path] = true
				}
			}
		}
	}
	c.askOperator()
	return c.translateLatest(r)
}

// unread ends a command on a file of the project that the lane cannot read.
func (c *command) unread(r *lane.Run, why string, files ...string) *lane.Stop {
	snapshot := r.Scratch + "/snapshot"
	var names []string
	for _, file := range files {
		rel, err := filepath.Rel(c.root, file)
		if err != nil || !filepath.IsLocal(rel) {
			return r.Unsupported("a module file outside the project that the lane cannot read (" + laneredact.Text(why) + ")").As(lane.ProjectShape)
		}
		if raw, err := lane.ReadFile(file); err == nil && lane.WriteFile(snapshot+"/"+rel, raw) != nil {
			return lane.Broken("cannot snapshot "+rel, "fix temporary storage and retry")
		}
		names = append(names, rel)
	}
	r.Collect("a file the lane cannot read ("+laneredact.Text(why)+")", names...)
	return r.Decide(snapshot)
}

// origin is where go takes a module from, by the operator's rules. unlisted:
// the operator's own Go settings take it out of the public record.
func (c *command) origin(name string) (origin string, unlisted bool) {
	if c.view != nil {
		m := c.view.Match(ecosystem, name)
		origins := m.Origins
		if m.Lane == "private" {
			origins = []string{m.Origin}
		}
		for _, origin := range origins {
			if ok, _ := c.routed(m.Namespace[0], origin); ok {
				return origin, false
			}
		}
		if m.Lane != "none" {
			return publicOrigin, false
		}
	}
	return publicOrigin, privtrust.MatchPrefixPatterns(c.operator.GONOSUMDB, name) || c.accepted[name] && privtrust.MatchPrefixPatterns(c.env.GONOSUMDB, name)
}

// routed reports whether go fetches a private namespace from its registry, and
// why it would not.
func (c *command) routed(namespace, origin string) (bool, string) {
	route := privtrust.GoRoute(namespace, origin, c.env.GOPROXY, c.env.GONOPROXY, c.env.GOPRIVATE)
	return route.OK, route.Reason
}

// Publication is the judged go.mod and go.sum.
func (c *command) Publication(r *lane.Run) (projectlane.BindRequest, *lane.Stop) {
	request := projectlane.BindRequest{Live: map[string]string{}, Layout: &projectlane.TreeLayout{Root: "vendor", Assumptions: assumptions}}
	for _, pair := range [][2]string{{c.modules[0].mod, "go.mod"}, {c.modules[0].sum, "go.sum"}} {
		rel, err := filepath.Rel(c.root, pair[0])
		if err != nil {
			return request, lane.Broken("the project's files cannot be named", "retry from the project root")
		}
		was, err := lane.ReadFile(r.Scratch + "/was/" + pair[1])
		request.Live[rel] = "absent"
		if err == nil {
			request.Live[rel] = lane.Digest(was)
		}
		raw, now := lane.ReadFile(r.Scratch + "/plan/" + pair[1])
		if now != nil && err == nil {
			// go leaves out a go.sum with nothing in it.
			raw, now = []byte{}, nil
		}
		if now == nil {
			request.Publish = append(request.Publish, projectlane.File{Rel: rel, Content: raw})
		}
	}
	return request, nil
}

func (c *command) names(list []string) string {
	shown := slices.Clone(list[:min(len(list), 5)])
	if len(list) > len(shown) {
		shown = append(shown, "and others")
	}
	return laneredact.Text(strings.Join(shown, ", "))
}
