//go:build linux

package npm

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
)

// Closure judges what packages of npm bring with them when they are installed
// outside a project. name is the command with its packages, for messages. args
// are the words of an npm command after the one that names it, empty for
// another program that starts npm by itself.
func Closure(g *gate.Gate, name string, args, specs []string) int {
	c := &command{args: append([]string{"install"}, args...), word: "install", at: 1}
	return lane.Closure(g, c, name, func(r *lane.Run) ([]string, *lane.Stop) { return c.plans(r, specs) })
}

// atOnce is how many npm resolve at the same time.
const atOnce = 4

// plans writes one lockfile for each package, in a project that needs nothing
// else: npm gives each global package a tree of its own.
func (c *command) plans(r *lane.Run, specs []string) (files []string, stop *lane.Stop) {
	refuse := func(why string) ([]string, *lane.Stop) { return nil, lane.Refuse(host.Policy, why, "") }
	manifests := make([][]byte, len(specs))
	for i, spec := range specs {
		class, name, wanted := projectlane.ClassifyArg(spec)
		real, version := name, wanted
		if target, ok := strings.CutPrefix(wanted, "npm:"); ok && class == projectlane.ClassAlias {
			class, real, version = projectlane.ClassifyArg(target)
		}
		if class != projectlane.ClassVersion {
			version = ""
		}
		if name == "" || !projectlane.IsRegistry(class) {
			return refuse(laneredact.Text(spec) + " is no package of the registry")
		}
		manifests[i], _ = json.Marshal(map[string]any{"name": "safe-closure", "version": "0.0.0", "private": true, "dependencies": map[string]string{name: wanted}})
		r.Plan.Roots = append(r.Plan.Roots, projectlane.NamedRoot{Name: real, Version: version})
	}
	if len(specs) == 0 {
		return refuse("the command names no package")
	}
	c.args = withoutGlobal(c.args)
	c.alone = true
	for _, step := range []func(*lane.Run) *lane.Stop{
		c.locate, (*lane.Run).Prepare, func(r *lane.Run) *lane.Stop { return destinationOption(r, c.args) }, environment, c.start, c.parse, c.empty, c.ownAge, c.configure,
	} {
		if stop := step(r); stop != nil {
			// The words about a frozen installation are a project's.
			stop.Stake = strings.Replace(stop.Stake, unfaithful, "", 1)
			return nil, stop
		}
	}
	files = make([]string, len(specs))
	said, codes := make([][]byte, len(specs)), make([]int, len(specs))
	rt := c.rt
	rt.child = r.Beside
	var all sync.WaitGroup
	free := make(chan struct{}, atOnce)
	for i := range specs {
		dir := fmt.Sprintf("%s/plan-%d", r.Scratch, i)
		files[i] = dir + "/package-lock.json"
		if lane.WriteFile(dir+"/package.json", manifests[i]) != nil {
			return refuse("temporary storage cannot be written")
		}
		all.Go(func() {
			free <- struct{}{}
			said[i], codes[i] = rt.run(dir, npmLimit, c.lines(r).projection()...)
			<-free
		})
	}
	all.Wait()
	for i, code := range codes {
		if code != 0 {
			return refuse("npm cannot resolve " + laneredact.Text(specs[i]) + ": " + firstError(said[i]))
		}
		if !lane.Exists(files[i]) {
			return refuse("npm wrote no plan for " + laneredact.Text(specs[i]))
		}
		if _, stop := c.admit(r, projectlane.AdmitInput{LockfileFile: files[i], RegistriesFile: c.registries(r), RegistriesOnly: true}, false); stop != nil {
			return nil, stop
		}
	}
	return files, nil
}

// withoutGlobal drops the words that say where and how a global command
// installs, which change nothing of what it resolves.
func withoutGlobal(args []string) (kept []string) {
	for i := 0; i < len(args); i++ {
		switch name, _, valued := strings.Cut(args[i], "="); name {
		case "-g", "--global", "--foreground-scripts", "--yes", "-y", "--allow-scripts", "--strict-allow-scripts":
		case "--prefix":
			if !valued {
				i++
			}
		default:
			kept = append(kept, args[i])
		}
	}
	return kept
}

// ownAge takes npm's own release-age filter. The global command runs with it,
// and not with the operator's cooldown, which the lane gives a project.
func (c *command) ownAge(r *lane.Run) *lane.Stop {
	// What the command names is in the manifest of its plan.
	c.projected = slices.DeleteFunc(c.projected, func(word string) bool { return slices.Contains(c.specs, word) })
	c.specs = nil
	var own struct {
		Cause    string   `json:"cause"`
		Age      float64  `json:"age"`
		Excludes []string `json:"ageExcludes"`
	}
	if c.rt.probe(c.snapshot, "config-discover", map[string]any{"argv": c.lines(r).projection()}, &own) != 0 || own.Cause != "" || own.Age != float64(int(own.Age)) {
		return lane.Refuse(host.Policy, "npm's own configuration cannot be read here", "")
	}
	r.Policy.CooldownDays = int(own.Age)
	c.exclude(own.Excludes...)
	return nil
}

// empty puts a project without dependencies where the lane compares npm's
// configuration.
func (c *command) empty(r *lane.Run) *lane.Stop {
	if err := c.rt.capability(); err != nil {
		return lane.Refuse(host.Policy, err.Error(), "")
	}
	for _, dir := range []string{c.snapshot, c.projection, c.frozen} {
		if lane.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"safe-closure","version":"0.0.0","private":true}`)) != nil {
			return lane.Refuse(host.Policy, "temporary storage cannot be written", "")
		}
	}
	return nil
}

// firstError is npm's first line that says what is wrong.
func firstError(said []byte) string {
	for line := range strings.Lines(string(said)) {
		if text, ok := strings.CutPrefix(line, "npm error "); ok && !strings.HasPrefix(text, "code ") {
			return laneredact.Text(strings.TrimSpace(text))
		}
	}
	return "it printed no reason"
}
