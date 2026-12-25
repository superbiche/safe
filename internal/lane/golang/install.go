//go:build linux

package golang

import (
	"encoding/json"
	"os"
	"strings"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/projectlane"
)

// What holds what is built to the plan:
//
//   - go compares each module with its hash in go.sum before it compiles it,
//     and the lane judged that very go.sum;
//   - the hash of each module the baseline does not have is the one of the
//     public checksum database, asked by a go that knows no go.sum and has an
//     empty cache. Neither the project nor the caller's environment can turn
//     that off.
//
// What stays unproved is in assumptions.

// assumptions say what the check takes as given.
var assumptions = []string{
	"go_trusted: the go command is the operator's; it holds each module to go.sum before it compiles it",
	"toolchain_held_to_sumdb: a Go toolchain that go downloads under GOTOOLCHAIN is held by go to the public checksum database",
	"private_modules_rest_on_go_sum: a module the operator's Go configuration calls private is held to the hash that the first download had",
	"publish_time_is_the_author's: the module proxy gives the date of the commit as its author wrote it",
	"vendor_is_project_code: files in vendor are compared with nothing, by go or by the lane",
}

// Install holds the new modules to the checksum database. What a command that
// changes go.mod adds then goes to the user's module cache; go fetches the
// rest itself when a build needs it.
func (c *command) Install(r *lane.Run) (projectlane.TreeReport, *lane.Stop) {
	report := projectlane.TreeReport{Limits: assumptions}
	if r.Plan.Unchanged {
		disk, err := c.Document(lane.FromDisk)
		before, readErr := lane.ReadFile(r.Plan.Before)
		if err != nil || readErr != nil || !disk.Found || string(disk.Raw) != string(before) {
			return report, lane.Refuse(host.Policy, "go.mod or go.sum changed while the command was judged", "retry the command")
		}
	}
	raw, err := lane.ReadFile(r.Plan.Lockfile)
	if err != nil {
		return report, lane.Broken("the plan cannot be read back", "fix temporary storage and retry")
	}
	d, _ := readDocument(raw)
	plan, err := d.read()
	if err != nil {
		return report, lane.Broken("the plan cannot be read back", "fix temporary storage and retry")
	}
	wanted := map[module]found{}
	for _, f := range append(plan.modules, c.led...) {
		if !r.Introduced(f.path, f.version) || f.hash == "vendored" {
			continue
		}
		wanted[f.module] = f
	}
	report.Checked = len(wanted)
	if len(wanted) == 0 {
		return report, nil
	}
	if c.operator.GOSUMDB == "off" {
		r.Say("the Go configuration turns the checksum database off (GOSUMDB), so the hash of a new module is the one its first download has")
	}
	fresh, neutral := r.Scratch+"/fetched", r.Scratch+"/neutral"
	if os.MkdirAll(neutral, 0o700) != nil {
		return report, lane.Broken("cannot prepare the download", "fix temporary storage and retry")
	}
	args := []string{"mod", "download", "-json"}
	for m := range wanted {
		args = append(args, m.path+"@"+m.version)
	}
	env := c.environment(fresh, []string{proxyOf(r.Storage.Dir("go-modules")), proxyOf(c.env.GOMODCACHE)})
	out, said, code := c.run(r, neutral, env, args...)
	fetched := map[module]string{}
	for decoder := json.NewDecoder(strings.NewReader(string(out))); decoder.More(); {
		var entry struct{ Path, Version, Sum, Error string }
		if decoder.Decode(&entry) != nil {
			break
		}
		if entry.Error != "" {
			said = append(said, entry.Error...)
			said = append(said, '\n')
			continue
		}
		fetched[module{entry.Path, entry.Version}] = entry.Sum
	}
	if code != 0 {
		return report, failed(r, "a new module could not be fetched and held to the checksum database", said, code, "fix the cause go printed and retry")
	}
	for m, f := range wanted {
		present := projectlane.TreePresent{Name: m.path, Version: m.version, Path: m.path + "@" + m.version}
		if sum := fetched[m]; sum != f.hash {
			if sum == "" {
				sum = "no hash"
			}
			report.Problems = append(report.Problems, projectlane.TreeProblem{Path: present.Path, Name: m.path, Version: m.version,
				Problem: "another content than go.sum says", Detail: "go.sum has " + f.hash + ", and the checksum database " + sum})
			continue
		}
		report.Present = append(report.Present, present)
	}
	if len(report.Problems) > 0 || r.Plan.Unchanged {
		return report, nil
	}
	return report, c.deliver(r, neutral, fresh, args[3:])
}

// deliver puts verified modules in the user's module cache, where go looks for
// them.
func (c *command) deliver(r *lane.Run, neutral, from string, specs []string) *lane.Stop {
	env := c.environment(c.env.GOMODCACHE, nil, "GOPROXY="+proxyOf(from), "GONOSUMDB=*", "GONOPROXY=none")
	if !c.writable() {
		env = append(env, "GOFLAGS=", "GOENV=off")
	}
	if _, said, code := c.run(r, neutral, env, append([]string{"mod", "download"}, specs...)...); code != 0 {
		return failed(r, "the judged modules could not be put in the module cache", said, code, "fix the cause go printed and retry")
	}
	return nil
}

// writable reports whether the user's settings leave the module cache
// writable.
func (c *command) writable() bool {
	return c.line.modcacherw
}
